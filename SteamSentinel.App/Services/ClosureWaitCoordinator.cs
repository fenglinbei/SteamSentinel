using System.Security;
using Microsoft.Win32;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Utilities;
using CoreValidation = SteamSentinel.Core.Utilities.Validation;

namespace SteamSentinel.App.Services;

/// <summary>闭合阻塞处置卡片与跨重启等待状态机的统一状态。</summary>
public enum ClosureWaitState
{
    None = 0,
    NeedsAction = 1,
    Waiting = 2,
    ReadyToContinue = 3
}

/// <summary>跨重启等待结束时的确认结果类型。</summary>
public enum ClosureWaitResolution
{
    None = 0,
    ConfirmedMalware = 1,
    ConfirmedBenign = 2,
    FileGone = 3
}

/// <summary>跨重启等待记录，持久保存诊断码、阻塞文件列表、原勾选意向与退避轮询进度。</summary>
public sealed record PendingClosureWaitRecord(
    string TicketCode,
    IReadOnlyList<string> BlockerLocalPaths,
    IReadOnlyList<string> BlockerDisplayPaths,
    IReadOnlyList<string> IntendedTargetKeys,
    string BaseRuleVersion,
    DateTimeOffset StartedAtUtc,
    int PollAttemptCount,
    DateTimeOffset? NextPollAtUtc,
    ClosureWaitResolution Resolution,
    string? ResolvedRuleVersion,
    IReadOnlyList<string>? ConfirmedMalwarePaths = null,
    bool PreserveEmptySelection = false);

/// <summary>跨重启一次性唤醒启动项登记契约（生产环境写入 HKCU RunOnce，测试可注入内存桩）。</summary>
public interface IClosureWaitStartupRegistration
{
    void Register(string launchArguments);
    void Unregister();
    bool IsRegistered { get; }
}

/// <summary>
/// 纯 HKCU 的 Windows RunOnce 一次性启动项登记服务。
/// 仅在存在跨重启等待记录期间登记，退出等待或取消时立即撤销；支持前缀隔离以供测试安全运行。
/// </summary>
public sealed class WindowsRunOnceStartupRegistration : IClosureWaitStartupRegistration
{
    /// <summary>HKCU RunOnce 注册表值名。</summary>
    public const string ValueName = "SteamSentinelClosureWait";

    internal const string DefaultRunOnceKeyPath = @"Software\Microsoft\Windows\CurrentVersion\RunOnce";

    private readonly string? _registryRootPrefix;
    private readonly string? _launcherPath;

    /// <summary>初始化 HKCU RunOnce 登记器，支持可选注册表测试前缀与自定义启动器路径。</summary>
    public WindowsRunOnceStartupRegistration(string? registryRootPrefix = null, string? launcherPath = null)
    {
        _registryRootPrefix = NormalizeRegistryPrefix(registryRootPrefix);
        _launcherPath = string.IsNullOrWhiteSpace(launcherPath) ? null : launcherPath.Trim();
        RunOnceKeyPath = string.IsNullOrEmpty(_registryRootPrefix)
            ? DefaultRunOnceKeyPath
            : $"{_registryRootPrefix}\\{DefaultRunOnceKeyPath}";
    }

    /// <summary>当前实例写入的 HKCU RunOnce 注册表子键路径。</summary>
    public string RunOnceKeyPath { get; }

    /// <summary>检查当前 HKCU RunOnce 值是否已登记。</summary>
    public bool IsRegistered
    {
        get
        {
            try
            {
                using RegistryKey hkcu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
                using RegistryKey? runOnceKey = hkcu.OpenSubKey(RunOnceKeyPath, writable: false);
                return runOnceKey?.GetValue(ValueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string raw &&
                       !string.IsNullOrWhiteSpace(raw);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                return false;
            }
        }
    }

    /// <summary>登记当前用户下次登录的一次性启动命令。</summary>
    public void Register(string launchArguments)
    {
        string normalizedArgs = NormalizeLaunchArguments(launchArguments);
        string validatedLauncher = ShellIntegrationService.ValidateLauncherPath(
            _launcherPath ?? ResolveDefaultLauncherPath());
        string command = string.IsNullOrEmpty(normalizedArgs)
            ? $"\"{validatedLauncher}\""
            : $"\"{validatedLauncher}\" {normalizedArgs}";

        using RegistryKey hkcu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
        using RegistryKey writableKey = hkcu.CreateSubKey(RunOnceKeyPath, writable: true)
            ?? throw new InvalidOperationException($"Unable to open or create registry key: {RunOnceKeyPath}");
        writableKey.SetValue(ValueName, command, RegistryValueKind.String);
    }

    /// <summary>幂等撤销当前用户的 RunOnce 一次性启动项。</summary>
    public void Unregister()
    {
        using RegistryKey hkcu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
        using RegistryKey? runOnceKey = hkcu.OpenSubKey(RunOnceKeyPath, writable: true);
        runOnceKey?.DeleteValue(ValueName, throwOnMissingValue: false);
    }

    /// <summary>当存在测试隔离前缀时删除整个测试子键树，便于自动化自检清理。</summary>
    internal void CleanupTestRoot()
    {
        if (string.IsNullOrEmpty(_registryRootPrefix))
        {
            return;
        }

        using RegistryKey hkcu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
        hkcu.DeleteSubKeyTree(_registryRootPrefix, throwOnMissingSubKey: false);
    }

    private static string ResolveDefaultLauncherPath()
    {
        string baseCandidate = Path.Combine(AppContext.BaseDirectory, "SteamSentinel.exe");
        if (File.Exists(baseCandidate))
        {
            return baseCandidate;
        }

        return Environment.ProcessPath ?? string.Empty;
    }

    private static string NormalizeLaunchArguments(string? launchArguments)
    {
        if (string.IsNullOrWhiteSpace(launchArguments))
        {
            return ClosureWaitCoordinator.StartupArguments;
        }

        string trimmed = launchArguments.Trim();
        if (trimmed.Length > 256 ||
            trimmed.Any(char.IsControl) ||
            trimmed.Contains('"', StringComparison.Ordinal) ||
            trimmed.Contains('%', StringComparison.Ordinal))
        {
            throw new ArgumentException("Launch arguments contain forbidden characters.", nameof(launchArguments));
        }

        return trimmed;
    }

    private static string? NormalizeRegistryPrefix(string? rawPrefix)
    {
        if (string.IsNullOrWhiteSpace(rawPrefix))
        {
            return null;
        }

        string unified = rawPrefix.Trim().Replace('/', '\\').Trim('\\');
        if (unified.Length == 0 ||
            unified.Length > 256 ||
            unified.Any(char.IsControl) ||
            unified.IndexOfAny([':', '*', '?', '"', '<', '>', '|']) >= 0)
        {
            throw new ArgumentException(DisplayText.Format("V050.Guard.InvalidRegistryPrefix", rawPrefix), nameof(rawPrefix));
        }

        string[] parts = unified.Split('\\');
        if (parts.Length == 0 || parts.Any(part => string.IsNullOrWhiteSpace(part) || part is "." or ".."))
        {
            throw new ArgumentException(DisplayText.Format("V050.Guard.InvalidRegistryPrefix", rawPrefix), nameof(rawPrefix));
        }

        return string.Join('\\', parts);
    }
}

/// <summary>
/// 闭合阻塞跨重启等待协调器。
/// 管理渐进退避轮询（5m → 15m → 30m → 60m）、本地原子持久化与 HKCU RunOnce 登记/撤销，
/// 并在全部阻塞文件均获得确认结果（ConfirmedMalware / ConfirmedBenign / FileGone）时进入 ReadyToContinue。
/// </summary>
public sealed class ClosureWaitCoordinator
{
    private const long MaximumBlockerHashBytes = 128L * 1024 * 1024;

    private static readonly TimeSpan[] BackoffSchedule =
    [
        TimeSpan.FromMinutes(5),
        TimeSpan.FromMinutes(15),
        TimeSpan.FromMinutes(30),
        TimeSpan.FromMinutes(60)
    ];

    /// <summary>渐进退避间隔序列：5 分钟、15 分钟、30 分钟、60 分钟（封顶）。</summary>
    public static IReadOnlyList<TimeSpan> BackoffIntervals => BackoffSchedule;

    /// <summary>登记 HKCU RunOnce 时附加的静默托盘唤醒参数。</summary>
    public const string StartupArguments = "--tray";

    private readonly PendingClosureWaitStore _store;
    private readonly IClosureWaitStartupRegistration _startupRegistration;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly Func<CancellationToken, Task<RuleSet?>> _fetchRules;

    /// <summary>初始化闭合阻塞等待协调器（支持完全依赖注入以供自动化单测）。</summary>
    public ClosureWaitCoordinator(
        PendingClosureWaitStore store,
        IClosureWaitStartupRegistration startupRegistration,
        Func<DateTimeOffset> utcNow,
        Func<CancellationToken, Task<RuleSet?>> fetchRules)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _startupRegistration = startupRegistration ?? throw new ArgumentNullException(nameof(startupRegistration));
        _utcNow = utcNow ?? throw new ArgumentNullException(nameof(utcNow));
        _fetchRules = fetchRules ?? throw new ArgumentNullException(nameof(fetchRules));
    }

    /// <summary>当前协调器状态（仅产生 None / Waiting / ReadyToContinue；NeedsAction 由卡片单独管理）。</summary>
    public ClosureWaitState State { get; private set; } = ClosureWaitState.None;

    /// <summary>当前活动的等待或待续清记录快照。</summary>
    public PendingClosureWaitRecord? Current { get; private set; }

    /// <summary>当前等待状态是否已落盘且成功登记 RunOnce 以支持重启后自动恢复。</summary>
    public bool ResumesAfterRestart { get; private set; }

    /// <summary>等待状态或轮询记录发生变化时触发。</summary>
    public event EventHandler? StateChanged;

    /// <summary>根据已完成轮询次数计算下一次退避间隔（0→5m, 1→15m, 2→30m, >=3→60m）。</summary>
    public static TimeSpan GetBackoffDelay(int pollAttemptCount)
    {
        if (pollAttemptCount <= 0)
        {
            return BackoffSchedule[0];
        }

        int index = Math.Min(pollAttemptCount, BackoffSchedule.Length - 1);
        return BackoffSchedule[index];
    }

    /// <summary>获取距离下次计划轮询的剩余时长；非等待态返回 null，已到期返回 TimeSpan.Zero。</summary>
    public TimeSpan? GetDelayUntilNextPoll()
    {
        if (State != ClosureWaitState.Waiting || Current?.NextPollAtUtc is not { } nextPollAtUtc)
        {
            return null;
        }

        TimeSpan remaining = nextPollAtUtc - _utcNow();
        return remaining <= TimeSpan.Zero ? TimeSpan.Zero : remaining;
    }

    /// <summary>校验入参、原子落盘等待记录并登记 RunOnce，进入 Waiting 状态。</summary>
    public PendingClosureWaitRecord BeginWait(
        string ticketCode,
        IReadOnlyList<string> blockerLocalPaths,
        IReadOnlyList<string> blockerDisplayPaths,
        IReadOnlyList<string> intendedTargetKeys,
        string baseRuleVersion,
        bool preserveEmptySelection = false)
    {
        string normalizedTicket = (ticketCode ?? string.Empty).Trim();
        if (!PendingClosureWaitStore.IsValidTicketCode(normalizedTicket))
        {
            throw new ArgumentException("Ticket code must match SS-XXXX-XXXX.", nameof(ticketCode));
        }

        if (blockerLocalPaths is null || blockerLocalPaths.Count == 0)
        {
            throw new ArgumentException("At least one blocker local path is required.", nameof(blockerLocalPaths));
        }

        if (blockerDisplayPaths is null || blockerDisplayPaths.Count != blockerLocalPaths.Count)
        {
            throw new ArgumentException("Blocker display paths count must match blocker local paths count.", nameof(blockerDisplayPaths));
        }

        if (intendedTargetKeys is null)
        {
            throw new ArgumentException("Intended target keys cannot be null.", nameof(intendedTargetKeys));
        }

        string normalizedBaseRuleVersion = (baseRuleVersion ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(normalizedBaseRuleVersion) || normalizedBaseRuleVersion.Any(char.IsControl))
        {
            throw new ArgumentException("Base rule version must be non-empty.", nameof(baseRuleVersion));
        }

        string[] normalizedLocalPaths = NormalizeRequiredPaths(blockerLocalPaths, nameof(blockerLocalPaths));
        string[] normalizedDisplayPaths = NormalizeRequiredPaths(blockerDisplayPaths, nameof(blockerDisplayPaths));
        string[] normalizedIntendedKeys = NormalizeOptionalEntries(intendedTargetKeys, nameof(intendedTargetKeys));

        DateTimeOffset now = _utcNow();
        PendingClosureWaitRecord record = new(
            TicketCode: normalizedTicket,
            BlockerLocalPaths: normalizedLocalPaths,
            BlockerDisplayPaths: normalizedDisplayPaths,
            IntendedTargetKeys: normalizedIntendedKeys,
            BaseRuleVersion: normalizedBaseRuleVersion,
            StartedAtUtc: now,
            PollAttemptCount: 0,
            NextPollAtUtc: now + GetBackoffDelay(0),
            Resolution: ClosureWaitResolution.None,
            ResolvedRuleVersion: null,
            ConfirmedMalwarePaths: null,
            PreserveEmptySelection: preserveEmptySelection);

        _store.Save(record);
        bool registered = TryRegisterStartup();

        Current = record;
        State = ClosureWaitState.Waiting;
        ResumesAfterRestart = registered && _startupRegistration.IsRegistered;
        RaiseStateChanged();
        return record;
    }

    /// <summary>从本地持久化存储恢复等待或待续清状态；若仍在等待则重新登记 RunOnce。</summary>
    public ClosureWaitState Restore()
    {
        PendingClosureWaitRecord? loaded = _store.Load();
        if (loaded is null)
        {
            Current = null;
            State = ClosureWaitState.None;
            ResumesAfterRestart = false;
            return State;
        }

        if (loaded.Resolution != ClosureWaitResolution.None)
        {
            TryUnregisterStartup();
            ConfirmedMalwarePaths = loaded.ConfirmedMalwarePaths ?? [];
            Current = loaded;
            State = ClosureWaitState.ReadyToContinue;
            ResumesAfterRestart = false;
            RaiseStateChanged();
            return State;
        }

        bool registered = TryRegisterStartup();
        ConfirmedMalwarePaths = [];
        Current = loaded;
        State = ClosureWaitState.Waiting;
        ResumesAfterRestart = registered && _startupRegistration.IsRegistered;
        RaiseStateChanged();
        return State;
    }

    /// <summary>
    /// 立即执行一次轮询（不检查是否已到下次计划时间）：拉取最新规则并核查全部阻塞文件，
    /// 全部得出结论时撤销 RunOnce 并进入 ReadyToContinue，否则按退避序列推进下次轮询时间。
    /// </summary>
    public async Task<ClosureWaitState> PollAsync(CancellationToken cancellationToken = default)
    {
        if (State != ClosureWaitState.Waiting || Current is not { } current)
        {
            return State;
        }

        RuleSet? latestRules = null;
        try
        {
            latestRules = await _fetchRules(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppErrorLog.Write("ClosureWaitPollFetchRules", ex);
            latestRules = null;
        }

        (bool allDecided, ClosureWaitResolution resolution, IReadOnlyList<string> confirmedMalwarePaths) =
            await EvaluateBlockerPathsAsync(current.BlockerLocalPaths, latestRules, cancellationToken)
                .ConfigureAwait(false);

        // 若异步轮询期间已被用户取消或完成，不覆盖当前终止状态。
        if (State != ClosureWaitState.Waiting || !ReferenceEquals(Current, current))
        {
            return State;
        }

        DateTimeOffset now = _utcNow();
        int nextAttemptCount = current.PollAttemptCount + 1;

        if (allDecided && resolution != ClosureWaitResolution.None)
        {
            string? resolvedRuleVersion = resolution == ClosureWaitResolution.FileGone
                ? null
                : NormalizeOptionalRuleVersion(latestRules?.Version);

            PendingClosureWaitRecord resolvedRecord = current with
            {
                PollAttemptCount = nextAttemptCount,
                NextPollAtUtc = null,
                Resolution = resolution,
                ResolvedRuleVersion = resolvedRuleVersion,
                ConfirmedMalwarePaths = resolution == ClosureWaitResolution.ConfirmedMalware
                    ? confirmedMalwarePaths.ToArray()
                    : []
            };

            try
            {
                _store.Save(resolvedRecord);
                TryUnregisterStartup();

                ConfirmedMalwarePaths = confirmedMalwarePaths;
                Current = resolvedRecord;
                State = ClosureWaitState.ReadyToContinue;
                ResumesAfterRestart = false;
                RaiseStateChanged();
                return State;
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or SecurityException)
            {
                // 终态落盘失败时在内存推进退避时间，防止 UI 定时器每 5 秒无限重试。
                AppErrorLog.Write("SaveResolvedClosureWait", ex);
                Current = current with
                {
                    PollAttemptCount = nextAttemptCount,
                    NextPollAtUtc = now + GetBackoffDelay(nextAttemptCount)
                };
                RaiseStateChanged();
                return State;
            }
        }

        PendingClosureWaitRecord nextWaitRecord = current with
        {
            PollAttemptCount = nextAttemptCount,
            NextPollAtUtc = now + GetBackoffDelay(nextAttemptCount),
            Resolution = ClosureWaitResolution.None,
            ResolvedRuleVersion = null
        };

        try
        {
            _store.Save(nextWaitRecord);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or SecurityException)
        {
            AppErrorLog.Write("SaveNextClosureWait", ex);
        }
        Current = nextWaitRecord;
        State = ClosureWaitState.Waiting;
        RaiseStateChanged();
        return State;
    }

    /// <summary>用户主动选择「不再等待」：清除本地落盘状态、撤销 RunOnce 并回到 None。</summary>
    public void CancelWait() => ClearAndReset();

    /// <summary>用户已触发「继续清理」：清除本地落盘状态、撤销 RunOnce 并回到 None。</summary>
    public void CompleteWait() => ClearAndReset();

    /// <summary>最新一轮评估中确认为恶意规则命中的精确阻塞文件路径子集（禁止一恶意连坐整组）。</summary>
    public IReadOnlyList<string> ConfirmedMalwarePaths { get; private set; } = [];

    private void ClearAndReset()
    {
        try
        {
            _store.Clear();
        }
        finally
        {
            TryUnregisterStartup();
            ConfirmedMalwarePaths = [];
            Current = null;
            State = ClosureWaitState.None;
            ResumesAfterRestart = false;
            RaiseStateChanged();
        }
    }

    private static async Task<(bool AllDecided, ClosureWaitResolution Resolution, IReadOnlyList<string> ConfirmedMalwarePaths)> EvaluateBlockerPathsAsync(
        IReadOnlyList<string> blockerLocalPaths,
        RuleSet? latestRules,
        CancellationToken cancellationToken)
    {
        List<string> confirmedMalwarePaths = [];
        bool anyBenign = false;
        bool allGone = true;

        foreach (string localPath in blockerLocalPaths)
        {
            cancellationToken.ThrowIfCancellationRequested();

            BlockerPresence presence = ProbeBlockerPresence(localPath);
            if (presence == BlockerPresence.DefinitelyMissing)
            {
                continue;
            }

            if (presence != BlockerPresence.RegularFile)
            {
                // 目录、重解析点、拒绝访问或不安全路径一律视为仍阻塞，严禁误判 FileGone 或撤销 RunOnce。
                return (false, ClosureWaitResolution.None, []);
            }

            allGone = false;
            if (latestRules is null)
            {
                return (false, ClosureWaitResolution.None, []);
            }

            string? sha256 = await TryComputeLocalFileSha256Async(localPath, cancellationToken).ConfigureAwait(false);
            if (sha256 is null)
            {
                return (false, ClosureWaitResolution.None, []);
            }

            if (IsConfirmedMalwareHash(sha256, latestRules))
            {
                confirmedMalwarePaths.Add(localPath);
            }
            else if (SteamAlertClosurePreflight.IsBenignClearedHash(sha256, latestRules))
            {
                anyBenign = true;
            }
            else
            {
                return (false, ClosureWaitResolution.None, []);
            }
        }

        if (confirmedMalwarePaths.Count > 0)
        {
            return (true, ClosureWaitResolution.ConfirmedMalware, confirmedMalwarePaths);
        }

        if (anyBenign)
        {
            return (true, ClosureWaitResolution.ConfirmedBenign, []);
        }

        if (allGone)
        {
            return (true, ClosureWaitResolution.FileGone, []);
        }

        return (false, ClosureWaitResolution.None, []);
    }

    private enum BlockerPresence { RegularFile, DefinitelyMissing, StillBlockedOrUnknown }

    private static BlockerPresence ProbeBlockerPresence(string localPath)
    {
        if (!PendingClosureWaitStore.IsSafeBlockerPathSyntax(localPath))
        {
            return BlockerPresence.StillBlockedOrUnknown;
        }

        try
        {
            string full = Path.GetFullPath(localPath);
            string? root = Path.GetPathRoot(full);
            if (string.IsNullOrWhiteSpace(root) || new DriveInfo(root).DriveType == DriveType.Network)
            {
                return BlockerPresence.StillBlockedOrUnknown;
            }

            if (CoreValidation.ContainsReparsePoint(full))
            {
                return BlockerPresence.StillBlockedOrUnknown;
            }

            FileAttributes attrs = File.GetAttributes(full);
            if ((attrs & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
            {
                return BlockerPresence.StillBlockedOrUnknown;
            }

            return BlockerPresence.RegularFile;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            // 仅在路径链上现存祖先均非重解析点且可读时，确认为真正不存在。
            try
            {
                string? current = Path.GetDirectoryName(Path.GetFullPath(localPath));
                while (!string.IsNullOrEmpty(current))
                {
                    if (CoreValidation.ContainsReparsePoint(current))
                    {
                        return BlockerPresence.StillBlockedOrUnknown;
                    }

                    try
                    {
                        FileAttributes parentAttrs = File.GetAttributes(current);
                        if ((parentAttrs & FileAttributes.ReparsePoint) != 0)
                        {
                            return BlockerPresence.StillBlockedOrUnknown;
                        }

                        return BlockerPresence.DefinitelyMissing;
                    }
                    catch (Exception parentEx) when (parentEx is FileNotFoundException or DirectoryNotFoundException)
                    {
                        string? next = Path.GetDirectoryName(current);
                        if (string.Equals(next, current, StringComparison.OrdinalIgnoreCase))
                        {
                            break;
                        }

                        current = next;
                    }
                }
            }
            catch (Exception ancestorEx) when (ancestorEx is IOException or UnauthorizedAccessException or SecurityException or ArgumentException)
            {
                return BlockerPresence.StillBlockedOrUnknown;
            }

            return BlockerPresence.StillBlockedOrUnknown;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException or ArgumentException or NotSupportedException)
        {
            return BlockerPresence.StillBlockedOrUnknown;
        }
    }

    private static async Task<string?> TryComputeLocalFileSha256Async(string localPath, CancellationToken cancellationToken)
    {
        try
        {
            if (!PendingClosureWaitStore.IsSafeBlockerPathSyntax(localPath))
            {
                return null;
            }

            string full = Path.GetFullPath(localPath);
            string? root = Path.GetPathRoot(full);
            if (string.IsNullOrWhiteSpace(root) || new DriveInfo(root).DriveType == DriveType.Network)
            {
                return null;
            }

            if (CoreValidation.ContainsReparsePoint(full))
            {
                return null;
            }

            // 以 FileShare.Read 打开句柄并前后双检最终路径，避免并发写/删与时间窗替换竞态。
            await using FileStream stream = new(full, FileMode.Open, FileAccess.Read, FileShare.Read,
                64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
            FileScopeSafety.ValidateHandlePath(stream.SafeFileHandle, full);
            if (stream.Length < 0 || stream.Length > MaximumBlockerHashBytes)
            {
                return null;
            }

            string hash = await Hashing.Sha256StreamAsync(stream, cancellationToken, maximumBytes: MaximumBlockerHashBytes).ConfigureAwait(false);
            FileScopeSafety.ValidateHandlePath(stream.SafeFileHandle, full);
            return hash;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException or InvalidDataException or ArgumentException)
        {
            return null;
        }
    }

    private static bool IsConfirmedMalwareHash(string sha256, RuleSet rules)
    {
        if (rules.KnownHashes is null || rules.KnownHashes.Count == 0)
        {
            return false;
        }

        foreach (HashRule rule in rules.KnownHashes)
        {
            if (!rule.Malware ||
                string.IsNullOrWhiteSpace(rule.Sha256) ||
                !rule.Sha256.Equals(sha256, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(rule.Id) &&
                rules.RevokedRuleIds is { Count: > 0 } &&
                rules.RevokedRuleIds.Contains(rule.Id, StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            return true;
        }

        return false;
    }

    private bool TryRegisterStartup()
    {
        try
        {
            _startupRegistration.Register(StartupArguments);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException
            or InvalidDataException or InvalidOperationException or ArgumentException)
        {
            AppErrorLog.Write("RegisterClosureWaitRunOnce", ex);
            return false;
        }
    }

    private void TryUnregisterStartup()
    {
        try
        {
            _startupRegistration.Unregister();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException
            or InvalidOperationException)
        {
            AppErrorLog.Write("UnregisterClosureWaitRunOnce", ex);
        }
    }

    private static string[] NormalizeRequiredPaths(IReadOnlyList<string> paths, string paramName)
    {
        string[] result = new string[paths.Count];
        for (int i = 0; i < paths.Count; i++)
        {
            string? raw = paths[i];
            if (string.IsNullOrWhiteSpace(raw) || raw.Any(char.IsControl))
            {
                throw new ArgumentException("Path entries must be non-empty strings without control characters.", paramName);
            }

            result[i] = raw.Trim();
        }

        return result;
    }

    private static string[] NormalizeOptionalEntries(IReadOnlyList<string> entries, string paramName)
    {
        string[] result = new string[entries.Count];
        for (int i = 0; i < entries.Count; i++)
        {
            string? raw = entries[i];
            if (string.IsNullOrWhiteSpace(raw) || raw.Any(char.IsControl))
            {
                throw new ArgumentException("Entries must be non-empty strings without control characters.", paramName);
            }

            result[i] = raw.Trim();
        }

        return result;
    }

    private static string? NormalizeOptionalRuleVersion(string? version) =>
        string.IsNullOrWhiteSpace(version) ? null : version.Trim();

    private void RaiseStateChanged() => StateChanged?.Invoke(this, EventArgs.Empty);
}
