using System.Buffers;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Rules;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.App.Guard;

/// <summary>注册表巡检目标描述符。</summary>
internal sealed record ChokepointRegistryTarget(
    RegistryHive Hive,
    RegistryView View,
    string KeyPath,
    string HiveLabel,
    string? LogicalKeyPathForTesting = null);

/// <summary>Steam 关键卡口主动哨兵配置选项。</summary>
internal sealed record SteamChokepointWatcherOptions
{
    /// <summary>自定义待监听的 Steam 根目录列表；为 null 时只读发现本机 Steam 安装目录。</summary>
    public IReadOnlyList<string>? SteamRoots { get; init; }

    /// <summary>用于判定已知恶意哈希与特征的规则集；为 null 时加载当前生效规则。</summary>
    public RuleSet? Rules { get; init; }

    /// <summary>同一文件事件防抖合并时间窗口（默认 500ms）。</summary>
    public TimeSpan DebounceDelay { get; init; } = TimeSpan.FromMilliseconds(500);

    /// <summary>只读注册表巡检周期（默认 15s）。</summary>
    public TimeSpan RegistryPollInterval { get; init; } = TimeSpan.FromSeconds(15);

    /// <summary>同目标（同路径 + 同内容哈希）告警冷却去重时间（默认 5 分钟）。</summary>
    public TimeSpan AlertCooldown { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>FileSystemWatcher 异常断开或溢出后退避重建的初始延迟（默认 1 秒）。</summary>
    public TimeSpan WatcherRebuildInitialDelay { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>FileSystemWatcher 异常退避重建的最大延迟（默认 30 秒）。</summary>
    public TimeSpan WatcherRebuildMaxDelay { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>可选共享暂停控制器。</summary>
    public GuardPauseState? PauseState { get; init; }

    /// <summary>可选 UTC 时钟提供器（用于测试确定性控制冷却与暂停期）。</summary>
    public Func<DateTimeOffset>? UtcNowProvider { get; init; }

    /// <summary>可选离线二进制签名核验委托（用于测试注入，默认使用 AuthenticodeVerifier.VerifyOffline）。</summary>
    public Func<string, SafeFileHandle?, SignatureResult>? SignatureVerifier { get; init; }

    /// <summary>可选自定义 Run 键巡检目标列表（用于测试注入隔离的 HKCU 子键）。</summary>
    public IReadOnlyList<ChokepointRegistryTarget>? RunRegistryTargets { get; init; }

    /// <summary>可选自定义 IFEO 巡检目标列表（用于测试注入隔离的 HKCU 子键）。</summary>
    public IReadOnlyList<ChokepointRegistryTarget>? IfeoRegistryTargets { get; init; }
}

/// <summary>
/// Steam 客户端关键卡口只读主动哨兵。
/// 仅在用户态使用 FileSystemWatcher（32 KiB 缓冲区、500ms 防抖、异常指数退避重建）与只读注册表基线巡检，
/// 严禁打开或读写任何游戏或 steam.exe 进程内存，严禁自动删除或隔离文件。
/// </summary>
internal sealed partial class SteamChokepointWatcher : IDisposable, IAsyncDisposable
{
    internal const int WatcherInternalBufferSize = 32_768;
    private const int MaximumCooldownEntries = 4096;

    private static readonly HashSet<string> SensitivePeExtensions =
        new([".dll", ".drv", ".asi", ".exe"], StringComparer.OrdinalIgnoreCase);

    private static readonly HashSet<string> UiScriptExtensions =
        new([".js", ".html", ".css"], StringComparer.OrdinalIgnoreCase);

    private static readonly HashSet<string> CandidateProxyDllNames =
        new(["wsock32.dll", "version.dll", "versionorg.dll", "winmm.dll", "msacm32.drv", "winhttp.dll", "dinput8.dll", "dbghelp.dll"],
            StringComparer.OrdinalIgnoreCase);

    private static readonly string[] OfficialSteamHosts =
    [
        "steampowered.com",
        "steamcommunity.com",
        "steamstatic.com",
        "akamaihd.net"
    ];

    private static readonly Regex ConstantReturnRegex = new(
        @"return\s*(?<expr>!!?\s*[01]|[01]|true|false)\s*(?:[;,}])",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex SupportAlertCallRegex = new(
        @"ExecuteSteamURL\s*\(\s*[""']steam://open/supportalert[""']\s*\)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex HiddenUrlBarRegex = new(
        @"style\s*:\s*\{\s*display\s*:\s*[""']none[""']\s*\}",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex CssSuppressionRegex = new(
        @"(?:\.URLBar|#ReportItemBtn)[^{]{0,120}\{[^}]{0,512}(?:display\s*:\s*none|visibility\s*:\s*hidden)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
        TimeSpan.FromMilliseconds(150));

    private static readonly Regex DirectRouteValueRegex = new(
        @"^[""']?\s*[:=]\s*[""'](?<url>https?://[^""'<>\s]+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex ScriptCreateRegex = new(
        @"document\s*\.\s*createElement\s*\(\s*[""']script[""']\s*\)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex ScriptSrcUrlRegex = new(
        @"\.src\s*=\s*[""'](?<url>https?://[^""'\s]+)[""']",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(100));

    private readonly SteamChokepointWatcherOptions _options;
    private readonly RuleSet _rules;
    private readonly Dictionary<string, HashRule> _malwareHashRules;
    private readonly string[] _expandedKnownPaths;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly GuardPauseState _pauseState;
    private readonly Func<string, SafeFileHandle?, SignatureResult> _signatureVerifier;
    private readonly IReadOnlyList<ChokepointRegistryTarget> _runTargets;
    private readonly IReadOnlyList<ChokepointRegistryTarget> _ifeoTargets;

    private readonly object _lifecycleSync = new();
    private readonly Dictionary<string, WatchedDirectoryState> _watchers = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, PendingFileChange> _pendingDebounces = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _cooldowns = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _registryBaseline = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _registryPollGate = new(1, 1);

    private IReadOnlyList<string> _activeSteamRoots = [];
    private CancellationTokenSource? _runCts;
    private Task? _registryPollLoopTask;
    private bool _running;
    private bool _disposed;

    /// <summary>当检测到未经清单或可信签名确认的卡口异常或注册表劫持时触发。</summary>
    public event EventHandler<GuardAlertEvent>? AlertRaised;

    /// <summary>使用默认选项初始化 Steam 关键卡口哨兵。</summary>
    public SteamChokepointWatcher() : this(new SteamChokepointWatcherOptions())
    {
    }

    /// <summary>使用指定选项初始化 Steam 关键卡口哨兵。</summary>
    public SteamChokepointWatcher(SteamChokepointWatcherOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
        _rules = options.Rules ?? RuleLoader.LoadActive().Rules;
        _malwareHashRules = _rules.KnownHashes
            .Where(rule => rule.Malware && Validation.IsHexSha256(rule.Sha256))
            .GroupBy(rule => rule.Sha256, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.First(), StringComparer.OrdinalIgnoreCase);
        _expandedKnownPaths = _rules.KnownPathTemplates
            .Select(Environment.ExpandEnvironmentVariables)
            .Where(value => !string.IsNullOrWhiteSpace(value))
            .ToArray();

        _utcNow = options.UtcNowProvider ?? (() => DateTimeOffset.UtcNow);
        _pauseState = options.PauseState ?? new GuardPauseState(_utcNow);
        _signatureVerifier = options.SignatureVerifier ?? AuthenticodeVerifier.VerifyOffline;
        _runTargets = options.RunRegistryTargets ?? DefaultRunRegistryTargets();
        _ifeoTargets = options.IfeoRegistryTargets ?? DefaultIfeoRegistryTargets();

        CaptureRegistryBaseline();
    }

    /// <summary>哨兵是否处于运行监听状态。</summary>
    public bool IsRunning
    {
        get
        {
            lock (_lifecycleSync)
            {
                return _running && !_disposed;
            }
        }
    }

    /// <summary>哨兵当前是否处于静音暂停状态。</summary>
    public bool IsPaused => _pauseState.IsPaused;

    /// <summary>当前暂停截止 UTC 时间（未暂停或已到期则为 null）。</summary>
    public DateTimeOffset? PausedUntilUtc => _pauseState.PausedUntilUtc;

    /// <summary>当前实际挂载的 FileSystemWatcher 数量（用于诊断与测试）。</summary>
    internal int ActiveWatcherCount
    {
        get
        {
            lock (_lifecycleSync)
            {
                return _watchers.Values.Count(state => state.Watcher is not null);
            }
        }
    }

    /// <summary>进入无限期暂停，抑制一切文件与注册表告警事件。</summary>
    public void Pause() => _pauseState.Pause();

    /// <summary>暂停指定时长，到期后自动恢复告警。</summary>
    public void Pause(TimeSpan duration) => _pauseState.PauseFor(duration);

    /// <summary>按指定 UTC 时间同步暂停截止状态。</summary>
    public void PauseUntil(DateTimeOffset? pausedUntilUtc) => _pauseState.PauseUntil(pausedUntilUtc);

    /// <summary>立即解除暂停状态。</summary>
    public void Resume() => _pauseState.Resume();

    /// <summary>启动目录 FileSystemWatcher 监听与只读注册表定时巡检。</summary>
    public void Start()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        lock (_lifecycleSync)
        {
            if (_running)
            {
                return;
            }

            _runCts = new CancellationTokenSource();
            CancellationToken token = _runCts.Token;
            _activeSteamRoots = ResolveSafeSteamRoots(_options.SteamRoots);

            foreach (string steamRoot in _activeSteamRoots)
            {
                AttachWatchersForSteamRootLocked(steamRoot, token);
            }

            _registryPollLoopTask = RunRegistryPollLoopAsync(token);
            _running = true;
        }
    }

    /// <summary>停止所有文件系统监听与注册表定时巡检。</summary>
    public void Stop()
    {
        CancellationTokenSource? cts;
        Task? pollTask;
        List<WatchedDirectoryState> states;
        List<PendingFileChange> debounces;

        lock (_lifecycleSync)
        {
            if (!_running)
            {
                return;
            }

            _running = false;
            cts = _runCts;
            _runCts = null;
            pollTask = _registryPollLoopTask;
            _registryPollLoopTask = null;
            states = [.. _watchers.Values];
            _watchers.Clear();

            debounces = [.. _pendingDebounces.Values];
            _pendingDebounces.Clear();
        }

        try { cts?.Cancel(); } catch { }

        foreach (PendingFileChange pending in debounces)
        {
            pending.Dispose();
        }

        foreach (WatchedDirectoryState state in states)
        {
            state.Dispose();
        }

        if (pollTask is not null)
        {
            try { pollTask.Wait(TimeSpan.FromSeconds(1)); } catch { }
        }

        cts?.Dispose();
    }

    /// <summary>重新捕获当前只读注册表巡检基线。</summary>
    internal void CaptureRegistryBaseline()
    {
        Dictionary<string, string> snapshot = new(StringComparer.OrdinalIgnoreCase);

        foreach (ChokepointRegistryTarget target in _runTargets)
        {
            foreach ((string valueName, string valueData) in ReadRegistryStringValues(target))
            {
                snapshot[BuildRegistryBaselineKey(target, valueName)] = valueData;
            }
        }

        foreach (ChokepointRegistryTarget target in _ifeoTargets)
        {
            foreach ((string valueName, string valueData) in ReadRegistryStringValues(target))
            {
                if (valueName.Equals(SteamConfigurationRepair.IfeoValueName, StringComparison.OrdinalIgnoreCase))
                {
                    snapshot[BuildRegistryBaselineKey(target, valueName)] = valueData;
                }
            }
        }

        lock (_lifecycleSync)
        {
            _registryBaseline.Clear();
            foreach (KeyValuePair<string, string> pair in snapshot)
            {
                _registryBaseline[pair.Key] = pair.Value;
            }
        }
    }

    /// <summary>执行一次轻量只读注册表巡检（核对 Run 键与 IFEO steam.exe Debugger 基线）。</summary>
    public async Task PollRegistryOnceAsync(CancellationToken cancellationToken = default)
    {
        if (_disposed || IsPaused)
        {
            return;
        }

        await _registryPollGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_disposed || IsPaused)
            {
                return;
            }

            Dictionary<string, string> baselineCopy;
            lock (_lifecycleSync)
            {
                baselineCopy = new Dictionary<string, string>(_registryBaseline, StringComparer.OrdinalIgnoreCase);
            }

            foreach (ChokepointRegistryTarget target in _ifeoTargets)
            {
                cancellationToken.ThrowIfCancellationRequested();
                foreach ((string valueName, string valueData) in ReadRegistryStringValues(target))
                {
                    if (!valueName.Equals(SteamConfigurationRepair.IfeoValueName, StringComparison.OrdinalIgnoreCase) ||
                        !SteamConfigurationRepair.IsValidIfeoDebuggerValue(valueData))
                    {
                        continue;
                    }

                    string entryKey = BuildRegistryBaselineKey(target, valueName);
                    if (baselineCopy.TryGetValue(entryKey, out string? previousValue) &&
                        string.Equals(previousValue, valueData, StringComparison.Ordinal))
                    {
                        continue;
                    }

                    string targetDisplay = $"{target.HiveLabel}\\{target.KeyPath}\\{valueName}";
                    string valueHash = Hashing.Sha256Bytes(Encoding.UTF8.GetBytes(valueData));
                    string redactedValue = ScriptSignals.Redact(valueData);

                    Finding finding = new()
                    {
                        RuleId = "STEAM-IFEO-DEBUGGER-HIJACK",
                        Category = FindingCategory.Steam,
                        Severity = FindingSeverity.Critical,
                        Score = 95,
                        TitleText = MessageText.Create("V050.Guard.Alert.IfeoHijackTitle"),
                        DescriptionText = MessageText.Create("V050.Guard.Alert.FindingDescription"),
                        EvidenceText = MessageText.Create("V050.Guard.Alert.IfeoHijackDetail", targetDisplay, redactedValue),
                        Target = targetDisplay,
                        RegistryHive = target.HiveLabel,
                        RegistryView = target.View.ToString(),
                        RegistryKey = target.KeyPath,
                        RegistryValueName = valueName,
                        ConfigurationKind = SteamConfigurationRepair.Ifeo,
                        ConfigurationSnapshot = valueData,
                        IsKnownMalware = false,
                        CanRemediate = false,
                        SuggestedActions = [SuggestedActionKind.RepairSteamConfiguration]
                    };

                    TryRaiseAlert(
                        cooldownTargetKey: targetDisplay,
                        contentFingerprint: valueHash,
                        severity: FindingSeverity.Critical,
                        title: MessageText.Create("V050.Guard.Alert.IfeoHijackTitle"),
                        detail: MessageText.Create("V050.Guard.Alert.IfeoHijackDetail", targetDisplay, redactedValue),
                        targetPath: targetDisplay,
                        finding: finding);
                }
            }

            foreach (ChokepointRegistryTarget target in _runTargets)
            {
                cancellationToken.ThrowIfCancellationRequested();
                foreach ((string valueName, string valueData) in ReadRegistryStringValues(target))
                {
                    string exemptionKeyPath = target.LogicalKeyPathForTesting ?? target.KeyPath;
                    if (SystemScanner.IsLegitimateTrayAutoStartEntry(target.HiveLabel, exemptionKeyPath, valueName, valueData))
                    {
                        // 即使命中托盘豁免条件，仍须核验目标二进制是否命中已知恶意哈希，严防伪装或被替换样本绕过哨兵
                        if (SystemScanner.TryParseLegitimateTrayCommand(valueData, out string trayExePath) &&
                            TryFindMalwareExecutableHash(trayExePath) is { } trayMalwareHash)
                        {
                            EvaluateRunEntryAndAlert(target, valueName, valueData, trayMalwareHash);
                        }

                        continue;
                    }

                    string entryKey = BuildRegistryBaselineKey(target, valueName);
                    if (baselineCopy.TryGetValue(entryKey, out string? previousValue) &&
                        string.Equals(previousValue, valueData, StringComparison.Ordinal))
                    {
                        continue;
                    }

                    EvaluateRunEntryAndAlert(target, valueName, valueData);
                }
            }
        }
        finally
        {
            _registryPollGate.Release();
        }
    }

    /// <summary>触发指定监控目录的异常退避重建流程（内部测试挂钩）。</summary>
    internal void SimulateWatcherErrorForTesting(string directory)
    {
        WatchedDirectoryState? state;
        lock (_lifecycleSync)
        {
            if (!_watchers.TryGetValue(Path.GetFullPath(directory), out state) || _runCts is null)
            {
                return;
            }
        }

        HandleWatcherError(state, new IOException("Simulated watcher failure"));
    }

    /// <summary>直接以只读方式核验单个卡口文件并按需触发告警（同时供防抖到期与直接测试调用）。</summary>
    internal async Task InspectFileOnceAsync(string steamRoot, string filePath, CancellationToken cancellationToken = default)
    {
        if (_disposed || IsPaused)
        {
            return;
        }

        string fullSteamRoot;
        string fullPath;
        try
        {
            fullSteamRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(steamRoot));
            fullPath = Path.GetFullPath(filePath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return;
        }

        if (!ContentDiscovery.IsLocalSafePath(fullSteamRoot) ||
            !ContentDiscovery.IsLocalSafePath(fullPath) ||
            Validation.ContainsReparsePoint(fullPath) ||
            !ContentDiscovery.IsWithin(fullPath, fullSteamRoot) ||
            !File.Exists(fullPath) ||
            Directory.Exists(fullPath))
        {
            return;
        }

        string relative = Path.GetRelativePath(fullSteamRoot, fullPath);
        string normalizedRel = relative.Replace('\\', '/');
        string fileName = Path.GetFileName(fullPath);

        if (normalizedRel.Equals("steam.cfg", StringComparison.OrdinalIgnoreCase))
        {
            await InspectSteamCfgAsync(fullPath, cancellationToken).ConfigureAwait(false);
            return;
        }

        if (normalizedRel.Equals(".cef-enable-remote-debugging", StringComparison.OrdinalIgnoreCase))
        {
            await InspectDebugMarkerAsync(fullPath, cancellationToken).ConfigureAwait(false);
            return;
        }

        SteamPackageCatalog.TryLoadForSteamRoot(fullSteamRoot, out SteamPackageCatalog? catalog);

        if (IsSensitivePeTarget(fullSteamRoot, fullPath))
        {
            await InspectPeTargetAsync(fullSteamRoot, fullPath, normalizedRel, fileName, catalog, cancellationToken).ConfigureAwait(false);
            return;
        }

        if (IsUiScriptTarget(fullSteamRoot, fullPath, normalizedRel))
        {
            await InspectUiScriptAsync(fullPath, normalizedRel, catalog, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task InspectSteamCfgAsync(string fullPath, CancellationToken cancellationToken)
    {
        byte[]? bytes = await TryReadBoundedBytesAsync(fullPath, SteamConfigurationRepair.MaximumBytes, cancellationToken).ConfigureAwait(false);
        if (bytes is null)
        {
            return;
        }

        string sha256 = SteamConfigurationRepair.Hash(bytes);
        HashRule? knownRule = FindMalwareRule(sha256);
        bool isMalware = knownRule is not null;
        bool hasInhibitSettings = SteamConfigurationRepair.TryRepairCfg(bytes, out _, out bool paired);
        if (!isMalware && !hasInhibitSettings)
        {
            return;
        }

        FindingSeverity severity = isMalware ? FindingSeverity.Critical : paired ? FindingSeverity.High : FindingSeverity.Medium;
        int score = isMalware ? 100 : paired ? 85 : 65;

        Finding finding = new()
        {
            RuleId = knownRule?.Id ?? (paired ? "STEAM-CFG-UPDATE-SUPPRESSION-PAIR" : "STEAM-CFG-CONTROL-SETTING"),
            Category = FindingCategory.Steam,
            Severity = severity,
            Score = score,
            TitleText = MessageText.Create("V050.Guard.Alert.SteamCfgTitle"),
            DescriptionText = MessageText.Create("V050.Guard.Alert.FindingDescription"),
            EvidenceText = MessageText.Create("V050.Guard.Alert.SteamCfgDetail", fullPath, sha256),
            Target = fullPath,
            Sha256 = sha256,
            TargetSha256 = sha256,
            ConfigurationKind = SteamConfigurationRepair.Cfg,
            IsKnownMalware = isMalware,
            CanRemediate = false,
            SuggestedActions = [SuggestedActionKind.RepairSteamConfiguration]
        };

        TryRaiseAlert(
            cooldownTargetKey: fullPath,
            contentFingerprint: sha256,
            severity: severity,
            title: MessageText.Create("V050.Guard.Alert.SteamCfgTitle"),
            detail: MessageText.Create("V050.Guard.Alert.SteamCfgDetail", fullPath, sha256),
            targetPath: fullPath,
            finding: finding);
    }

    private async Task InspectDebugMarkerAsync(string fullPath, CancellationToken cancellationToken)
    {
        byte[]? bytes = await TryReadBoundedBytesAsync(fullPath, SteamConfigurationRepair.MaximumBytes, cancellationToken).ConfigureAwait(false);
        if (bytes is null)
        {
            return;
        }

        string sha256 = SteamConfigurationRepair.Hash(bytes);
        Finding finding = new()
        {
            RuleId = "STEAM-DEBUG-MARKER",
            Category = FindingCategory.Steam,
            Severity = FindingSeverity.High,
            Score = 80,
            TitleText = MessageText.Create("V050.Guard.Alert.DebugMarkerTitle"),
            DescriptionText = MessageText.Create("V050.Guard.Alert.FindingDescription"),
            EvidenceText = MessageText.Create("V050.Guard.Alert.DebugMarkerDetail", fullPath, sha256),
            Target = fullPath,
            Sha256 = sha256,
            TargetSha256 = sha256,
            ConfigurationKind = SteamConfigurationRepair.Marker,
            IsKnownMalware = false,
            CanRemediate = false,
            SuggestedActions = [SuggestedActionKind.RepairSteamConfiguration]
        };

        TryRaiseAlert(
            cooldownTargetKey: fullPath,
            contentFingerprint: sha256,
            severity: FindingSeverity.High,
            title: MessageText.Create("V050.Guard.Alert.DebugMarkerTitle"),
            detail: MessageText.Create("V050.Guard.Alert.DebugMarkerDetail", fullPath, sha256),
            targetPath: fullPath,
            finding: finding);
    }

    private async Task InspectPeTargetAsync(
        string fullSteamRoot,
        string fullPath,
        string normalizedRel,
        string fileName,
        SteamPackageCatalog? catalog,
        CancellationToken cancellationToken)
    {
        await using FileStream? stream = await TryOpenWithBriefRetryAsync(fullPath, cancellationToken).ConfigureAwait(false);
        if (stream is null)
        {
            return;
        }

        long length = stream.Length;
        string? sha256 = null;
        HashRule? knownRule = null;
        SignatureResult signature;
        SteamAlertEmbeddedProof? embeddedProof = null;

        bool isRootSteamExe = normalizedRel.Equals("steam.exe", StringComparison.OrdinalIgnoreCase);

        if (length <= SteamPackageArchive.MaximumExtractedFileBytes)
        {
            (sha256, uint crc32) = await ComputeSha256AndCrc32Async(stream, cancellationToken).ConfigureAwait(false);
            knownRule = FindMalwareRule(sha256);

            // 规则包核验白名单（路径 + SHA-256，未撤回）与主/副 .installed 清单均可放行非恶意文件；steam.exe 始终走签名核验
            if (knownRule is null &&
                !isRootSteamExe &&
                (SteamSecurityScanner.IsVerifiedSteamBinaryHash(_rules, fullSteamRoot, fullPath, sha256) ||
                 IsOfficialInstalledMatch(catalog, normalizedRel, length, crc32, includeSecondary: true)))
            {
                return;
            }

            signature = _signatureVerifier(fullPath, stream.SafeFileHandle);
            if (isRootSteamExe)
            {
                bool trustedValve = knownRule is null &&
                                    signature.Status == SignatureStatus.Valid &&
                                    (signature.IsValveSigner || AuthenticodeVerifier.IsTrustedValveSigner(signature.Status, signature.SignerSubject));
                if (trustedValve)
                {
                    return;
                }

                FindingSeverity steamExeSeverity = FindingSeverity.Critical;
                Finding steamExeFinding = new()
                {
                    RuleId = knownRule?.Id ?? "STEAM-CLIENT-BINARY-TAMPERED",
                    Category = FindingCategory.Steam,
                    Severity = steamExeSeverity,
                    Score = 95,
                    TitleText = MessageText.Create("V050.Guard.Alert.ClientBinaryTamperedTitle"),
                    DescriptionText = MessageText.Create("V050.Guard.Alert.FindingDescription"),
                    EvidenceText = MessageText.Create("V050.Guard.Alert.ClientBinaryTamperedDetail", fullPath, signature.DetailText, sha256),
                    Target = fullPath,
                    Sha256 = sha256,
                    IsKnownMalware = knownRule is not null,
                    CanRemediate = false,
                    SuggestedActions = [SuggestedActionKind.RepairSteamConfiguration]
                };

                TryRaiseAlert(
                    cooldownTargetKey: fullPath,
                    contentFingerprint: sha256,
                    severity: steamExeSeverity,
                    title: MessageText.Create("V050.Guard.Alert.ClientBinaryTamperedTitle"),
                    detail: MessageText.Create("V050.Guard.Alert.ClientBinaryTamperedDetail", fullPath, signature.DetailText, sha256),
                    targetPath: fullPath,
                    finding: steamExeFinding);
                return;
            }

            // 合法微软 / Valve / 第三方有效离线签名（非已知恶意哈希）静默放行
            if (knownRule is null && signature.Status == SignatureStatus.Valid)
            {
                return;
            }

            if (knownRule is null && length > 0 && length <= SteamAlertEmbeddedEvidence.MaximumBytes && stream.CanSeek)
            {
                stream.Position = 0;
                embeddedProof = SteamAlertEmbeddedEvidence.Inspect(stream, _rules, cancellationToken);
            }

            // 已知的 Millennium 合法依赖仅在无已知恶意哈希、无内嵌核心证据且 millennium 非重解析点时按合法组件放行
            string millenniumDir = Path.Combine(fullSteamRoot, "millennium");
            if (knownRule is null &&
                embeddedProof is null &&
                fileName.Equals("wsock32.dll", StringComparison.OrdinalIgnoreCase) &&
                Directory.Exists(millenniumDir) &&
                !Validation.ContainsReparsePoint(millenniumDir) &&
                signature.Status is SignatureStatus.Valid or SignatureStatus.Unsigned)
            {
                return;
            }
        }
        else
        {
            signature = _signatureVerifier(fullPath, stream.SafeFileHandle);
            if (signature.Status == SignatureStatus.Valid && !isRootSteamExe)
            {
                return;
            }

            sha256 = await Hashing.Sha256StreamAsync(stream, cancellationToken, maximumBytes: 256L * 1024 * 1024).ConfigureAwait(false);
            knownRule = FindMalwareRule(sha256);
            if (knownRule is null &&
                !isRootSteamExe &&
                SteamSecurityScanner.IsVerifiedSteamBinaryHash(_rules, fullSteamRoot, fullPath, sha256))
            {
                return;
            }

            if (isRootSteamExe &&
                knownRule is null &&
                signature.Status == SignatureStatus.Valid &&
                (signature.IsValveSigner || AuthenticodeVerifier.IsTrustedValveSigner(signature.Status, signature.SignerSubject)))
            {
                return;
            }
        }

        bool confirmedMalware = knownRule is not null || embeddedProof is not null;

        // 未确诊恶意且签名未损坏时，经官方 .crypt/.md5 伴随背书的根目录旧组件或旧版 CEF 目录遗留文件静默跳过，
        // 避免弹出红色高危侧载告警（完整扫描仍会以 Medium 列出供用户手动处理）；确诊恶意始终立即告警。
        if (!confirmedMalware &&
            !isRootSteamExe &&
            catalog is not null &&
            signature.Status is not (SignatureStatus.HashMismatch or SignatureStatus.Untrusted or SignatureStatus.Invalid) &&
            (SteamPackageCatalog.IsVerifiedCryptCompanionBinary(fullSteamRoot, fullPath, catalog) ||
             SteamPackageCatalog.IsLegacyCefUnlistedBinary(fullSteamRoot, fullPath, catalog)))
        {
            return;
        }

        FindingSeverity severity = confirmedMalware ? FindingSeverity.Critical : FindingSeverity.High;
        MessageText title = confirmedMalware
            ? MessageText.Create("V050.Guard.Alert.UnlistedBinaryMalwareTitle")
            : MessageText.Create("V050.Guard.Alert.UnlistedBinaryTitle");
        MessageText detail = MessageText.Create(
            "V050.Guard.Alert.UnlistedBinaryDetail",
            fullPath,
            signature.DetailText,
            sha256 ?? "-");

        string ruleId = knownRule?.Id ??
                        (embeddedProof is not null
                            ? SteamAlertEmbeddedEvidence.RuleId
                            : CandidateProxyDllNames.Contains(fileName)
                                ? "STEAM-PROXY-DLL-PRESENT"
                                : "STEAM-UNLISTED-UNSIGNED-BINARY");

        Finding finding = new()
        {
            RuleId = ruleId,
            Category = FindingCategory.Steam,
            Severity = severity,
            Score = confirmedMalware ? 100 : 82,
            TitleText = title,
            DescriptionText = MessageText.Create("V050.Guard.Alert.FindingDescription"),
            EvidenceText = detail,
            Target = fullPath,
            Sha256 = sha256,
            IsKnownMalware = knownRule is not null,
            CanRemediate = false,
            SuggestedActions = [SuggestedActionKind.ReviewOnly]
        };

        TryRaiseAlert(
            cooldownTargetKey: fullPath,
            contentFingerprint: sha256 ?? signature.Status.ToString(),
            severity: severity,
            title: title,
            detail: detail,
            targetPath: fullPath,
            finding: finding);
    }

    private async Task InspectUiScriptAsync(
        string fullPath,
        string normalizedRel,
        SteamPackageCatalog? catalog,
        CancellationToken cancellationToken)
    {
        byte[]? bytes = await TryReadBoundedBytesAsync(fullPath, SteamConfigurationRepair.MaximumUiFileBytes, cancellationToken).ConfigureAwait(false);
        if (bytes is null)
        {
            return;
        }

        string sha256 = Hashing.Sha256Bytes(bytes);
        HashRule? knownRule = FindMalwareRule(sha256);
        uint crc32 = SteamPackageArchive.ComputeCrc32(bytes);

        if (knownRule is null && IsOfficialInstalledMatch(catalog, normalizedRel, bytes.Length, crc32))
        {
            return;
        }

        string text;
        try
        {
            text = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            if (knownRule is null)
            {
                return;
            }

            text = string.Empty;
        }

        List<string> tamperSignals = [];
        if (knownRule is not null)
        {
            tamperSignals.Add(knownRule.Id);
        }

        string ext = Path.GetExtension(fullPath);
        if (ext.Equals(".css", StringComparison.OrdinalIgnoreCase))
        {
            if (CssSuppressionRegex.IsMatch(text))
            {
                tamperSignals.Add("CSS-URLBar/ReportBtn-Suppression");
            }
        }
        else if (ext.Equals(".js", StringComparison.OrdinalIgnoreCase))
        {
            CollectJsTamperSignals(text, tamperSignals);
        }

        if (tamperSignals.Count == 0)
        {
            return;
        }

        FindingSeverity severity = knownRule is not null ? FindingSeverity.Critical : FindingSeverity.High;
        string summary = string.Join("; ", tamperSignals.Distinct(StringComparer.Ordinal).Take(4));
        MessageText title = MessageText.Create("V050.Guard.Alert.UiTamperedTitle");
        MessageText detail = MessageText.Create("V050.Guard.Alert.UiTamperedDetail", fullPath, summary, sha256);

        Finding finding = new()
        {
            RuleId = knownRule?.Id ?? "STEAM-UI-SEMANTIC-TAMPERING",
            Category = FindingCategory.Steam,
            Severity = severity,
            Score = knownRule is not null ? 100 : 85,
            TitleText = title,
            DescriptionText = MessageText.Create("V050.Guard.Alert.FindingDescription"),
            EvidenceText = detail,
            Target = fullPath,
            Sha256 = sha256,
            IsKnownMalware = knownRule is not null,
            CanRemediate = false,
            SuggestedActions = [SuggestedActionKind.RepairSteamConfiguration]
        };

        TryRaiseAlert(
            cooldownTargetKey: fullPath,
            contentFingerprint: sha256,
            severity: severity,
            title: title,
            detail: detail,
            targetPath: fullPath,
            finding: finding);
    }

    private void CollectJsTamperSignals(string text, List<string> signals)
    {
        if (string.IsNullOrEmpty(text))
        {
            return;
        }

        foreach (string sig in ScriptSignals.Analyze(text))
        {
            signals.Add(sig);
        }

        foreach (StringRule rule in _rules.SuspiciousStrings)
        {
            if (!string.IsNullOrWhiteSpace(rule.Value) &&
                text.Contains(rule.Value, StringComparison.OrdinalIgnoreCase))
            {
                signals.Add(rule.Id);
            }
        }

        foreach (string domain in _rules.KnownDomains)
        {
            if (ContainsDomain(text, domain))
            {
                signals.Add($"Domain:{domain}");
            }
        }

        foreach (string method in new[] { "BMustShowSupportAlertDialog", "BHasActiveSupportAlerts" })
        {
            int idx = text.IndexOf(method, StringComparison.Ordinal);
            if (idx < 0)
            {
                continue;
            }

            string window = text.Substring(idx, Math.Min(420, text.Length - idx));
            Match constant = ConstantReturnRegex.Match(window);
            if (constant.Success && constant.Index <= 260)
            {
                signals.Add($"{method}={constant.Groups["expr"].Value}");
            }
        }

        int actionIdx = text.IndexOf("OnGameActionUserRequest", StringComparison.Ordinal);
        if (actionIdx >= 0)
        {
            string window = text.Substring(actionIdx, Math.Min(1600, text.Length - actionIdx));
            if (SupportAlertCallRegex.IsMatch(window))
            {
                signals.Add("OnGameActionUserRequest->supportalert");
            }
        }

        foreach (Match hidden in HiddenUrlBarRegex.Matches(text).Cast<Match>().Take(20))
        {
            int start = Math.Max(0, hidden.Index - 1000);
            int length = Math.Min(text.Length - start, 2000);
            string window = text.Substring(start, length);
            if (window.Contains("URLBar", StringComparison.OrdinalIgnoreCase) &&
                (window.Contains("bIsSecure", StringComparison.Ordinal) || window.Contains("Browser_NotSecure", StringComparison.Ordinal)))
            {
                signals.Add("URLBar-Hidden");
                break;
            }
        }

        foreach (string routeKey in new[] { "SupportMessages", "HelpAppPage", "HelpFrontPage" })
        {
            int pos = 0;
            while (pos < text.Length)
            {
                int found = text.IndexOf(routeKey, pos, StringComparison.Ordinal);
                if (found < 0)
                {
                    break;
                }

                int suffixStart = found + routeKey.Length;
                string suffix = text.Substring(suffixStart, Math.Min(300, text.Length - suffixStart));
                Match direct = DirectRouteValueRegex.Match(suffix);
                if (direct.Success && IsSuspiciousScriptUri(direct.Groups["url"].Value, allowLoopback: true))
                {
                    signals.Add($"{routeKey}->{direct.Groups["url"].Value}");
                }

                pos = suffixStart;
            }
        }

        if (ScriptCreateRegex.IsMatch(text))
        {
            foreach (Match srcMatch in ScriptSrcUrlRegex.Matches(text).Cast<Match>().Take(20))
            {
                string rawUrl = srcMatch.Groups["url"].Value;
                if (IsSuspiciousScriptUri(rawUrl, allowLoopback: true))
                {
                    signals.Add($"InjectedScript:{rawUrl}");
                    break;
                }
            }
        }
    }

    private string? TryFindMalwareExecutableHash(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath) ||
            !ContentDiscovery.IsLocalSafePath(executablePath) ||
            Validation.ContainsReparsePoint(executablePath) ||
            !File.Exists(executablePath))
        {
            return null;
        }

        try
        {
            using FileStream stream = GuardSafeFile.OpenReadOnly(executablePath);
            if (stream.Length is > 0 and <= 64L * 1024 * 1024)
            {
                string hash = Hashing.Sha256StreamAsync(stream, CancellationToken.None, maximumBytes: 64L * 1024 * 1024)
                    .GetAwaiter()
                    .GetResult();
                if (FindMalwareRule(hash) is not null)
                {
                    return hash;
                }
            }
        }
        catch
        {
        }

        return null;
    }

    private void EvaluateRunEntryAndAlert(
        ChokepointRegistryTarget target,
        string valueName,
        string valueData,
        string? precomputedMalwareExeHash = null)
    {
        bool knownRunName = _rules.KnownRunValueNames.Contains(valueName, StringComparer.OrdinalIgnoreCase);
        bool knownIndicator = ContainsKnownIndicator(valueData);

        string? matchedMalwareExeHash = precomputedMalwareExeHash ??
            TryFindMalwareExecutableHash(ExtractFirstExecutableCandidate(valueData));

        if (!knownRunName && !knownIndicator && matchedMalwareExeHash is null)
        {
            return;
        }

        bool confirmed = (knownRunName && knownIndicator) || matchedMalwareExeHash is not null;
        FindingSeverity severity = confirmed ? FindingSeverity.Critical : FindingSeverity.High;
        string targetDisplay = $"{target.HiveLabel}\\{target.KeyPath}\\{valueName}";
        string valueHash = Hashing.Sha256Bytes(Encoding.UTF8.GetBytes(valueData));
        string redactedValue = ScriptSignals.Redact(valueData);

        Finding finding = new()
        {
            RuleId = "PERSISTENCE-RUN-KNOWN",
            Category = FindingCategory.Persistence,
            Severity = severity,
            Score = confirmed ? 100 : 75,
            TitleText = MessageText.Create("V050.Guard.Alert.RunKeyTitle"),
            DescriptionText = MessageText.Create("V050.Guard.Alert.FindingDescription"),
            EvidenceText = MessageText.Create("V050.Guard.Alert.RunKeyDetail", targetDisplay, redactedValue),
            Target = valueData,
            Sha256 = matchedMalwareExeHash,
            RegistryHive = target.HiveLabel,
            RegistryView = target.View.ToString(),
            RegistryKey = target.KeyPath,
            RegistryValueName = valueName,
            IsKnownMalware = confirmed,
            CanRemediate = false,
            SuggestedActions = [SuggestedActionKind.ReviewOnly]
        };

        TryRaiseAlert(
            cooldownTargetKey: targetDisplay,
            contentFingerprint: valueHash,
            severity: severity,
            title: MessageText.Create("V050.Guard.Alert.RunKeyTitle"),
            detail: MessageText.Create("V050.Guard.Alert.RunKeyDetail", targetDisplay, redactedValue),
            targetPath: targetDisplay,
            finding: finding);
    }

    private void TryRaiseAlert(
        string cooldownTargetKey,
        string contentFingerprint,
        FindingSeverity severity,
        MessageText title,
        MessageText detail,
        string targetPath,
        Finding? finding)
    {
        if (_disposed || IsPaused)
        {
            return;
        }

        DateTimeOffset now = _utcNow();
        string dedupKey = $"{cooldownTargetKey.ToUpperInvariant()}|{contentFingerprint.ToUpperInvariant()}";

        if (_cooldowns.TryGetValue(dedupKey, out DateTimeOffset suppressUntil) && suppressUntil > now)
        {
            return;
        }

        if (_cooldowns.Count >= MaximumCooldownEntries)
        {
            PruneExpiredCooldowns(now);
        }

        _cooldowns[dedupKey] = now.Add(_options.AlertCooldown);

        GuardAlertEvent alert = new(
            AlertId: Guid.NewGuid(),
            Severity: severity,
            TitleText: title,
            DetailText: detail,
            TargetPath: targetPath,
            Finding: finding,
            PartialReport: null,
            DetectedAtUtc: now);

        AlertRaised?.Invoke(this, alert);
    }

    private void PruneExpiredCooldowns(DateTimeOffset now)
    {
        foreach (KeyValuePair<string, DateTimeOffset> entry in _cooldowns)
        {
            if (entry.Value <= now)
            {
                _cooldowns.TryRemove(entry.Key, out _);
            }
        }
    }

    private async Task RunRegistryPollLoopAsync(CancellationToken cancellationToken)
    {
        TimeSpan interval = _options.RegistryPollInterval > TimeSpan.Zero
            ? _options.RegistryPollInterval
            : TimeSpan.FromSeconds(15);

        using PeriodicTimer timer = new(interval);
        try
        {
            while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
            {
                try
                {
                    await PollRegistryOnceAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    break;
                }
                catch
                {
                    // 单次注册表轮询失败不得终止定时守护线程
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private void AttachWatchersForSteamRootLocked(string steamRoot, CancellationToken token)
    {
        TryAddDirectoryWatcherLocked(steamRoot, steamRoot, includeSubdirectories: false, token);

        foreach (string relative in new[] { "bin", "win64" })
        {
            string dir = Path.Combine(steamRoot, relative);
            if (Directory.Exists(dir))
            {
                TryAddDirectoryWatcherLocked(steamRoot, dir, includeSubdirectories: false, token);
            }
        }

        string cefDir = Path.Combine(steamRoot, "bin", "cef");
        if (Directory.Exists(cefDir))
        {
            TryAddDirectoryWatcherLocked(steamRoot, cefDir, includeSubdirectories: true, token);
        }

        foreach (string uiDir in new[] { "steamui", "clientui" })
        {
            string dir = Path.Combine(steamRoot, uiDir);
            if (Directory.Exists(dir))
            {
                TryAddDirectoryWatcherLocked(steamRoot, dir, includeSubdirectories: true, token);
            }
        }

        string resourceDir = Path.Combine(steamRoot, "resource");
        if (Directory.Exists(resourceDir))
        {
            TryAddDirectoryWatcherLocked(steamRoot, resourceDir, includeSubdirectories: false, token);
        }
    }

    private void TryAddDirectoryWatcherLocked(
        string steamRoot,
        string directory,
        bool includeSubdirectories,
        CancellationToken token)
    {
        string fullDir = Path.GetFullPath(directory);
        if (_watchers.ContainsKey(fullDir) ||
            !ContentDiscovery.IsLocalSafePath(fullDir) ||
            Validation.ContainsReparsePoint(fullDir) ||
            !Directory.Exists(fullDir))
        {
            return;
        }

        WatchedDirectoryState state = new(steamRoot, fullDir, includeSubdirectories, token);
        _watchers[fullDir] = state;
        state.Watcher = CreateAndBindWatcher(state);
    }

    private FileSystemWatcher? CreateAndBindWatcher(WatchedDirectoryState state)
    {
        if (!ContentDiscovery.IsLocalSafePath(state.Directory) ||
            Validation.ContainsReparsePoint(state.Directory) ||
            !Directory.Exists(state.Directory))
        {
            return null;
        }

        FileSystemWatcher watcher = new(state.Directory)
        {
            Filter = "*",
            IncludeSubdirectories = state.IncludeSubdirectories,
            InternalBufferSize = WatcherInternalBufferSize,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.CreationTime
        };

        watcher.Created += (_, e) => OnFileSystemEvent(state.SteamRoot, e.FullPath);
        watcher.Changed += (_, e) => OnFileSystemEvent(state.SteamRoot, e.FullPath);
        watcher.Renamed += (_, e) => OnFileSystemEvent(state.SteamRoot, e.FullPath);
        watcher.Error += (_, e) => HandleWatcherError(state, e.GetException());

        watcher.EnableRaisingEvents = true;
        return watcher;
    }

    private void OnFileSystemEvent(string steamRoot, string fullPath)
    {
        if (_disposed || IsPaused || string.IsNullOrWhiteSpace(fullPath))
        {
            return;
        }

        string normalizedFull;
        try
        {
            normalizedFull = Path.GetFullPath(fullPath);
        }
        catch
        {
            return;
        }

        if (!ContentDiscovery.IsLocalSafePath(normalizedFull) || Validation.ContainsReparsePoint(normalizedFull))
        {
            return;
        }

        // 若延迟创建了关键子目录（如 bin / win64 / bin\cef / steamui / clientui / resource），动态补挂监听器
        if (Directory.Exists(normalizedFull))
        {
            TryAttachDynamicSubdirectory(steamRoot, normalizedFull);
            return;
        }

        if (!IsMonitoredChokepointFile(steamRoot, normalizedFull))
        {
            return;
        }

        CancellationToken runToken;
        lock (_lifecycleSync)
        {
            if (!_running || _runCts is null || _disposed)
            {
                return;
            }

            runToken = _runCts.Token;
        }

        for (int attempt = 0; attempt < 4; attempt++)
        {
            if (_disposed || runToken.IsCancellationRequested || IsPaused)
            {
                return;
            }

            PendingFileChange pending = _pendingDebounces.GetOrAdd(
                normalizedFull,
                path => new PendingFileChange(steamRoot, path, runToken));
            if (pending.TrySchedule(_options.DebounceDelay, scheduledGen =>
                ExecuteDebouncedInspectionAsync(pending, scheduledGen, steamRoot, normalizedFull, runToken)))
            {
                break;
            }

            _pendingDebounces.TryRemove(new KeyValuePair<string, PendingFileChange>(normalizedFull, pending));
        }
    }

    private async Task ExecuteDebouncedInspectionAsync(
        PendingFileChange pending,
        long scheduledGeneration,
        string steamRoot,
        string normalizedFull,
        CancellationToken runToken)
    {
        if (!pending.TryCompleteAndDispose(scheduledGeneration))
        {
            return;
        }

        _pendingDebounces.TryRemove(new KeyValuePair<string, PendingFileChange>(normalizedFull, pending));
        if (!runToken.IsCancellationRequested && !_disposed && !IsPaused)
        {
            await InspectFileOnceAsync(steamRoot, normalizedFull, runToken).ConfigureAwait(false);
        }
    }

    private void TryAttachDynamicSubdirectory(string steamRoot, string createdDirectory)
    {
        string fullSteamRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(steamRoot));
        string rel = Path.GetRelativePath(fullSteamRoot, createdDirectory).Replace('\\', '/');
        bool shouldWatch = rel.Equals("bin", StringComparison.OrdinalIgnoreCase) ||
                           rel.Equals("win64", StringComparison.OrdinalIgnoreCase) ||
                           rel.Equals("resource", StringComparison.OrdinalIgnoreCase) ||
                           rel.Equals("bin/cef", StringComparison.OrdinalIgnoreCase) ||
                           rel.Equals("steamui", StringComparison.OrdinalIgnoreCase) ||
                           rel.Equals("clientui", StringComparison.OrdinalIgnoreCase);
        if (!shouldWatch)
        {
            return;
        }

        bool includeSubdirs = rel.Equals("bin/cef", StringComparison.OrdinalIgnoreCase) ||
                              rel.Equals("steamui", StringComparison.OrdinalIgnoreCase) ||
                              rel.Equals("clientui", StringComparison.OrdinalIgnoreCase);

        lock (_lifecycleSync)
        {
            if (!_running || _runCts is null || _disposed)
            {
                return;
            }

            TryAddDirectoryWatcherLocked(fullSteamRoot, createdDirectory, includeSubdirs, _runCts.Token);
        }
    }

    private void HandleWatcherError(WatchedDirectoryState state, Exception? error)
    {
        _ = error;
        CancellationToken token = state.Token;
        if (_disposed || token.IsCancellationRequested)
        {
            return;
        }

        lock (state.Sync)
        {
            if (state.Rebuilding || token.IsCancellationRequested)
            {
                return;
            }

            state.Rebuilding = true;
            try
            {
                state.Watcher?.Dispose();
            }
            catch
            {
            }

            state.Watcher = null;
        }

        _ = Task.Run(async () =>
        {
            TimeSpan delay = _options.WatcherRebuildInitialDelay > TimeSpan.Zero
                ? _options.WatcherRebuildInitialDelay
                : TimeSpan.FromSeconds(1);
            TimeSpan maxDelay = _options.WatcherRebuildMaxDelay >= delay
                ? _options.WatcherRebuildMaxDelay
                : delay;

            while (!token.IsCancellationRequested && !_disposed)
            {
                try
                {
                    await Task.Delay(delay, token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                bool stillRunning;
                lock (_lifecycleSync)
                {
                    stillRunning = _running && !_disposed && _watchers.ContainsKey(state.Directory);
                }

                if (!stillRunning)
                {
                    break;
                }

                try
                {
                    FileSystemWatcher? rebuilt = CreateAndBindWatcher(state);
                    if (rebuilt is not null)
                    {
                        lock (state.Sync)
                        {
                            if (!token.IsCancellationRequested && !_disposed)
                            {
                                state.Watcher = rebuilt;
                                state.Rebuilding = false;
                                break;
                            }

                            rebuilt.Dispose();
                        }
                    }
                }
                catch
                {
                }

                long nextTicks = Math.Min(maxDelay.Ticks, delay.Ticks * 2);
                delay = TimeSpan.FromTicks(nextTicks);
            }
        }, CancellationToken.None);
    }

    private static bool IsMonitoredChokepointFile(string steamRoot, string fullPath)
    {
        string fullSteamRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(steamRoot));
        string rel = Path.GetRelativePath(fullSteamRoot, fullPath).Replace('\\', '/');
        if (rel.Equals("steam.cfg", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(".cef-enable-remote-debugging", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return IsSensitivePeTarget(fullSteamRoot, fullPath) || IsUiScriptTarget(fullSteamRoot, fullPath, rel);
    }

    private static bool IsSensitivePeTarget(string fullSteamRoot, string fullPath)
    {
        string ext = Path.GetExtension(fullPath);
        if (!SensitivePeExtensions.Contains(ext))
        {
            return false;
        }

        string? parent = Path.GetDirectoryName(fullPath);
        if (string.IsNullOrEmpty(parent))
        {
            return false;
        }

        string normParent = Path.TrimEndingDirectorySeparator(Path.GetFullPath(parent));
        if (normParent.Equals(fullSteamRoot, StringComparison.OrdinalIgnoreCase) ||
            normParent.Equals(Path.Combine(fullSteamRoot, "bin"), StringComparison.OrdinalIgnoreCase) ||
            normParent.Equals(Path.Combine(fullSteamRoot, "win64"), StringComparison.OrdinalIgnoreCase) ||
            normParent.Equals(Path.Combine(fullSteamRoot, "steamui"), StringComparison.OrdinalIgnoreCase) ||
            normParent.Equals(Path.Combine(fullSteamRoot, "clientui"), StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string cefRoot = Path.Combine(fullSteamRoot, "bin", "cef");
        if (normParent.Equals(cefRoot, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (ContentDiscovery.IsWithin(normParent, cefRoot))
        {
            string? grandParent = Path.GetDirectoryName(normParent);
            return grandParent is not null &&
                   Path.TrimEndingDirectorySeparator(grandParent).Equals(cefRoot, StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    private static bool IsUiScriptTarget(string fullSteamRoot, string fullPath, string normalizedRel)
    {
        if (normalizedRel.Equals("resource/webkit.css", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string ext = Path.GetExtension(fullPath);
        if (!UiScriptExtensions.Contains(ext))
        {
            return false;
        }

        return ContentDiscovery.IsWithin(fullPath, Path.Combine(fullSteamRoot, "steamui")) ||
               ContentDiscovery.IsWithin(fullPath, Path.Combine(fullSteamRoot, "clientui"));
    }

    private static bool IsOfficialInstalledMatch(
        SteamPackageCatalog? catalog,
        string normalizedRel,
        long fileLength,
        uint crc32,
        bool includeSecondary = false)
    {
        if (catalog is not { HasVerifiedInstalledIndex: true }) return false;
        // PE 卡口允许副 .installed（历史/跨架构，已通过 SHA-1 自校验）兜底放行；UI 脚本仍只认主索引
        SteamInstalledFileEntry? entry;
        bool found = includeSecondary
            ? catalog.TryGetAnyInstalledEntry(normalizedRel, out entry, out _)
            : catalog.TryGetInstalledEntry(normalizedRel, out entry);
        return found &&
               entry is not null &&
               !entry.IsDirectory &&
               entry.Size == fileLength &&
               entry.Size <= SteamPackageArchive.MaximumExtractedFileBytes &&
               crc32 == entry.Crc32;
    }

    private HashRule? FindMalwareRule(string sha256) =>
        _malwareHashRules.TryGetValue(sha256, out HashRule? rule) ? rule : null;

    private bool ContainsKnownIndicator(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        return _rules.KnownProcessNames.Any(name => value.Contains(name, StringComparison.OrdinalIgnoreCase)) ||
               _rules.KnownRunValueNames.Any(name => value.Contains(name, StringComparison.OrdinalIgnoreCase)) ||
               _rules.KnownTaskNames.Any(name => value.Contains(name, StringComparison.OrdinalIgnoreCase)) ||
               _rules.KnownDomains.Any(domain => ContainsDomain(value, domain)) ||
               _expandedKnownPaths.Any(path => value.Contains(path, StringComparison.OrdinalIgnoreCase)) ||
               _rules.SuspiciousStrings.Any(rule => !string.IsNullOrWhiteSpace(rule.Value) &&
                                                    value.Contains(rule.Value, StringComparison.OrdinalIgnoreCase));
    }

    private static bool ContainsDomain(string text, string domain)
    {
        int start = 0;
        while (start <= text.Length - domain.Length)
        {
            int index = text.IndexOf(domain, start, StringComparison.OrdinalIgnoreCase);
            if (index < 0)
            {
                return false;
            }

            bool left = index == 0 || text[index - 1] == '.' || !IsDomainCharacter(text[index - 1]);
            int end = index + domain.Length;
            bool right = end == text.Length || !IsDomainCharacter(text[end]);
            if (left && right)
            {
                return true;
            }

            start = index + 1;
        }

        return false;
    }

    private static bool IsDomainCharacter(char value) => char.IsAsciiLetterOrDigit(value) || value is '-' or '.';

    private static bool IsSuspiciousScriptUri(string rawUrl, bool allowLoopback)
    {
        if (!Uri.TryCreate(rawUrl.TrimEnd('.', ',', ';', ')', ']', '}'), UriKind.Absolute, out Uri? uri) ||
            uri.Scheme is not ("http" or "https") ||
            uri.UserInfo.Length != 0)
        {
            return false;
        }

        string host = uri.IdnHost;
        bool isLoopback = uri.IsLoopback ||
                          host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
                          (IPAddress.TryParse(host, out IPAddress? address) && IPAddress.IsLoopback(address));
        if (isLoopback)
        {
            return allowLoopback;
        }

        return !OfficialSteamHosts.Any(official =>
            host.Equals(official, StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith("." + official, StringComparison.OrdinalIgnoreCase));
    }

    private static string? ExtractFirstExecutableCandidate(string command)
    {
        if (string.IsNullOrWhiteSpace(command) || command.Length > 32_768)
        {
            return null;
        }

        try
        {
            string expanded = Environment.ExpandEnvironmentVariables(command.Trim()).Trim();
            if (expanded.Length == 0)
            {
                return null;
            }

            if (expanded[0] == '"')
            {
                int close = expanded.IndexOf('"', 1);
                return close > 1 ? expanded[1..close].Trim() : null;
            }

            int exeEnd = expanded.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            if (exeEnd > 0)
            {
                int end = exeEnd + 4;
                if (end == expanded.Length || char.IsWhiteSpace(expanded[end]))
                {
                    return expanded[..end].Trim();
                }
            }

            int firstSpace = expanded.IndexOfAny([' ', '\t']);
            return firstSpace > 0 ? expanded[..firstSpace] : expanded;
        }
        catch
        {
            return null;
        }
    }

    private static async Task<FileStream?> TryOpenWithBriefRetryAsync(string fullPath, CancellationToken cancellationToken)
    {
        for (int attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                return GuardSafeFile.OpenReadOnly(fullPath);
            }
            catch (Win32Exception ex) when (ex.NativeErrorCode == 32 && attempt == 0)
            {
                await Task.Delay(80, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception or ArgumentException)
            {
                return null;
            }
        }

        return null;
    }

    private static async Task<byte[]?> TryReadBoundedBytesAsync(string fullPath, int maximumBytes, CancellationToken cancellationToken)
    {
        await using FileStream? stream = await TryOpenWithBriefRetryAsync(fullPath, cancellationToken).ConfigureAwait(false);
        if (stream is null || stream.Length > maximumBytes)
        {
            return null;
        }

        byte[] bytes = new byte[checked((int)stream.Length)];
        if (bytes.Length > 0)
        {
            await stream.ReadExactlyAsync(bytes, cancellationToken).ConfigureAwait(false);
        }

        GuardSafeFile.ValidateOpenHandle(stream.SafeFileHandle, fullPath);
        return bytes;
    }

    private static async Task<(string Sha256, uint Crc32)> ComputeSha256AndCrc32Async(Stream stream, CancellationToken cancellationToken)
    {
        using IncrementalHash hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        uint crc = 0xFFFFFFFFu;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
        try
        {
            while (true)
            {
                int read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                hasher.AppendData(buffer, 0, read);
                crc = GuardSafeFile.UpdateCrc32(crc, buffer.AsSpan(0, read));
            }

            return (Convert.ToHexString(hasher.GetHashAndReset()), crc ^ 0xFFFFFFFFu);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    /// <summary>纯注册表与常规安装目录发现 Steam 根目录，严禁打开或遍历任何 steam.exe/游戏进程。</summary>
    internal static IReadOnlyList<string> DiscoverSteamRootsWithoutProcessInspection()
    {
        HashSet<string> roots = new(StringComparer.OrdinalIgnoreCase);

        void TryAdd(RegistryKey hive, string subKey, string valueName)
        {
            try
            {
                using RegistryKey? key = hive.OpenSubKey(subKey, writable: false);
                if (key?.GetValue(valueName) is string raw)
                {
                    TryAddPath(raw);
                }
            }
            catch
            {
            }
        }

        void TryAddPath(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                return;
            }

            try
            {
                string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(raw.Replace('/', Path.DirectorySeparatorChar)));
                if (Directory.Exists(full) && ContentDiscovery.IsLocalSafePath(full) && !Validation.ContainsReparsePoint(full))
                {
                    roots.Add(full);
                }
            }
            catch
            {
            }
        }

        TryAdd(Registry.CurrentUser, @"Software\Valve\Steam", "SteamPath");
        TryAdd(Registry.LocalMachine, @"Software\Valve\Steam", "InstallPath");
        TryAdd(Registry.LocalMachine, @"Software\WOW6432Node\Valve\Steam", "InstallPath");
        TryAddPath(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Steam"));
        TryAddPath(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Steam"));

        return roots.Order(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private static IReadOnlyList<string> ResolveSafeSteamRoots(IReadOnlyList<string>? configuredRoots)
    {
        IEnumerable<string> rawCandidates = configuredRoots ?? DiscoverSteamRootsWithoutProcessInspection();
        HashSet<string> results = new(StringComparer.OrdinalIgnoreCase);
        foreach (string raw in rawCandidates)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            try
            {
                string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(raw));
                if (Directory.Exists(full) && ContentDiscovery.IsLocalSafePath(full) && !Validation.ContainsReparsePoint(full))
                {
                    results.Add(full);
                }
            }
            catch
            {
            }
        }

        return results.Order(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private static IReadOnlyList<ChokepointRegistryTarget> DefaultRunRegistryTargets() =>
    [
        new(RegistryHive.CurrentUser, RegistryView.Default, @"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU"),
        new(RegistryHive.CurrentUser, RegistryView.Default, @"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU")
    ];

    private static IReadOnlyList<ChokepointRegistryTarget> DefaultIfeoRegistryTargets() =>
    [
        new(RegistryHive.LocalMachine, RegistryView.Registry64, SteamConfigurationRepair.IfeoKeyPath, "HKLM"),
        new(RegistryHive.LocalMachine, RegistryView.Registry32, SteamConfigurationRepair.IfeoKeyPath, "HKLM32")
    ];

    private static IReadOnlyList<(string ValueName, string ValueData)> ReadRegistryStringValues(ChokepointRegistryTarget target)
    {
        List<(string, string)> results = [];
        try
        {
            using RegistryKey baseKey = RegistryKey.OpenBaseKey(target.Hive, target.View);
            using RegistryKey? key = baseKey.OpenSubKey(target.KeyPath, writable: false);
            if (key is null)
            {
                return results;
            }

            foreach (string name in key.GetValueNames().Take(4096))
            {
                if (key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string text)
                {
                    results.Add((name, text));
                }
            }
        }
        catch
        {
        }

        return results;
    }

    private static string BuildRegistryBaselineKey(ChokepointRegistryTarget target, string valueName) =>
        $"{target.HiveLabel}|{target.View}|{target.KeyPath}|{valueName}";

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        Stop();
        _registryPollGate.Dispose();
    }

    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }

    private sealed class WatchedDirectoryState(
        string steamRoot,
        string directory,
        bool includeSubdirectories,
        CancellationToken token) : IDisposable
    {
        public string SteamRoot { get; } = steamRoot;
        public string Directory { get; } = directory;
        public bool IncludeSubdirectories { get; } = includeSubdirectories;
        public CancellationToken Token { get; } = token;
        public object Sync { get; } = new();
        public FileSystemWatcher? Watcher { get; set; }
        public bool Rebuilding { get; set; }

        public void Dispose()
        {
            lock (Sync)
            {
                try { Watcher?.Dispose(); } catch { }
                Watcher = null;
            }
        }
    }

    private sealed class PendingFileChange(string steamRoot, string fullPath, CancellationToken runToken) : IDisposable
    {
        private readonly object _sync = new();
        private CancellationTokenSource? _timerCts;
        private long _generation;
        private bool _disposed;

        public string SteamRoot { get; } = steamRoot;
        public string FullPath { get; } = fullPath;

        public bool TrySchedule(TimeSpan delay, Func<long, Task> callback)
        {
            CancellationTokenSource cts;
            CancellationToken timerToken;
            long generation;
            lock (_sync)
            {
                if (_disposed || runToken.IsCancellationRequested)
                {
                    return false;
                }

                _timerCts?.Cancel();
                _timerCts?.Dispose();
                try
                {
                    cts = CancellationTokenSource.CreateLinkedTokenSource(runToken);
                    timerToken = cts.Token;
                }
                catch (ObjectDisposedException)
                {
                    _timerCts = null;
                    return false;
                }

                _timerCts = cts;
                generation = ++_generation;
            }

            _ = Task.Run(async () =>
            {
                try
                {
                    await Task.Delay(delay, timerToken).ConfigureAwait(false);
                    if (!timerToken.IsCancellationRequested)
                    {
                        await callback(generation).ConfigureAwait(false);
                    }
                }
                catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException)
                {
                }
                catch
                {
                }
            }, CancellationToken.None);

            return true;
        }

        public bool TryCompleteAndDispose(long expectedGeneration)
        {
            lock (_sync)
            {
                if (_disposed || expectedGeneration != _generation)
                {
                    return false;
                }

                _disposed = true;
                try { _timerCts?.Cancel(); } catch { }
                _timerCts?.Dispose();
                _timerCts = null;
                return true;
            }
        }

        public void Dispose()
        {
            lock (_sync)
            {
                if (_disposed)
                {
                    return;
                }

                _disposed = true;
                try { _timerCts?.Cancel(); } catch { }
                _timerCts?.Dispose();
                _timerCts = null;
            }
        }
    }
}
