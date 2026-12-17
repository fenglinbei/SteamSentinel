using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using SteamSentinel.App.Services;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.App.Guard;

/// <summary>创意工坊与已适配游戏 Mod 目录增量预检守护配置。</summary>
internal sealed record WorkshopIncrementalWatcherOptions
{
    /// <summary>自定义待监听的 steamapps\workshop\content 根目录列表；为 null 时只读发现。</summary>
    public IReadOnlyList<string>? WorkshopContentRoots { get; init; }

    /// <summary>自定义待监听的游戏 Mods / 插件根目录列表；为 null 时只读发现。</summary>
    public IReadOnlyList<string>? ModRoots { get; init; }

    /// <summary>写入静默稳定等待窗口（默认 3 秒且大小不变；测试可注入如 150ms）。</summary>
    public TimeSpan QuietStabilityPeriod { get; init; } = TimeSpan.FromSeconds(3);

    /// <summary>去重待扫描队列容量上限（默认 64）。</summary>
    public int MaximumQueueSize { get; init; } = 64;

    /// <summary>同一告警目标冷却去重时长（默认 5 分钟）。</summary>
    public TimeSpan AlertCooldown { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>主窗口忙碌让行时的轮询等待间隔（默认 250ms）。</summary>
    public TimeSpan BusyYieldPollInterval { get; init; } = TimeSpan.FromMilliseconds(250);

    /// <summary>可选共享暂停控制器。</summary>
    public GuardPauseState? PauseState { get; init; }

    /// <summary>可选 UTC 时钟提供器。</summary>
    public Func<DateTimeOffset>? UtcNowProvider { get; init; }

    /// <summary>主界面正在执行用户主动扫描时的让行判断回调（返回 true 时延后派发后台 Worker）。</summary>
    public Func<bool>? ShouldYield { get; init; }

    /// <summary>串行低优先级目标扫描委托，接收待预检的 Mod/工坊条目目录路径并返回扫描报告。</summary>
    public required Func<string, CancellationToken, Task<ScanReport>> ScanTargetAsync { get; init; }
}

/// <summary>
/// Steam 创意工坊与已适配游戏 Mod 目录增量只读预检守护器。
/// 按 &lt;AppId&gt;\&lt;WorkshopId&gt; 或顶层 Mod 子目录聚合变更，忽略 .tmp/.part/downloading 临时文件与重解析点，
/// 静默稳定期过后入队（最多 64 个去重），串行低优先级派发给隔离扫描回调；仅发现强恶意证据时触发 AlertRaised，绝不后台删除源文件。
/// </summary>
internal sealed partial class WorkshopIncrementalWatcher : IDisposable, IAsyncDisposable
{
    private const int WatcherInternalBufferSize = 32_768;
    private const int MaximumSnapshotEntries = 5000;
    private const int MaximumStabilityReschedules = 20;

    private static readonly Regex LibraryPathRegex = new(
        "\\\"path\\\"\\s*\\\"(?<path>(?:\\\\.|[^\\\"])*)\\\"",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(100));

    private static readonly HashSet<string> IgnoredTempExtensions =
        new([".tmp", ".part", ".downloading", ".crdownload", ".download"], StringComparer.OrdinalIgnoreCase);

    private readonly WorkshopIncrementalWatcherOptions _options;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly GuardPauseState _pauseState;

    private readonly object _lifecycleSync = new();
    private readonly object _queueSync = new();
    private readonly List<FileSystemWatcher> _watchers = [];
    private readonly ConcurrentDictionary<string, PendingTargetStability> _pendingTargets = new(StringComparer.OrdinalIgnoreCase);
    private readonly Queue<string> _scanQueue = new();
    private readonly HashSet<string> _queuedTargetSet = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _alertCooldowns = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _queueSignal = new(0);

    private CancellationTokenSource? _runCts;
    private Task? _consumerTask;
    private bool _running;
    private bool _disposed;

    /// <summary>当扫描结果发现确认恶意样本（IsKnownMalware）或高危以上（Severity &gt;= High）证据时触发。</summary>
    public event EventHandler<GuardAlertEvent>? AlertRaised;

    /// <summary>通过配置选项初始化工坊与 Mod 增量预检守护器。</summary>
    public WorkshopIncrementalWatcher(WorkshopIncrementalWatcherOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.ScanTargetAsync);
        if (options.MaximumQueueSize is < 1 or > 64)
        {
            throw new ArgumentOutOfRangeException(nameof(options.MaximumQueueSize), "去重扫描队列上限必须在 1..64 之间。");
        }

        _options = options;
        _utcNow = options.UtcNowProvider ?? (() => DateTimeOffset.UtcNow);
        _pauseState = options.PauseState ?? new GuardPauseState(_utcNow);
    }

    /// <summary>便捷构造函数：直接注入异步扫描回调与可选目录列表。</summary>
    public WorkshopIncrementalWatcher(
        Func<string, CancellationToken, Task<ScanReport>> scanTargetAsync,
        IReadOnlyList<string>? workshopContentRoots = null,
        IReadOnlyList<string>? modRoots = null,
        TimeSpan? quietStabilityPeriod = null,
        Func<bool>? shouldYield = null,
        GuardPauseState? pauseState = null)
        : this(new WorkshopIncrementalWatcherOptions
        {
            ScanTargetAsync = scanTargetAsync,
            WorkshopContentRoots = workshopContentRoots,
            ModRoots = modRoots,
            QuietStabilityPeriod = quietStabilityPeriod ?? TimeSpan.FromSeconds(3),
            ShouldYield = shouldYield,
            PauseState = pauseState
        })
    {
    }

    /// <summary>守护器当前是否处于运行状态。</summary>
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

    /// <summary>守护器当前是否处于暂停静音状态。</summary>
    public bool IsPaused => _pauseState.IsPaused;

    /// <summary>当前暂停到期 UTC 时间（未暂停或已过期则为 null）。</summary>
    public DateTimeOffset? PausedUntilUtc => _pauseState.PausedUntilUtc;

    /// <summary>当前去重待扫描队列长度。</summary>
    public int PendingQueueCount
    {
        get
        {
            lock (_queueSync)
            {
                return _scanQueue.Count;
            }
        }
    }

    /// <summary>进入无限期暂停，暂停期间跳过增量预检触发与告警派发。</summary>
    public void Pause() => _pauseState.Pause();

    /// <summary>暂停指定时长，到期后自动恢复。</summary>
    public void Pause(TimeSpan duration) => _pauseState.PauseFor(duration);

    /// <summary>同步设置暂停截止 UTC 时间。</summary>
    public void PauseUntil(DateTimeOffset? pausedUntilUtc) => _pauseState.PauseUntil(pausedUntilUtc);

    /// <summary>立即解除暂停状态。</summary>
    public void Resume() => _pauseState.Resume();

    /// <summary>构造生产环境使用的低优先级隔离沙箱扫描委托（BelowNormal ArchiveWorkerClient）。</summary>
    public static Func<string, CancellationToken, Task<ScanReport>> BuildBelowNormalWorkerDelegate(
        ArchiveWorkerClient workerClient,
        Func<ScanLimitSettings?>? scanLimitsProvider = null)
    {
        ArgumentNullException.ThrowIfNull(workerClient);
        return async (targetPath, cancellationToken) =>
        {
            ScanLimitSettings? limits = scanLimitsProvider?.Invoke();
            ScanOptions baseOptions = new()
            {
                Mode = ScanMode.Quick,
                IncludeSystem = false,
                IncludeSteam = false,
                IncludeWorkshop = false,
                IncludeRelatedContent = false,
                IncludeDownloadLocations = false,
                IncludeExecutionHistory = false,
                InspectArchives = true,
                InspectDeepSignatures = true,
                UseAmsi = ScanEnhancements.AmsiAvailable,
                PerformanceMode = ScanPerformanceMode.LowImpact,
                MaximumParallelFiles = 1,
                CustomRoots = [Path.GetFullPath(targetPath)],
                ExcludedRoots = [AppPaths.MachineStateRoot, AppPaths.TemporaryRoot, AppPaths.WorkerTemporaryRoot, AppContext.BaseDirectory]
            };

            ScanOptions effectiveOptions = limits is not null ? limits.Apply(baseOptions) : baseOptions;
            return await workerClient.RunAsync(
                effectiveOptions,
                passwordCallback: static (req, _) => Task.FromResult(new ArchivePasswordResponse(req.RequestId, Cancelled: true, null, false)),
                progress: null,
                cancellationToken: cancellationToken,
                resourceCallback: null,
                priorityClass: System.Diagnostics.ProcessPriorityClass.BelowNormal).ConfigureAwait(false);
        };
    }

    /// <summary>启动创意工坊与 Mod 目录监听及串行扫描消费循环。</summary>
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

            (IReadOnlyList<string> workshopRoots, IReadOnlyList<string> modRoots) = ResolveWatchRoots();
            foreach (string root in workshopRoots)
            {
                AttachWatcherLocked(root, isWorkshopContentRoot: true, token);
            }

            foreach (string root in modRoots)
            {
                AttachWatcherLocked(root, isWorkshopContentRoot: false, token);
            }

            _consumerTask = RunConsumerLoopAsync(token);
            _running = true;
        }
    }

    /// <summary>停止所有目录监听与扫描消费线程。</summary>
    public void Stop()
    {
        CancellationTokenSource? cts;
        Task? consumerTask;
        List<FileSystemWatcher> watchers;
        List<PendingTargetStability> pending;

        lock (_lifecycleSync)
        {
            if (!_running)
            {
                return;
            }

            _running = false;
            cts = _runCts;
            _runCts = null;
            consumerTask = _consumerTask;
            _consumerTask = null;

            watchers = [.. _watchers];
            _watchers.Clear();

            pending = [.. _pendingTargets.Values];
            _pendingTargets.Clear();
        }

        lock (_queueSync)
        {
            _scanQueue.Clear();
            _queuedTargetSet.Clear();
        }

        try { cts?.Cancel(); } catch { }

        foreach (PendingTargetStability item in pending)
        {
            item.Dispose();
        }

        foreach (FileSystemWatcher watcher in watchers)
        {
            try { watcher.Dispose(); } catch { }
        }

        if (consumerTask is not null)
        {
            try { consumerTask.Wait(TimeSpan.FromSeconds(2)); } catch { }
        }

        cts?.Dispose();
    }

    private void AttachWatcherLocked(string rootDirectory, bool isWorkshopContentRoot, CancellationToken token)
    {
        if (!ContentDiscovery.IsLocalSafePath(rootDirectory) ||
            Validation.ContainsReparsePoint(rootDirectory) ||
            !Directory.Exists(rootDirectory))
        {
            return;
        }

        string fullRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(rootDirectory));
        FileSystemWatcher watcher = new(fullRoot)
        {
            Filter = "*",
            IncludeSubdirectories = true,
            InternalBufferSize = WatcherInternalBufferSize,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.CreationTime
        };

        watcher.Created += (_, e) => OnWatchEvent(fullRoot, isWorkshopContentRoot, e.FullPath, token);
        watcher.Changed += (_, e) => OnWatchEvent(fullRoot, isWorkshopContentRoot, e.FullPath, token);
        watcher.Renamed += (_, e) => OnWatchEvent(fullRoot, isWorkshopContentRoot, e.FullPath, token);
        watcher.EnableRaisingEvents = true;

        _watchers.Add(watcher);
    }

    private void OnWatchEvent(string rootDirectory, bool isWorkshopContentRoot, string changedPath, CancellationToken token)
    {
        if (_disposed || token.IsCancellationRequested || IsPaused || string.IsNullOrWhiteSpace(changedPath))
        {
            return;
        }

        string fullChanged;
        try
        {
            fullChanged = Path.GetFullPath(changedPath);
        }
        catch
        {
            return;
        }

        if (IsIgnoredTemporaryOrUnsafePath(rootDirectory, fullChanged))
        {
            return;
        }

        if (!TryResolveAggregatedTarget(rootDirectory, isWorkshopContentRoot, fullChanged, out string targetPath))
        {
            return;
        }

        if (!ContentDiscovery.IsLocalSafePath(targetPath) || Validation.ContainsReparsePoint(targetPath))
        {
            return;
        }

        PendingTargetStability stability = _pendingTargets.GetOrAdd(
            targetPath,
            path => new PendingTargetStability(path, token));
        stability.ResetAndSchedule(
            _options.QuietStabilityPeriod,
            () => HandleStabilityTimerAsync(stability, token));
    }

    private async Task HandleStabilityTimerAsync(PendingTargetStability stability, CancellationToken token)
    {
        if (_disposed || token.IsCancellationRequested)
        {
            _pendingTargets.TryRemove(stability.TargetPath, out _);
            stability.Dispose();
            return;
        }

        if (IsPaused)
        {
            _pendingTargets.TryRemove(stability.TargetPath, out _);
            stability.Dispose();
            return;
        }

        if (!ContentDiscovery.IsLocalSafePath(stability.TargetPath) ||
            Validation.ContainsReparsePoint(stability.TargetPath) ||
            (!Directory.Exists(stability.TargetPath) && !File.Exists(stability.TargetPath)))
        {
            _pendingTargets.TryRemove(stability.TargetPath, out _);
            stability.Dispose();
            return;
        }

        TargetSizeSnapshot current = CaptureTargetSnapshot(stability.TargetPath);
        if (current.HasLockedFile || current.FileCount == 0 || stability.HasChangedSinceLastCheck(current))
        {
            if (stability.IncrementCheckCount() <= MaximumStabilityReschedules)
            {
                stability.UpdateSnapshot(current);
                stability.ScheduleNextCheck(
                    _options.QuietStabilityPeriod,
                    () => HandleStabilityTimerAsync(stability, token));
                return;
            }
        }

        _pendingTargets.TryRemove(stability.TargetPath, out _);
        stability.Dispose();

        if (current.FileCount > 0 && !IsPaused && !token.IsCancellationRequested)
        {
            EnqueueTargetDeduplicated(stability.TargetPath);
        }

        await Task.CompletedTask.ConfigureAwait(false);
    }

    internal bool TryEnqueueTarget(string targetPath)
    {
        bool added = false;
        lock (_queueSync)
        {
            if (_queuedTargetSet.Contains(targetPath))
            {
                return false;
            }

            if (_scanQueue.Count >= _options.MaximumQueueSize)
            {
                return false;
            }

            _queuedTargetSet.Add(targetPath);
            _scanQueue.Enqueue(targetPath);
            added = true;
        }

        if (added)
        {
            _queueSignal.Release();
        }

        return added;
    }

    private void EnqueueTargetDeduplicated(string targetPath) => _ = TryEnqueueTarget(targetPath);

    private async Task RunConsumerLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                await _queueSignal.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            string? targetPath = null;
            lock (_queueSync)
            {
                if (_scanQueue.Count > 0)
                {
                    targetPath = _scanQueue.Dequeue();
                    _queuedTargetSet.Remove(targetPath);
                }
            }

            if (string.IsNullOrEmpty(targetPath))
            {
                continue;
            }

            // 主窗口执行用户扫描期间让行，避免并发 Worker 争抢系统资源
            while (_options.ShouldYield?.Invoke() == true && !cancellationToken.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(_options.BusyYieldPollInterval, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
            }

            if (_disposed || cancellationToken.IsCancellationRequested || IsPaused)
            {
                continue;
            }

            if (!ContentDiscovery.IsLocalSafePath(targetPath) ||
                Validation.ContainsReparsePoint(targetPath) ||
                (!Directory.Exists(targetPath) && !File.Exists(targetPath)))
            {
                continue;
            }

            ScanReport report;
            try
            {
                report = await _options.ScanTargetAsync(targetPath, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch
            {
                continue;
            }

            if (_disposed || cancellationToken.IsCancellationRequested || IsPaused)
            {
                continue;
            }

            EvaluateReportAndAlert(targetPath, report);
        }
    }

    private void EvaluateReportAndAlert(string targetPath, ScanReport report)
    {
        Finding[] strongFindings = report.Findings
            .Where(f => f.Category != FindingCategory.Coverage &&
                        (f.IsKnownMalware || f.Severity >= FindingSeverity.High))
            .OrderByDescending(f => f.IsKnownMalware)
            .ThenByDescending(f => f.Severity)
            .ThenByDescending(f => f.Score)
            .ToArray();

        if (strongFindings.Length == 0)
        {
            return;
        }

        Finding primary = strongFindings[0];
        FindingSeverity effectiveSeverity = primary.Severity >= FindingSeverity.High
            ? primary.Severity
            : FindingSeverity.High;

        DateTimeOffset now = _utcNow();
        string fingerprint = $"{primary.RuleId}|{primary.Sha256 ?? primary.Target}";
        string dedupKey = $"{targetPath.ToUpperInvariant()}|{fingerprint.ToUpperInvariant()}";

        if (_alertCooldowns.TryGetValue(dedupKey, out DateTimeOffset suppressUntil) && suppressUntil > now)
        {
            return;
        }

        _alertCooldowns[dedupKey] = now.Add(_options.AlertCooldown);

        string displayName = Path.GetFileName(Path.TrimEndingDirectorySeparator(targetPath));
        if (string.IsNullOrWhiteSpace(displayName))
        {
            displayName = targetPath;
        }

        MessageText title = MessageText.Create("V050.Guard.Alert.WorkshopTitle", displayName);
        MessageText detail = MessageText.Create(
            "V050.Guard.Alert.WorkshopDetail",
            strongFindings.Length,
            primary.RuleId,
            primary.Target);

        GuardAlertEvent alert = new(
            AlertId: Guid.NewGuid(),
            Severity: effectiveSeverity,
            TitleText: title,
            DetailText: detail,
            TargetPath: targetPath,
            Finding: primary,
            PartialReport: report,
            DetectedAtUtc: now);

        AlertRaised?.Invoke(this, alert);
    }

    internal static bool TryResolveAggregatedTarget(
        string rootDirectory,
        bool isWorkshopContentRoot,
        string changedFullPath,
        out string aggregatedTarget)
    {
        aggregatedTarget = string.Empty;
        string normalizedRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(rootDirectory));
        if (!ContentDiscovery.IsWithin(changedFullPath, normalizedRoot) ||
            changedFullPath.Equals(normalizedRoot, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string relative = Path.GetRelativePath(normalizedRoot, changedFullPath);
        string[] segments = relative.Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries);

        if (isWorkshopContentRoot)
        {
            if (segments.Length < 2 ||
                !ContentDiscovery.IsNumericId(segments[0]) ||
                !ContentDiscovery.IsNumericId(segments[1]))
            {
                return false;
            }

            aggregatedTarget = Path.Combine(normalizedRoot, segments[0], segments[1]);
            return true;
        }

        if (segments.Length == 0)
        {
            return false;
        }

        aggregatedTarget = Path.Combine(normalizedRoot, segments[0]);
        return true;
    }

    internal static bool IsIgnoredTemporaryOrUnsafePath(string rootDirectory, string fullPath)
    {
        if (!ContentDiscovery.IsLocalSafePath(fullPath) || Validation.ContainsReparsePoint(fullPath))
        {
            return true;
        }

        string fileName = Path.GetFileName(fullPath);
        if (string.IsNullOrWhiteSpace(fileName) ||
            fileName.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase) ||
            fileName.Equals("thumbs.db", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string ext = Path.GetExtension(fileName);
        if (IgnoredTempExtensions.Contains(ext))
        {
            return true;
        }

        string relative = Path.GetRelativePath(rootDirectory, fullPath);
        string[] segments = relative.Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries);
        foreach (string segment in segments)
        {
            if (segment.Equals("downloading", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static TargetSizeSnapshot CaptureTargetSnapshot(string targetPath)
    {
        if (File.Exists(targetPath) && !Directory.Exists(targetPath))
        {
            if (IsIgnoredTemporaryOrUnsafePath(Path.GetDirectoryName(targetPath) ?? targetPath, targetPath))
            {
                return new TargetSizeSnapshot(0, 0, 0, HasLockedFile: false);
            }

            try
            {
                FileInfo info = new(targetPath);
                bool locked = IsFileWriteLocked(targetPath);
                return new TargetSizeSnapshot(info.Length, 1, info.LastWriteTimeUtc.Ticks, locked);
            }
            catch
            {
                return new TargetSizeSnapshot(0, 0, 0, HasLockedFile: true);
            }
        }

        if (!Directory.Exists(targetPath))
        {
            return new TargetSizeSnapshot(0, 0, 0, HasLockedFile: false);
        }

        long totalBytes = 0;
        int fileCount = 0;
        long maxWriteTicks = 0;
        bool hasLocked = false;

        Stack<string> pending = new();
        pending.Push(targetPath);

        while (pending.Count > 0 && fileCount < MaximumSnapshotEntries)
        {
            string currentDir = pending.Pop();
            if (!ContentDiscovery.IsLocalSafePath(currentDir) || Validation.ContainsReparsePoint(currentDir))
            {
                continue;
            }

            IEnumerable<string> entries;
            try
            {
                entries = Directory.EnumerateFileSystemEntries(currentDir);
            }
            catch
            {
                hasLocked = true;
                continue;
            }

            foreach (string entry in entries)
            {
                if (fileCount >= MaximumSnapshotEntries)
                {
                    break;
                }

                try
                {
                    FileAttributes attrs = File.GetAttributes(entry);
                    if ((attrs & FileAttributes.ReparsePoint) != 0 && Validation.IsRedirectingReparsePoint(entry))
                    {
                        continue;
                    }

                    if ((attrs & FileAttributes.Directory) != 0)
                    {
                        if (!Path.GetFileName(entry).Equals("downloading", StringComparison.OrdinalIgnoreCase))
                        {
                            pending.Push(entry);
                        }

                        continue;
                    }

                    if (IsIgnoredTemporaryOrUnsafePath(targetPath, entry))
                    {
                        continue;
                    }

                    FileInfo fileInfo = new(entry);
                    totalBytes += fileInfo.Length;
                    fileCount++;
                    long writeTicks = fileInfo.LastWriteTimeUtc.Ticks;
                    if (writeTicks > maxWriteTicks)
                    {
                        maxWriteTicks = writeTicks;
                    }

                    if (!hasLocked && fileCount <= 64 && IsFileWriteLocked(entry))
                    {
                        hasLocked = true;
                    }
                }
                catch
                {
                    hasLocked = true;
                }
            }
        }

        return new TargetSizeSnapshot(totalBytes, fileCount, maxWriteTicks, hasLocked);
    }

    private static bool IsFileWriteLocked(string filePath)
    {
        try
        {
            using FileStream stream = new(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            return false;
        }
        catch (IOException)
        {
            return true;
        }
        catch
        {
            return false;
        }
    }

    private (IReadOnlyList<string> WorkshopContentRoots, IReadOnlyList<string> ModRoots) ResolveWatchRoots()
    {
        if (_options.WorkshopContentRoots is not null || _options.ModRoots is not null)
        {
            return (
                NormalizeSafeDirectories(_options.WorkshopContentRoots ?? []),
                NormalizeSafeDirectories(_options.ModRoots ?? []));
        }

        SteamLayout layout = DiscoverLayoutWithoutProcessInspection();
        List<string> workshopContentRoots = [];
        foreach (string library in layout.LibraryRoots)
        {
            string contentDir = Path.Combine(library, "steamapps", "workshop", "content");
            if (Directory.Exists(contentDir) && ContentDiscovery.IsLocalSafePath(contentDir) && !Validation.ContainsReparsePoint(contentDir))
            {
                workshopContentRoots.Add(contentDir);
            }
        }

        IEnumerable<string> modCandidates = layout.ContentRoots
            .Where(item => item.Kind is "mod" or "plugin")
            .Select(item => item.Path);

        return (
            NormalizeSafeDirectories(workshopContentRoots),
            NormalizeSafeDirectories(modCandidates));
    }

    private static SteamLayout DiscoverLayoutWithoutProcessInspection()
    {
        SteamLayout layout = new();
        IReadOnlyList<string> steamRoots = SteamChokepointWatcher.DiscoverSteamRootsWithoutProcessInspection();
        layout.SteamRoots.AddRange(steamRoots);

        HashSet<string> libraries = new(StringComparer.OrdinalIgnoreCase);
        foreach (string steamRoot in steamRoots)
        {
            libraries.Add(steamRoot);
            string vdf = Path.Combine(steamRoot, "steamapps", "libraryfolders.vdf");
            if (!File.Exists(vdf) || !ContentDiscovery.IsLocalSafePath(vdf) || Validation.ContainsReparsePoint(vdf))
            {
                continue;
            }

            try
            {
                if (new FileInfo(vdf).Length > 2 * 1024 * 1024)
                {
                    continue;
                }

                string text = File.ReadAllText(vdf);
                foreach (Match match in LibraryPathRegex.Matches(text))
                {
                    string raw = Regex.Unescape(match.Groups["path"].Value);
                    string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(raw.Replace('/', Path.DirectorySeparatorChar)));
                    if (Directory.Exists(full) && ContentDiscovery.IsLocalSafePath(full) && !Validation.ContainsReparsePoint(full))
                    {
                        libraries.Add(full);
                    }
                }
            }
            catch
            {
            }
        }

        layout.LibraryRoots.AddRange(libraries.Order(StringComparer.OrdinalIgnoreCase));
        ContentDiscovery.Populate(layout);
        return layout;
    }

    private static IReadOnlyList<string> NormalizeSafeDirectories(IEnumerable<string> candidates)
    {
        HashSet<string> unique = new(StringComparer.OrdinalIgnoreCase);
        foreach (string candidate in candidates)
        {
            if (string.IsNullOrWhiteSpace(candidate))
            {
                continue;
            }

            try
            {
                string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(candidate));
                if (Directory.Exists(full) && ContentDiscovery.IsLocalSafePath(full) && !Validation.ContainsReparsePoint(full))
                {
                    unique.Add(full);
                }
            }
            catch
            {
            }
        }

        return unique.Order(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        Stop();
        _queueSignal.Dispose();
    }

    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }

    private readonly record struct TargetSizeSnapshot(long TotalBytes, int FileCount, long MaxWriteTicks, bool HasLockedFile);

    private sealed class PendingTargetStability(string targetPath, CancellationToken runToken) : IDisposable
    {
        private readonly object _sync = new();
        private CancellationTokenSource? _timerCts;
        private TargetSizeSnapshot _lastSnapshot;
        private bool _hasSnapshot;
        private int _checkCount;
        private bool _disposed;

        public string TargetPath { get; } = targetPath;

        public void ResetAndSchedule(TimeSpan delay, Func<Task> callback)
        {
            lock (_sync)
            {
                _checkCount = 0;
                _lastSnapshot = CaptureTargetSnapshot(TargetPath);
                _hasSnapshot = true;
            }

            ScheduleNextCheck(delay, callback);
        }

        public void ScheduleNextCheck(TimeSpan delay, Func<Task> callback)
        {
            CancellationTokenSource cts;
            lock (_sync)
            {
                if (_disposed || runToken.IsCancellationRequested)
                {
                    return;
                }

                _timerCts?.Cancel();
                _timerCts?.Dispose();
                cts = CancellationTokenSource.CreateLinkedTokenSource(runToken);
                _timerCts = cts;
            }

            _ = Task.Run(async () =>
            {
                try
                {
                    await Task.Delay(delay, cts.Token).ConfigureAwait(false);
                    if (!cts.Token.IsCancellationRequested)
                    {
                        await callback().ConfigureAwait(false);
                    }
                }
                catch (OperationCanceledException)
                {
                }
                catch
                {
                }
            }, CancellationToken.None);
        }

        public bool HasChangedSinceLastCheck(TargetSizeSnapshot current)
        {
            lock (_sync)
            {
                if (!_hasSnapshot)
                {
                    return true;
                }

                return current.TotalBytes != _lastSnapshot.TotalBytes ||
                       current.FileCount != _lastSnapshot.FileCount ||
                       current.MaxWriteTicks != _lastSnapshot.MaxWriteTicks;
            }
        }

        public void UpdateSnapshot(TargetSizeSnapshot snapshot)
        {
            lock (_sync)
            {
                _lastSnapshot = snapshot;
                _hasSnapshot = true;
            }
        }

        public int IncrementCheckCount()
        {
            lock (_sync)
            {
                return ++_checkCount;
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
