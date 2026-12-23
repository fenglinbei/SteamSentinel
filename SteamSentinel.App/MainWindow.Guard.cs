using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;
using SteamSentinel.App.Dialogs;
using SteamSentinel.App.Guard;
using SteamSentinel.App.Localization;
using SteamSentinel.App.Services;
using SteamSentinel.App.ViewModels;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Steam;

namespace SteamSentinel.App;

public partial class MainWindow
{
    private const int WmWindowPosChanging = 0x0046;
    private const uint SwpShowWindow = 0x0040;
    private const uint SwpNoActivate = 0x0010;

    private GuardPauseState _guardPauseState = null!;

    private string _guardSettingsPath = GuardSettingsStore.DefaultPath;
    private GuardSettings _guardSettings = new();
    private ShellIntegrationService? _guardShellService;
    private TraySentinelHost? _trayHost;
    private SteamChokepointWatcher? _chokepointWatcher;
    private WorkshopIncrementalWatcher? _workshopWatcher;
    private GuardAlertWindow? _activeAlertWindow;
    private DispatcherTimer? _trayDailyUpdateTimer;
    private HwndSource? _trayColdStartHookSource;

    private bool _interactiveGuardRuntimeEnabled;
    private bool _enableSystemTrayHost = true;
    private bool _suppressInteractiveGuardStartup;
    private bool _pendingTrayColdStartHide;
    private bool _isTrayColdStart;
    private bool _explicitExitRequested;
    private string? _pendingInspectTargetPath;
    private DateTimeOffset? _lastTrayRuleUpdateAttemptUtc;
    private Func<DateTimeOffset> _guardUtcNowProvider = () => DateTimeOffset.UtcNow;
    private Func<string, CancellationToken, Task<ScanReport>>? _customInspectRunnerForTesting;
    private Action<GuardAlertEvent>? _onGuardAlertPresentedForTesting;

    /// <summary>当前主窗口持有的主动守护配置快照。</summary>
    internal GuardSettings CurrentGuardSettings => _guardSettings;

    /// <summary>当前是否处于守护暂停状态。</summary>
    internal bool IsGuardPaused => _guardPauseState.IsPaused;

    internal TraySentinelHost? TrayHostForTesting => _trayHost;
    internal GuardAlertWindow? ActiveAlertWindowForTesting => _activeAlertWindow;
    internal bool IsChokepointWatcherRunning => _chokepointWatcher is { IsRunning: true };
    internal bool IsWorkshopWatcherRunning => _workshopWatcher is { IsRunning: true };
    internal bool IsExplicitExitRequested => _explicitExitRequested;

    private void InitializeGuardIntegration()
    {
        _guardPauseState = new GuardPauseState(() => _guardUtcNowProvider());
        _guardSettings = GuardSettingsStore.Read(_guardSettingsPath).Settings;
        _guardPauseState.PauseUntil(_guardSettings.PausedUntilUtc);

        if (Application.Current is App { IsInteractiveRuntime: true, AdministratorWindowRequested: false } app)
        {
            _interactiveGuardRuntimeEnabled = true;
            _guardShellService = new ShellIntegrationService();

            if (app.IsTrayStartup)
            {
                _isTrayColdStart = true;
                _pendingTrayColdStartHide = true;
                ShowInTaskbar = false;
                ShowActivated = false;
                WindowState = WindowState.Minimized;
            }

            if (app.InitialInspectTargetPath is { Length: > 0 } initialInspect)
            {
                _pendingInspectTargetPath = initialInspect;
            }
        }

        LanguageSettingsTabView?.ConfigureGuardServices(
            guardSettingsPath: _guardSettingsPath,
            shellIntegrationService: _guardShellService,
            onGuardSettingsSaved: OnGuardSettingsSavedFromUi,
            syncShellStateOnLoad: _interactiveGuardRuntimeEnabled);
    }

    /// <summary>注入隔离的守护设置、外壳集成与扫描/告警测试桩（供自动化 UI 测试使用）。</summary>
    internal void ConfigureGuardServicesForTesting(
        string? guardSettingsPath = null,
        ShellIntegrationService? shellIntegrationService = null,
        bool? enableInteractiveGuardRuntime = null,
        bool? enableSystemTray = null,
        Func<string, CancellationToken, Task<ScanReport>>? customInspectRunner = null,
        Func<DateTimeOffset>? utcNowProvider = null,
        Action<GuardAlertEvent>? onGuardAlertPresented = null,
        bool suppressInteractiveGuardStartup = true)
    {
        _suppressInteractiveGuardStartup = suppressInteractiveGuardStartup;

        if (!string.IsNullOrWhiteSpace(guardSettingsPath))
        {
            _guardSettingsPath = guardSettingsPath;
        }

        if (shellIntegrationService is not null)
        {
            _guardShellService = shellIntegrationService;
        }

        if (enableInteractiveGuardRuntime.HasValue)
        {
            _interactiveGuardRuntimeEnabled = enableInteractiveGuardRuntime.Value;
        }

        if (enableSystemTray.HasValue)
        {
            _enableSystemTrayHost = enableSystemTray.Value;
        }

        if (customInspectRunner is not null)
        {
            _customInspectRunnerForTesting = customInspectRunner;
        }

        if (utcNowProvider is not null)
        {
            _guardUtcNowProvider = utcNowProvider;
        }

        if (onGuardAlertPresented is not null)
        {
            _onGuardAlertPresentedForTesting = onGuardAlertPresented;
        }

        _guardSettings = GuardSettingsStore.Read(_guardSettingsPath).Settings;
        _guardPauseState.PauseUntil(_guardSettings.PausedUntilUtc);

        LanguageSettingsTabView?.ConfigureGuardServices(
            guardSettingsPath: _guardSettingsPath,
            shellIntegrationService: _guardShellService,
            onGuardSettingsSaved: OnGuardSettingsSavedFromUi,
            syncShellStateOnLoad: _guardShellService is not null);
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        if (_pendingTrayColdStartHide && PresentationSource.FromVisual(this) is HwndSource source)
        {
            _trayColdStartHookSource = source;
            source.AddHook(TrayColdStartWndProcHook);
        }
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (ShouldMinimizeToTrayOnClosing())
        {
            e.Cancel = true;
            Hide();
            return;
        }

        base.OnClosing(e);
    }

    protected override void OnClosed(EventArgs e)
    {
        base.OnClosed(e);
        DisposeGuardRuntime();
    }

    /// <summary>判断当前关闭请求是否应拦截并隐藏到托盘（测试构造与显式彻底退出永不阻塞关闭）。</summary>
    internal bool ShouldMinimizeToTrayOnClosing()
    {
        bool appExplicitExit = Application.Current is App { IsExplicitExitRequested: true };
        bool adminWindow = Application.Current is App { AdministratorWindowRequested: true };
        return _interactiveGuardRuntimeEnabled &&
               !_explicitExitRequested &&
               !appExplicitExit &&
               !_closeWhenIdle &&
               !adminWindow &&
               _guardSettings.GuardEnabled &&
               _guardSettings.MinimizeToTrayOnClose;
    }

    private bool InitializeGuardInteractiveStartupIfNeeded()
    {
        if (_suppressInteractiveGuardStartup || !_interactiveGuardRuntimeEnabled)
        {
            return false;
        }

        if (Application.Current is App { IsInteractiveRuntime: true, AdministratorWindowRequested: false } app)
        {
            app.RegisterLiveIpcCommandHandler(cmd => _ = HandleSingleInstanceCommandAsync(cmd));
        }

        if (_pendingTrayColdStartHide)
        {
            CompleteTrayColdStartHide();
        }

        SynchronizeGuardRuntimeState();

        if (_isTrayColdStart)
        {
            StartTrayDailyRuleUpdateTimer();
            _ = Dispatcher.BeginInvoke(new Func<Task>(() => TryRunDailyTrayRuleUpdateAsync()));
        }

        return _isTrayColdStart;
    }

    private async Task RunPendingGuardStartupActionsAsync()
    {
        if (_windowClosed || _suppressInteractiveGuardStartup)
        {
            return;
        }

        if (!_busy && !string.IsNullOrWhiteSpace(_pendingInspectTargetPath))
        {
            string target = _pendingInspectTargetPath;
            _pendingInspectTargetPath = null;
            await ExecuteInspectTargetAsync(target);
        }
    }

    private void CompleteTrayColdStartHide()
    {
        _pendingTrayColdStartHide = false;
        if (_trayColdStartHookSource is not null)
        {
            _trayColdStartHookSource.RemoveHook(TrayColdStartWndProcHook);
            _trayColdStartHookSource = null;
        }

        Hide();
        WindowState = WindowState.Normal;
        ShowInTaskbar = true;
        ShowActivated = true;
    }

    private IntPtr TrayColdStartWndProcHook(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == WmWindowPosChanging && _pendingTrayColdStartHide && lParam != IntPtr.Zero)
        {
            // --tray 冷启动期间剥离首次 Show() 的 SWP_SHOWWINDOW 标志，确保屏幕与任务栏零闪烁。
            NativeWindowPos pos = Marshal.PtrToStructure<NativeWindowPos>(lParam);
            pos.flags = (pos.flags & ~SwpShowWindow) | SwpNoActivate;
            Marshal.StructureToPtr(pos, lParam, fDeleteOld: false);
        }

        return IntPtr.Zero;
    }

    private void OnGuardSettingsSavedFromUi(GuardSettings updated)
    {
        _guardSettings = updated;
        _guardPauseState.PauseUntil(updated.PausedUntilUtc);
        SynchronizeGuardRuntimeState();
    }

    /// <summary>按当前守护配置与交互运行态同步启停托盘宿主与两个本地只读哨兵。</summary>
    internal void SynchronizeGuardRuntimeState()
    {
        if (_windowClosed)
        {
            return;
        }

        if (!_interactiveGuardRuntimeEnabled)
        {
            StopAndDisposeWatchers();
            DisposeTrayHost();
            return;
        }

        bool needsTrayHost = _guardSettings.GuardEnabled || _isTrayColdStart;
        if (needsTrayHost)
        {
            EnsureTrayHostCreated();
            _trayHost?.UpdateState(
                _guardSettings.GuardEnabled,
                _guardPauseState.IsPaused,
                _guardSettings.AutoStartTray);
        }
        else
        {
            DisposeTrayHost();
        }

        if (_guardSettings.GuardEnabled && !_suppressInteractiveGuardStartup)
        {
            if (_guardSettings.WatchSteamChokepoints)
            {
                EnsureChokepointWatcherStarted();
            }
            else
            {
                StopAndDisposeChokepointWatcher();
            }

            if (_guardSettings.WatchWorkshopDownloads)
            {
                EnsureWorkshopWatcherStarted();
            }
            else
            {
                StopAndDisposeWorkshopWatcher();
            }

            StartTrayDailyRuleUpdateTimer();
        }
        else
        {
            StopAndDisposeWatchers();
        }
    }

    private void EnsureTrayHostCreated()
    {
        if (_trayHost is not null)
        {
            return;
        }

        TraySentinelHost host = new(
            enableSystemTray: _enableSystemTrayHost,
            guardEnabled: _guardSettings.GuardEnabled,
            isPaused: _guardPauseState.IsPaused,
            autoStartEnabled: _guardSettings.AutoStartTray);

        host.OpenMainWindowRequested += (_, _) => ShowAndActivateFromTray();
        host.QuickScanRequested += async (_, _) =>
        {
            ShowAndActivateFromTray();
            if (!_busy)
            {
                await StartScanAsync(ScanMode.Quick, []);
            }
        };
        host.CheckUpdatesRequested += async (_, _) => await CheckUpdatesFromTrayAsync();
        host.PauseToggledRequested += (_, requestPause) => ToggleGuardPauseFromTray(requestPause);
        host.AutoStartToggledRequested += (_, enabled) => ToggleAutoStartFromTray(enabled);
        host.ExitRequested += (_, _) => RequestExplicitTrayExit();
        host.ContextMenu.Opened += (_, _) =>
        {
            _trayHost?.UpdateState(
                _guardSettings.GuardEnabled,
                _guardPauseState.IsPaused,
                _guardSettings.AutoStartTray);
        };

        _trayHost = host;
    }

    private void EnsureChokepointWatcherStarted()
    {
        if (_chokepointWatcher is { IsRunning: true })
        {
            return;
        }

        StopAndDisposeChokepointWatcher();
        try
        {
            SteamChokepointWatcher watcher = new(new SteamChokepointWatcherOptions
            {
                Rules = _coordinator.Rules,
                PauseState = _guardPauseState
            });
            watcher.AlertRaised += OnWatcherAlertRaised;
            watcher.Start();
            _chokepointWatcher = watcher;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppErrorLog.Write("StartSteamChokepointWatcher", ex);
        }
    }

    private void EnsureWorkshopWatcherStarted()
    {
        if (_workshopWatcher is { IsRunning: true })
        {
            return;
        }

        StopAndDisposeWorkshopWatcher();
        try
        {
            Func<string, CancellationToken, Task<ScanReport>> scanDelegate =
                WorkshopIncrementalWatcher.BuildBelowNormalWorkerDelegate(_workerClient, () => _scanLimits);
            WorkshopIncrementalWatcher watcher = new(new WorkshopIncrementalWatcherOptions
            {
                ShouldYield = () => _busy,
                PauseState = _guardPauseState,
                ScanTargetAsync = scanDelegate
            });
            watcher.AlertRaised += OnWatcherAlertRaised;
            watcher.Start();
            _workshopWatcher = watcher;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppErrorLog.Write("StartWorkshopIncrementalWatcher", ex);
        }
    }

    private void OnWatcherAlertRaised(object? sender, GuardAlertEvent alert)
    {
        if (_windowClosed || Dispatcher.HasShutdownStarted)
        {
            return;
        }

        if (Dispatcher.CheckAccess())
        {
            HandleGuardAlertRaised(alert);
        }
        else
        {
            Dispatcher.BeginInvoke(() => HandleGuardAlertRaised(alert));
        }
    }

    /// <summary>在 UI 线程弹出或刷新右下角无抢焦点红色预警卡。</summary>
    internal void HandleGuardAlertRaised(GuardAlertEvent alert)
    {
        ArgumentNullException.ThrowIfNull(alert);
        if (_windowClosed)
        {
            return;
        }

        if (_onGuardAlertPresentedForTesting is not null)
        {
            _onGuardAlertPresentedForTesting(alert);
            return;
        }

        if (_activeAlertWindow is null)
        {
            GuardAlertWindow card = new(alert);
            card.ReviewRequested += (_, evt) => LoadGuardAlertForReview(evt);
            card.Dismissed += (_, _) => { };
            card.Closed += (_, _) =>
            {
                if (ReferenceEquals(_activeAlertWindow, card))
                {
                    _activeAlertWindow = null;
                }
            };
            _activeAlertWindow = card;
        }
        else
        {
            _activeAlertWindow.UpdateAlert(alert);
        }

        _activeAlertWindow.ShowNonActivating();
    }

    /// <summary>
    /// 响应预警卡“立即查看并处置”：激活主窗，载入发现报告并定位置顶对应项，
    /// 仅在符合自动可处置条件时预设勾选（绝不自动触发 Broker 删除）。
    /// </summary>
    internal void LoadGuardAlertForReview(GuardAlertEvent alert, bool activateWindow = true)
    {
        ArgumentNullException.ThrowIfNull(alert);
        if (_windowClosed)
        {
            return;
        }

        if (activateWindow && CanPresentWindowSurface())
        {
            ShowAndActivateFromTray();
        }

        if (MainTabs is not null)
        {
            MainTabs.SelectedIndex = 0;
        }

        if (ResultTabs is not null)
        {
            ResultTabs.SelectedIndex = 0;
        }

        ScanReport report = BuildAlertReviewReport(alert);
        LoadReportIntoMainTable(report);
        PinAndSelectAlertFinding(alert);

        if (FooterText is not null)
        {
            FooterText.Text = DisplayText.Format("V050.Tray.AlertLoadedFooter", alert.TargetPath);
        }
    }

    /// <summary>处理单实例命名管道命令（显示主窗或执行右键沙箱预检）。</summary>
    internal async Task<bool> HandleSingleInstanceCommandAsync(
        SingleInstanceCommand command,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(command);
        if (_windowClosed)
        {
            return false;
        }

        if (command.Command == SingleInstanceCommandKind.Show)
        {
            if (CanPresentWindowSurface())
            {
                ShowAndActivateFromTray();
            }
            return true;
        }

        if (command.Command == SingleInstanceCommandKind.Inspect)
        {
            if (!SingleInstanceIpc.TryValidateInspectTargetPath(command.TargetPath, out string safePath) ||
                (!File.Exists(safePath) && !Directory.Exists(safePath)))
            {
                if (CanPresentWindowSurface())
                {
                    ShowAndActivateFromTray();
                }

                if (FooterText is not null)
                {
                    FooterText.Text = DisplayText.Format("V050.Tray.InspectRejected", command.TargetPath ?? string.Empty);
                }

                return false;
            }

            if (CanPresentWindowSurface())
            {
                ShowAndActivateFromTray();
            }

            if (MainTabs is not null)
            {
                MainTabs.SelectedIndex = 0;
            }

            if (ResultTabs is not null)
            {
                ResultTabs.SelectedIndex = 0;
            }

            if (_busy)
            {
                _pendingInspectTargetPath = safePath;
                if (FooterText is not null)
                {
                    FooterText.Text = DisplayText.Format("V050.Tray.InspectStartedFooter", safePath);
                }
                return true;
            }

            return await ExecuteInspectTargetAsync(safePath, cancellationToken);
        }

        return false;
    }

    /// <summary>托盘常驻期间按每日至多一次节流策略静默检查签名规则更新。</summary>
    internal async Task<UpdateCheckResult?> TryRunDailyTrayRuleUpdateAsync(
        DateTimeOffset? nowOverride = null,
        CancellationToken cancellationToken = default)
    {
        if (_windowClosed)
        {
            return null;
        }

        NetworkSettings settings = NetworkSettingsStore.Read(_networkSettingsPath).Settings;
        if (settings.UpdateMode != NetworkUpdateMode.AutoRulesAndNotifyApp)
        {
            return null;
        }

        DateTimeOffset now = nowOverride ?? _guardUtcNowProvider();
        if (settings.LastRuleSyncUtc is { } lastSync && now - lastSync < TimeSpan.FromHours(24))
        {
            return null;
        }

        if (_lastTrayRuleUpdateAttemptUtc is { } lastAttempt && now - lastAttempt < TimeSpan.FromHours(24))
        {
            return null;
        }

        _lastTrayRuleUpdateAttemptUtc = now;
        UpdateCheckResult? result = await CheckForUpdatesInBackgroundAsync(cancellationToken);
        if (result is { RulesUpdated: true })
        {
            RestartChokepointWatcherForUpdatedRules();
        }

        return result;
    }

    /// <summary>切换托盘暂停 1 小时或立即恢复监听，并原子持久化与同步界面状态。</summary>
    internal void ToggleGuardPauseFromTray(bool pauseOneHour)
    {
        if (_windowClosed)
        {
            return;
        }

        DateTimeOffset? newPausedUntil = null;
        if (pauseOneHour)
        {
            _guardPauseState.PauseFor(TimeSpan.FromHours(1));
            newPausedUntil = _guardUtcNowProvider().Add(TimeSpan.FromHours(1));
            _guardPauseState.PauseUntil(newPausedUntil);
        }
        else
        {
            _guardPauseState.Resume();
        }

        GuardSettings updated = _guardSettings with { PausedUntilUtc = newPausedUntil };
        try
        {
            GuardSettingsStore.Save(updated, _guardSettingsPath);
            _guardSettings = updated;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            AppErrorLog.Write("SaveTrayPauseState", ex);
            _guardSettings = updated;
        }

        _trayHost?.UpdateState(_guardSettings.GuardEnabled, _guardPauseState.IsPaused, _guardSettings.AutoStartTray);
        LanguageSettingsTabView?.ReloadGuardSettingsState();

        if (FooterText is not null)
        {
            FooterText.Text = DisplayText.Get(pauseOneHour ? "V050.Tray.PauseSyncedFooter" : "V050.Tray.ResumeSyncedFooter");
        }
    }

    /// <summary>从托盘菜单切换开机自动守护，同步更新 ShellIntegrationService 与 GuardSettingsStore。</summary>
    internal void ToggleAutoStartFromTray(bool enabled)
    {
        if (_windowClosed)
        {
            return;
        }

        try
        {
            ShellIntegrationService? shellService = _guardShellService;
            if (shellService is null && Application.Current is App { IsInteractiveRuntime: true })
            {
                shellService = new ShellIntegrationService();
                _guardShellService = shellService;
            }
            if (shellService is null)
            {
                return;
            }
            shellService.ApplyAutoStart(enabled);

            GuardSettings updated = _guardSettings with { AutoStartTray = enabled };
            GuardSettingsStore.Save(updated, _guardSettingsPath);
            _guardSettings = updated;
            _trayHost?.UpdateState(_guardSettings.GuardEnabled, _guardPauseState.IsPaused, _guardSettings.AutoStartTray);
            LanguageSettingsTabView?.ReloadGuardSettingsState();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or InvalidOperationException)
        {
            AppErrorLog.Write("ToggleTrayAutoStart", ex);
            _trayHost?.UpdateState(_guardSettings.GuardEnabled, _guardPauseState.IsPaused, _guardSettings.AutoStartTray);
        }
    }

    /// <summary>从托盘菜单“彻底退出”：销毁哨兵与托盘宿主并安全关闭主窗口及应用。</summary>
    internal void RequestExplicitTrayExit()
    {
        _explicitExitRequested = true;
        if (Application.Current is App app)
        {
            app.RequestExplicitExit();
        }

        if (_busy && _operationCommitted)
        {
            ShowAndActivateFromTray();
            Close();
            return;
        }

        if (_busy)
        {
            _closeWhenIdle = true;
            _scanCancellation?.Cancel();
            return;
        }

        DisposeGuardRuntime();
        Close();
    }

    private async Task CheckUpdatesFromTrayAsync()
    {
        if (_windowClosed)
        {
            return;
        }

        try
        {
            if (LanguageSettingsTabView is not null)
            {
                UpdateCheckResult? result = await LanguageSettingsTabView.CheckUpdatesNowAsync();
                if (result is { RulesUpdated: true })
                {
                    RestartChokepointWatcherForUpdatedRules();
                }

                if (result is { AppUpdateAvailable: true })
                {
                    ShowAndActivateFromTray();
                }
            }
            else
            {
                _ = await CheckForUpdatesInBackgroundAsync();
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppErrorLog.Write("TrayCheckUpdates", ex);
        }
    }

    private async Task<bool> ExecuteInspectTargetAsync(string safePath, CancellationToken cancellationToken = default)
    {
        if (_windowClosed)
        {
            return false;
        }

        if (FooterText is not null)
        {
            FooterText.Text = DisplayText.Format("V050.Tray.InspectStartedFooter", safePath);
        }

        if (_customInspectRunnerForTesting is not null)
        {
            await StartScanAsync(
                ScanMode.Custom,
                [safePath],
                contentRunner: async (_, _, ct) =>
                {
                    using CancellationTokenSource linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, cancellationToken);
                    return await _customInspectRunnerForTesting(safePath, linkedCts.Token);
                });
        }
        else
        {
            await StartScanAsync(ScanMode.Custom, [safePath]);
        }

        return true;
    }

    private bool CanPresentWindowSurface() =>
        !_windowClosed &&
        Content is not null &&
        Application.Current is App { IsInteractiveRuntime: true };

    private void ShowAndActivateFromTray()
    {
        if (!CanPresentWindowSurface())
        {
            return;
        }

        _pendingTrayColdStartHide = false;
        ShowInTaskbar = true;
        if (Visibility != Visibility.Visible)
        {
            Show();
        }

        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }

        _ = Activate();
        Topmost = true;
        Topmost = false;
    }

    private ScanReport BuildAlertReviewReport(GuardAlertEvent alert)
    {
        if (alert.PartialReport is { } partial)
        {
            if (alert.Finding is null ||
                partial.Findings.Any(f => string.Equals(f.Id, alert.Finding.Id, StringComparison.Ordinal)))
            {
                return partial;
            }

            ScanReport augmented = new()
            {
                ProductVersion = partial.ProductVersion,
                BuildIdentity = partial.BuildIdentity,
                RuleSetVersion = partial.RuleSetVersion,
                Mode = partial.Mode,
                Coverage = partial.Coverage,
                StatusSchemaVersion = partial.StatusSchemaVersion,
                ExecutionState = partial.ExecutionState,
                CompletedAtUtc = partial.CompletedAtUtc,
                Roots = [.. partial.Roots],
                Findings = [alert.Finding, .. partial.Findings]
            };
            return augmented;
        }

        Finding primaryFinding = alert.Finding ?? new Finding
        {
            Id = alert.AlertId.ToString("N"),
            RuleId = "GUARD-ALERT-REVIEW",
            Category = FindingCategory.File,
            Severity = alert.Severity,
            Score = alert.Severity >= FindingSeverity.Critical ? 95 : 80,
            TitleText = alert.TitleText,
            DescriptionText = alert.DetailText,
            Target = alert.TargetPath,
            CanRemediate = false,
            SuggestedActions = [SuggestedActionKind.ReviewOnly],
            DetectedAtUtc = alert.DetectedAtUtc
        };

        return new ScanReport
        {
            ProductVersion = ProductInfo.Version,
            BuildIdentity = ProductInfo.BuildIdentity,
            RuleSetVersion = _activeRulesSnapshot?.Metadata.Version ?? _coordinator.Rules.Version,
            Mode = ScanMode.Custom,
            Coverage = ScanCoverage.Complete,
            StatusSchemaVersion = ScanExecution.SchemaVersion,
            ExecutionState = ScanExecutionState.Completed,
            CompletedAtUtc = alert.DetectedAtUtc,
            Roots = string.IsNullOrWhiteSpace(alert.TargetPath) ? [] : [alert.TargetPath],
            Findings = [primaryFinding]
        };
    }

    private void LoadReportIntoMainTable(ScanReport report)
    {
        ClearTransientClosurePreflightForNewScan();
        _lastReport = report;
        _reportNeedsRefresh = false;
        _lastPreparationFailedSteamPackage = false;
        _steamUiFileRemovedInActiveBatch = false;
        _steamBatchFollowUpActive = false;
        _lastSteamExeUntrustedOnLaunch = false;
        PopulateFindings(report);
        UpdateSummary(report);
        UpdateSteamRecoveryActions();
    }

    private void PinAndSelectAlertFinding(GuardAlertEvent alert)
    {
        FindingItemViewModel? matched = FindAlertMatchingViewModel(PriorityFindings, alert);
        if (matched is not null)
        {
            int currentIndex = PriorityFindings.IndexOf(matched);
            if (currentIndex > 0)
            {
                PriorityFindings.Move(currentIndex, 0);
            }

            if (FindingsGrid is not null)
            {
                FindingsGrid.SelectedItem = matched;
                FindingsGrid.SelectedIndex = 0;
                FindingsGrid.ScrollIntoView(matched);
            }

            UpdateSelectedFindingDetails();
            return;
        }

        FindingItemViewModel? refMatched = FindAlertMatchingViewModel(ReferenceFindings, alert);
        if (refMatched is not null && ReferenceFindingsExpander is not null && ReferenceFindingsGrid is not null)
        {
            ReferenceFindingsExpander.IsExpanded = true;
            UpdateFindingGroupsLayout();
            ReferenceFindingsGrid.SelectedItem = refMatched;
            ReferenceFindingsGrid.ScrollIntoView(refMatched);
            UpdateSelectedFindingDetails();
        }
    }

    private static FindingItemViewModel? FindAlertMatchingViewModel(
        IEnumerable<FindingItemViewModel> items,
        GuardAlertEvent alert)
    {
        if (alert.Finding is { Id.Length: > 0 } finding)
        {
            FindingItemViewModel? byId = items.FirstOrDefault(item =>
                string.Equals(item.Finding.Id, finding.Id, StringComparison.Ordinal));
            if (byId is not null)
            {
                return byId;
            }
        }

        if (!string.IsNullOrWhiteSpace(alert.TargetPath))
        {
            FindingItemViewModel? byTarget = items.FirstOrDefault(item =>
                string.Equals(item.Target, alert.TargetPath, StringComparison.OrdinalIgnoreCase));
            if (byTarget is not null)
            {
                return byTarget;
            }
        }

        return items.FirstOrDefault();
    }

    private void StartTrayDailyRuleUpdateTimer()
    {
        if (_trayDailyUpdateTimer is not null)
        {
            return;
        }

        _trayDailyUpdateTimer = new DispatcherTimer(DispatcherPriority.Background, Dispatcher)
        {
            Interval = TimeSpan.FromHours(6)
        };
        _trayDailyUpdateTimer.Tick += async (_, _) => await TryRunDailyTrayRuleUpdateAsync();
        _trayDailyUpdateTimer.Start();
    }

    private void RestartChokepointWatcherForUpdatedRules()
    {
        if (_chokepointWatcher is { IsRunning: true })
        {
            StopAndDisposeChokepointWatcher();
            EnsureChokepointWatcherStarted();
        }
    }

    private void RefreshGuardLocalizedUi()
    {
        _trayHost?.RefreshLocalizedTexts();
        _activeAlertWindow?.RefreshLocalizedTexts();
        if (_interactiveGuardRuntimeEnabled && _guardSettings.ContextMenuEnabled && _guardShellService is not null)
        {
            try
            {
                _guardShellService.RefreshContextMenuLabels(DisplayText.Culture);
            }
            catch
            {
                // 非关键右键标签刷新失败不中断语言切换。
            }
        }
    }

    private void StopAndDisposeChokepointWatcher()
    {
        if (_chokepointWatcher is null)
        {
            return;
        }

        _chokepointWatcher.AlertRaised -= OnWatcherAlertRaised;
        _chokepointWatcher.Dispose();
        _chokepointWatcher = null;
    }

    private void StopAndDisposeWorkshopWatcher()
    {
        if (_workshopWatcher is null)
        {
            return;
        }

        _workshopWatcher.AlertRaised -= OnWatcherAlertRaised;
        _workshopWatcher.Dispose();
        _workshopWatcher = null;
    }

    private void StopAndDisposeWatchers()
    {
        StopAndDisposeChokepointWatcher();
        StopAndDisposeWorkshopWatcher();
    }

    private void DisposeTrayHost()
    {
        if (_trayHost is null)
        {
            return;
        }

        _trayHost.Dispose();
        _trayHost = null;
    }

    private void DisposeGuardRuntime()
    {
        if (_trayDailyUpdateTimer is not null)
        {
            _trayDailyUpdateTimer.Stop();
            _trayDailyUpdateTimer = null;
        }

        if (_trayColdStartHookSource is not null)
        {
            _trayColdStartHookSource.RemoveHook(TrayColdStartWndProcHook);
            _trayColdStartHookSource = null;
        }

        if (Application.Current is App app)
        {
            app.UnregisterLiveIpcCommandHandler();
        }

        StopAndDisposeWatchers();
        DisposeTrayHost();

        if (_activeAlertWindow is not null)
        {
            _activeAlertWindow.Dispose();
            _activeAlertWindow = null;
        }

        if (_interactiveGuardRuntimeEnabled &&
            Application.Current is App { IsInteractiveRuntime: true, AdministratorWindowRequested: false } hostApp &&
            hostApp.ShutdownMode == ShutdownMode.OnExplicitShutdown &&
            !hostApp.Dispatcher.HasShutdownStarted &&
            !hostApp.Dispatcher.HasShutdownFinished)
        {
            hostApp.Shutdown();
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeWindowPos
    {
        public IntPtr hwnd;
        public IntPtr hwndInsertAfter;
        public int x;
        public int y;
        public int cx;
        public int cy;
        public uint flags;
    }
}
