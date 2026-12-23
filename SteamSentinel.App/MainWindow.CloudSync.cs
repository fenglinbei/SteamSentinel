using System.Diagnostics;
using System.IO;
using System.Security;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using SteamSentinel.App.Dialogs;
using SteamSentinel.App.Services;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Rules;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;
using Validation = SteamSentinel.Core.Utilities.Validation;

namespace SteamSentinel.App;

public partial class MainWindow
{
    private enum AppUpdateBannerState
    {
        None = 0,
        Downloading = 1,
        VerifiedReady = 2,
        Rejected = 3
    }

    private static readonly Brush StopLossCriticalBackground = FreezeBrush(0xFE, 0xF2, 0xF2);
    private static readonly Brush StopLossCriticalBorder = FreezeBrush(0xFE, 0xCA, 0xCA);
    private static readonly Brush StopLossCriticalForeground = FreezeBrush(0x99, 0x1B, 0x1B);
    private static readonly Brush StopLossElevatedBackground = FreezeBrush(0xFF, 0xFB, 0xEB);
    private static readonly Brush StopLossElevatedBorder = FreezeBrush(0xFD, 0xE6, 0x8A);
    private static readonly Brush StopLossElevatedForeground = FreezeBrush(0x92, 0x40, 0x0E);
    private static readonly Brush StopLossLowBackground = FreezeBrush(0xEF, 0xF6, 0xFF);
    private static readonly Brush StopLossLowBorder = FreezeBrush(0xBF, 0xDB, 0xFE);
    private static readonly Brush StopLossLowForeground = FreezeBrush(0x1D, 0x4E, 0xD8);
    private static readonly Brush StopLossNoneBackground = FreezeBrush(0xEC, 0xFD, 0xF5);
    private static readonly Brush StopLossNoneBorder = FreezeBrush(0xA7, 0xF3, 0xD0);
    private static readonly Brush StopLossNoneForeground = FreezeBrush(0x06, 0x5F, 0x46);

    internal const string SilentInstallerArguments = "/SP- /SILENT /CLOSEAPPLICATIONS /NORESTART";

    private string _networkSettingsPath = NetworkSettingsStore.DefaultPath;
    private OnlineUpdateService? _onlineUpdateService;
    private CloudTelemetryClient? _cloudTelemetryClient;
    private bool _ownsOnlineUpdateService;
    private bool _ownsCloudTelemetryClient;
    private bool _suppressInteractiveCloudStartup;
    private string? _errorLogsDirectoryOverride;
    private string _updatesDirectory = Path.Combine(AppPaths.UserStateRoot, "Updates");
    private Uri _releasePageUri = new("https://github.com/fenglinbei/SteamSentinel/releases");
    private Action<Uri>? _openExternalUrl;
    private Func<ProcessStartInfo, bool>? _startInstallerProcessOverride;
    private Action? _onInstallerLaunchedShutdownOverride;
    private CancellationTokenSource? _startupCloudCts;
    private Func<ActiveRuleSnapshot> _loadActiveRules = () => RulePackageManager.LoadActive();
    private ActiveRuleSnapshot? _activeRulesSnapshot;

    private RemoteUpdateManifest? _pendingAppUpdateManifest;
    private string? _latestRemoteAppVersion;
    private bool _appUpdateBannerDismissed;
    private bool _downloadingAppUpdate;
    private int _downloadProgressPercent;
    private AppUpdateBannerState _updateBannerState;
    private string? _lastAppUpdateError;
    private bool _footerShowsRulesHotUpdated;

    private SteamAccountExposureAssessment? _lastAccountStopLossAssessment;
    private ScanReport? _stopLossExplicitReport;
    private SteamLayout? _stopLossExplicitLayout;
    private readonly Dictionary<string, bool> _stopLossCheckedSteps = new(StringComparer.Ordinal);
    private Task _lastBackgroundPulseTask = Task.CompletedTask;

    /// <summary>判断当前是否处于真实交互窗口运行态（测试夹具与直接构造不会弹窗或访问公网）。</summary>
    internal bool ShouldRunInteractiveCloudStartup() =>
        !_suppressInteractiveCloudStartup &&
        Application.Current is App { IsInteractiveRuntime: true };

    internal string? LastAppUpdateError => _lastAppUpdateError;
    internal RemoteUpdateManifest? PendingAppUpdateManifest => _pendingAppUpdateManifest;
    internal SteamAccountExposureAssessment? LastAccountStopLossAssessment => _lastAccountStopLossAssessment;

    private void InitializeCloudAndSettingsIntegration()
    {
        _activeRulesSnapshot = new ActiveRuleSnapshot(
            _coordinator.Rules,
            new RuleSetMetadata(
                _coordinator.Rules.Version,
                _coordinator.Rules.PublishedAtUtc,
                RulePackageManager.SourceBuiltIn,
                _coordinator.Rules.KnownHashes.Count,
                _coordinator.Rules.KnownDomains.Count));

        LanguageSettingsTabView?.ConfigureNetworkAndRuleServices(
            networkSettingsPath: _networkSettingsPath,
            onlineUpdateService: _onlineUpdateService,
            loadActiveRules: _loadActiveRules,
            onRulesChanged: snapshot => ApplyActiveRulesSnapshot(snapshot, announceInFooter: true),
            onUpdateChecked: result => ApplyUpdateCheckResult(result, persistSyncState: true),
            onNetworkSettingsSaved: _ => { });
    }

    /// <summary>注入隔离的联网更新服务、云端诊断客户端及本地状态路径（专供自动化 UI 测试使用）。</summary>
    internal void ConfigureCloudServicesForTesting(
        string? networkSettingsPath = null,
        OnlineUpdateService? onlineUpdateService = null,
        CloudTelemetryClient? cloudTelemetryClient = null,
        Func<ActiveRuleSnapshot>? loadActiveRules = null,
        Func<string, ActiveRuleSnapshot>? importRulePackage = null,
        Func<string?>? pickRulePackageFile = null,
        string? errorLogsDirectory = null,
        string? updatesDirectory = null,
        Action<Uri>? openExternalUrl = null,
        bool suppressInteractiveCloudStartup = true,
        Func<ProcessStartInfo, bool>? startInstallerProcess = null,
        Action? onInstallerLaunchedShutdown = null)
    {
        if (!string.IsNullOrWhiteSpace(networkSettingsPath))
        {
            _networkSettingsPath = networkSettingsPath;
        }

        if (onlineUpdateService is not null)
        {
            if (_ownsOnlineUpdateService)
            {
                _onlineUpdateService?.Dispose();
            }
            _onlineUpdateService = onlineUpdateService;
            _ownsOnlineUpdateService = false;
        }

        if (cloudTelemetryClient is not null)
        {
            if (_ownsCloudTelemetryClient)
            {
                _cloudTelemetryClient?.Dispose();
            }
            _cloudTelemetryClient = cloudTelemetryClient;
            _ownsCloudTelemetryClient = false;
        }

        if (loadActiveRules is not null)
        {
            _loadActiveRules = loadActiveRules;
        }

        if (!string.IsNullOrWhiteSpace(errorLogsDirectory))
        {
            _errorLogsDirectoryOverride = errorLogsDirectory;
        }

        if (!string.IsNullOrWhiteSpace(updatesDirectory))
        {
            _updatesDirectory = updatesDirectory;
        }

        if (openExternalUrl is not null)
        {
            _openExternalUrl = openExternalUrl;
        }

        _suppressInteractiveCloudStartup = suppressInteractiveCloudStartup;
        if (startInstallerProcess is not null)
        {
            _startInstallerProcessOverride = startInstallerProcess;
        }

        if (onInstallerLaunchedShutdown is not null)
        {
            _onInstallerLaunchedShutdownOverride = onInstallerLaunchedShutdown;
        }

        LanguageSettingsTabView?.ConfigureNetworkAndRuleServices(
            networkSettingsPath: _networkSettingsPath,
            onlineUpdateService: _onlineUpdateService,
            loadActiveRules: _loadActiveRules,
            importRulePackage: importRulePackage,
            pickRulePackageFile: pickRulePackageFile,
            onRulesChanged: snapshot => ApplyActiveRulesSnapshot(snapshot, announceInFooter: true),
            onUpdateChecked: result => ApplyUpdateCheckResult(result, persistSyncState: true),
            onNetworkSettingsSaved: _ => { });
    }

    private OnlineUpdateService GetOrCreateOnlineUpdateService()
    {
        if (_onlineUpdateService is null)
        {
            _onlineUpdateService = new OnlineUpdateService();
            _ownsOnlineUpdateService = true;
        }

        return _onlineUpdateService;
    }

    private CloudTelemetryClient GetOrCreateCloudTelemetryClient()
    {
        if (_cloudTelemetryClient is null)
        {
            _cloudTelemetryClient = new CloudTelemetryClient();
            _ownsCloudTelemetryClient = true;
        }

        return _cloudTelemetryClient;
    }

    private void DisposeCloudServices()
    {
        LanguageSettingsTabView?.DetachForTesting();
        _startupCloudCts?.Cancel();
        _startupCloudCts?.Dispose();
        _startupCloudCts = null;

        if (_ownsOnlineUpdateService)
        {
            _onlineUpdateService?.Dispose();
        }
        _onlineUpdateService = null;
        _ownsOnlineUpdateService = false;

        if (_ownsCloudTelemetryClient)
        {
            _cloudTelemetryClient?.Dispose();
        }
        _cloudTelemetryClient = null;
        _ownsCloudTelemetryClient = false;
    }

    /// <summary>仅在真实交互窗口启动后执行：首次引导核对 + 后台自动规则与版本检查。</summary>
    private async Task RunInteractiveStartupCloudTasksAsync()
    {
        if (!ShouldRunInteractiveCloudStartup() || _windowClosed)
        {
            return;
        }

        try
        {
            NetworkSettings settings = EnsureFirstRunOnboardingInteractive();
            if (_windowClosed || settings.UpdateMode != NetworkUpdateMode.AutoRulesAndNotifyApp)
            {
                return;
            }

            _startupCloudCts?.Cancel();
            _startupCloudCts?.Dispose();
            _startupCloudCts = new CancellationTokenSource();
            await CheckForUpdatesInBackgroundAsync(_startupCloudCts.Token);
        }
        catch (OperationCanceledException)
        {
            // 窗口关闭时静默取消后台云同步任务。
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppErrorLog.Write("StartupCloudSync", ex);
        }
    }

    private NetworkSettings EnsureFirstRunOnboardingInteractive()
    {
        NetworkSettingsRead read = NetworkSettingsStore.Read(_networkSettingsPath);
        if (read.Settings.OnboardingCompleted)
        {
            return read.Settings;
        }

        NetworkOnboardingDialog dialog = new(read.Settings) { Owner = this };
        if (dialog.ShowDialog() == true && dialog.ResultSettings is { } chosen)
        {
            try
            {
                NetworkSettingsStore.Save(chosen, _networkSettingsPath);
                LanguageSettingsTabView?.ReloadNetworkAndRuleState();
                return chosen;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or SecurityException)
            {
                AppErrorLog.Write("SaveOnboardingSettings", ex);
                return chosen;
            }
        }

        return read.Settings;
    }

    /// <summary>执行后台自动更新检查并在规则热更新或新版客户端可用时刷新界面提示。</summary>
    internal async Task<UpdateCheckResult?> CheckForUpdatesInBackgroundAsync(CancellationToken cancellationToken = default)
    {
        if (_windowClosed)
        {
            return null;
        }

        try
        {
            NetworkSettings settings = NetworkSettingsStore.Read(_networkSettingsPath).Settings;
            if (settings.UpdateMode == NetworkUpdateMode.OfflineManualOnly)
            {
                return null;
            }

            OnlineUpdateService service = GetOrCreateOnlineUpdateService();
            UpdateCheckResult result = await service.CheckForUpdatesAsync(settings, isManualCheck: false, cancellationToken);
            if (_windowClosed)
            {
                return null;
            }

            ApplyUpdateCheckResult(result, persistSyncState: true);
            return result;
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppErrorLog.Write("BackgroundUpdateCheck", ex);
            return null;
        }
    }

    internal void ApplyUpdateCheckResult(UpdateCheckResult result, bool persistSyncState)
    {
        ArgumentNullException.ThrowIfNull(result);
        Dispatcher.VerifyAccess();

        if (persistSyncState && !result.Skipped)
        {
            TryPersistSyncMetadata(result);
        }

        if (result.RulesUpdated)
        {
            ActiveRuleSnapshot latestSnapshot = _loadActiveRules();
            ApplyActiveRulesSnapshot(latestSnapshot, announceInFooter: true);
        }

        if (result.AppUpdateAvailable && result.Manifest is not null)
        {
            bool isNewerVersionNotice = !string.Equals(
                _latestRemoteAppVersion,
                result.LatestAppVersion,
                StringComparison.OrdinalIgnoreCase);
            _pendingAppUpdateManifest = result.Manifest;
            _latestRemoteAppVersion = result.LatestAppVersion;
            if (isNewerVersionNotice)
            {
                _appUpdateBannerDismissed = false;
                _updateBannerState = AppUpdateBannerState.None;
                _lastAppUpdateError = null;
            }
        }
        else
        {
            _pendingAppUpdateManifest = null;
            _latestRemoteAppVersion = null;
            _updateBannerState = AppUpdateBannerState.None;
            _lastAppUpdateError = null;
        }

        RefreshAppUpdateBanner();
        LanguageSettingsTabView?.ReloadNetworkAndRuleState();
    }

    internal void ApplyActiveRulesSnapshot(ActiveRuleSnapshot snapshot, bool announceInFooter)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        Dispatcher.VerifyAccess();

        _activeRulesSnapshot = snapshot;
        if (!_busy)
        {
            _coordinator = new ScanCoordinator(snapshot.Rules);
        }

        if (_lastReport is null && !_busy && HeaderDetailText is not null)
        {
            HeaderDetailText.Text = DisplayText.Format("Ui.xaml.Constructor.03", snapshot.Metadata.Version);
        }

        if (announceInFooter && FooterText is not null)
        {
            _footerShowsRulesHotUpdated = true;
            FooterText.Text = DisplayText.Format(
                "V050.Ui.Footer.RulesUpdated",
                snapshot.Metadata.Version,
                snapshot.Metadata.HashRuleCount);
        }

        LanguageSettingsTabView?.ReloadNetworkAndRuleState();
    }

    private void TryPersistSyncMetadata(UpdateCheckResult result)
    {
        try
        {
            NetworkSettings current = NetworkSettingsStore.Read(_networkSettingsPath).Settings;
            NetworkSettings updated = current with
            {
                LastRuleSyncUtc = result.RulesUpdated ? result.CheckedAtUtc : current.LastRuleSyncUtc,
                LastKnownRemoteAppVersion = result.LatestAppVersion ?? current.LastKnownRemoteAppVersion
            };
            if (!Equals(current, updated))
            {
                NetworkSettingsStore.Save(updated, _networkSettingsPath);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or SecurityException)
        {
            AppErrorLog.Write("PersistUpdateMetadata", ex);
        }
    }

    private void RefreshAppUpdateBanner()
    {
        if (AppUpdateBanner is null || AppUpdateTitleText is null || AppUpdateNotesText is null || AppUpdateStatusText is null)
        {
            return;
        }

        if (_pendingAppUpdateManifest is not { } manifest || _appUpdateBannerDismissed)
        {
            AppUpdateBanner.Visibility = Visibility.Collapsed;
            UpdateCompactHeader();
            return;
        }

        AppUpdateTitleText.Text = DisplayText.Format(
            "V050.Ui.UpdateBanner.Title",
            manifest.LatestAppVersion,
            ProductInfo.Version);

        bool isZh = DisplayText.Culture.TwoLetterISOLanguageName.Equals("zh", StringComparison.OrdinalIgnoreCase);
        string notes = isZh ? manifest.ReleaseNotesZh : manifest.ReleaseNotesEn;
        if (string.IsNullOrWhiteSpace(notes))
        {
            notes = isZh ? manifest.ReleaseNotesEn : manifest.ReleaseNotesZh;
        }
        AppUpdateNotesText.Text = notes ?? string.Empty;

        switch (_updateBannerState)
        {
            case AppUpdateBannerState.Downloading:
                AppUpdateStatusText.Foreground = FreezeBrush(0x1E, 0x40, 0xAF);
                AppUpdateStatusText.Text = DisplayText.Format("V050.Ui.UpdateBanner.Downloading", _downloadProgressPercent);
                AppUpdateStatusText.Visibility = Visibility.Visible;
                break;

            case AppUpdateBannerState.VerifiedReady:
                AppUpdateStatusText.Foreground = FreezeBrush(0x04, 0x78, 0x57);
                AppUpdateStatusText.Text = DisplayText.Get("V050.Ui.UpdateBanner.VerifiedReadyTitle");
                AppUpdateStatusText.Visibility = Visibility.Visible;
                break;

            case AppUpdateBannerState.Rejected:
                AppUpdateStatusText.Foreground = FreezeBrush(0xB4, 0x23, 0x18);
                AppUpdateStatusText.Text = DisplayText.Format(
                    "V050.Ui.UpdateBanner.RejectedBody",
                    _lastAppUpdateError ?? string.Empty);
                AppUpdateStatusText.Visibility = Visibility.Visible;
                break;

            default:
                AppUpdateStatusText.Text = string.Empty;
                AppUpdateStatusText.Visibility = Visibility.Collapsed;
                break;
        }

        if (DownloadVerifiedUpdateButton is not null)
        {
            DownloadVerifiedUpdateButton.IsEnabled = !_downloadingAppUpdate;
        }

        AppUpdateBanner.Visibility = Visibility.Visible;
        UpdateCompactHeader();
    }

    private async void DownloadVerifiedUpdate_Click(object sender, RoutedEventArgs e) =>
        await DownloadAndLaunchVerifiedUpdateAsync();

    /// <summary>构造已验签安装包的静默升级启动参数（Inno Setup 无打扰替换并在安装完成后自动收口）。</summary>
    internal static ProcessStartInfo BuildInstallerLaunchStartInfo(string installerFilePath) =>
        new(installerFilePath)
        {
            Arguments = SilentInstallerArguments,
            UseShellExecute = true
        };

    private static bool StartDefaultInstallerProcess(ProcessStartInfo startInfo)
    {
        using Process? process = Process.Start(startInfo);
        return process is not null;
    }

    private static void DefaultShutdownAfterInstallerLaunch()
    {
        // 先标记显式退出，防止开启托盘常驻时 OnClosing 将关闭流程误转为 Hide()
        (Application.Current as App)?.RequestExplicitExit();
        Application.Current?.Shutdown();
    }

    /// <summary>下载远程更新安装器并强制完成 SHA-256 与离线 Authenticode 校验；校验失败时弹窗警示并保持零残留。</summary>
    internal async Task<VerifiedInstallerDownload?> DownloadAndLaunchVerifiedUpdateAsync(
        string? destinationDirectory = null,
        Func<VerifiedInstallerDownload, bool>? confirmLaunchInstaller = null,
        Action<VerifiedInstallerDownload>? launchInstaller = null,
        Action<string, string, MessageBoxImage>? notifyDialog = null,
        CancellationToken cancellationToken = default,
        Func<ProcessStartInfo, bool>? startInstallerProcess = null,
        Action? onInstallerLaunchedShutdown = null)
    {
        Dispatcher.VerifyAccess();
        if (_downloadingAppUpdate)
        {
            return null;
        }

        if (_pendingAppUpdateManifest is not { } manifest)
        {
            ShowUpdateNotice(
                notifyDialog,
                DisplayText.Get("V050.Ui.UpdateBanner.NoManifest"),
                DisplayText.Get("V050.Ui.UpdateBanner.RejectedTitle"),
                MessageBoxImage.Information);
            return null;
        }

        _downloadingAppUpdate = true;
        _downloadProgressPercent = 0;
        _updateBannerState = AppUpdateBannerState.Downloading;
        _lastAppUpdateError = null;
        RefreshAppUpdateBanner();

        IProgress<double> progress = new ImmediateProgress<double>(ratio =>
        {
            if (_windowClosed || Dispatcher.HasShutdownStarted)
            {
                return;
            }

            void ApplyProgress()
            {
                if (_windowClosed)
                {
                    return;
                }

                _downloadProgressPercent = (int)Math.Clamp(Math.Round(ratio * 100.0), 0, 100);
                RefreshAppUpdateBanner();
            }

            if (Dispatcher.CheckAccess())
            {
                ApplyProgress();
            }
            else
            {
                Dispatcher.BeginInvoke(ApplyProgress);
            }
        });

        try
        {
            OnlineUpdateService service = GetOrCreateOnlineUpdateService();
            string targetDir = string.IsNullOrWhiteSpace(destinationDirectory) ? _updatesDirectory : destinationDirectory;
            VerifiedInstallerDownload downloaded = await service.DownloadVerifiedInstallerAsync(
                manifest,
                targetDir,
                progress,
                cancellationToken);

            _updateBannerState = AppUpdateBannerState.VerifiedReady;
            RefreshAppUpdateBanner();

            string title = DisplayText.Get("V050.Ui.UpdateBanner.VerifiedReadyTitle");
            string prompt = DisplayText.Format(
                "V050.Ui.UpdateBanner.VerifiedReadyPrompt",
                downloaded.Sha256[..Math.Min(12, downloaded.Sha256.Length)]);

            bool launch = confirmLaunchInstaller is not null
                ? confirmLaunchInstaller(downloaded)
                : MessageBox.Show(this, prompt, title, MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes;

            if (launch)
            {
                if (launchInstaller is not null)
                {
                    launchInstaller(downloaded);
                }
                else
                {
                    ProcessStartInfo startInfo = BuildInstallerLaunchStartInfo(downloaded.FilePath);
                    Func<ProcessStartInfo, bool> starter =
                        startInstallerProcess ??
                        _startInstallerProcessOverride ??
                        StartDefaultInstallerProcess;

                    if (starter(startInfo))
                    {
                        // 成功拉起安装器后主动优雅退场，确保 Inno Setup 无需弹出占用等待或重启提示。
                        Action shutdown =
                            onInstallerLaunchedShutdown ??
                            _onInstallerLaunchedShutdownOverride ??
                            DefaultShutdownAfterInstallerLaunch;
                        shutdown();
                    }
                }
            }

            return downloaded;
        }
        catch (OperationCanceledException)
        {
            _updateBannerState = AppUpdateBannerState.None;
            RefreshAppUpdateBanner();
            return null;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppErrorLog.Write("DownloadVerifiedAppUpdate", ex);
            _lastAppUpdateError = MessageExceptions.Display(ex);
            _updateBannerState = AppUpdateBannerState.Rejected;
            RefreshAppUpdateBanner();

            string rejectedTitle = DisplayText.Get("V050.Ui.UpdateBanner.RejectedTitle");
            string rejectedBody = DisplayText.Format("V050.Ui.UpdateBanner.RejectedBody", _lastAppUpdateError);
            if (FooterText is not null)
            {
                FooterText.Text = rejectedBody;
            }
            ShowUpdateNotice(notifyDialog, rejectedBody, rejectedTitle, MessageBoxImage.Error);
            return null;
        }
        finally
        {
            _downloadingAppUpdate = false;
            RefreshAppUpdateBanner();
        }
    }

    private void ShowUpdateNotice(
        Action<string, string, MessageBoxImage>? notifyDialog,
        string message,
        string title,
        MessageBoxImage icon)
    {
        if (notifyDialog is not null)
        {
            notifyDialog(message, title, icon);
        }
        else if (!_closeWhenIdle)
        {
            MessageBox.Show(this, message, title, MessageBoxButton.OK, icon);
        }
    }

    private void OpenReleasePage_Click(object sender, RoutedEventArgs e)
    {
        if (!_releasePageUri.IsAbsoluteUri ||
            !_releasePageUri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (_openExternalUrl is not null)
        {
            _openExternalUrl(_releasePageUri);
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo(_releasePageUri.AbsoluteUri) { UseShellExecute = true });
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppErrorLog.Write("OpenReleasePage", ex);
        }
    }

    private void DismissAppUpdateBanner_Click(object sender, RoutedEventArgs e)
    {
        _appUpdateBannerDismissed = true;
        RefreshAppUpdateBanner();
    }

    private void DiagnosticTicket_Click(object sender, RoutedEventArgs e) =>
        OpenDiagnosticTicketDialog();

    /// <summary>创建脱敏诊断工单输入并构造可独立测试的 DiagnosticTicketDialog。</summary>
    internal DiagnosticTicketDialog CreateDiagnosticTicketDialog(
        Action<string>? copyToClipboard = null,
        Func<string, string, Window?>? previewWindowFactory = null,
        ClosurePreflightSnapshot? closurePreflight = null,
        bool includeBlockerIdentifiers = false,
        bool allowBlockerIdentifierToggle = true)
    {
        CloudTelemetryClient telemetryClient = GetOrCreateCloudTelemetryClient();
        ClosurePreflightSnapshot? effectiveClosure = closurePreflight ?? _activeClosurePreflight;
        return new DiagnosticTicketDialog(
            telemetryClient,
            () => NetworkSettingsStore.Read(_networkSettingsPath).Settings,
            note => BuildDiagnosticTelemetryInput(note, effectiveClosure, includeBlockerIdentifiers),
            copyToClipboard,
            previewWindowFactory,
            effectiveClosure,
            includeBlockerIdentifiers,
            allowBlockerIdentifierToggle);
    }

    private void OpenDiagnosticTicketDialog()
    {
        if (_busy)
        {
            return;
        }

        DiagnosticTicketDialog dialog = CreateDiagnosticTicketDialog();
        dialog.Owner = this;
        dialog.ShowDialog();
    }

    /// <summary>
    /// 选择写入诊断工单的扫描报告：当当前报告仅为不含系统与 Steam 扫描上下文的处置后内容复查、
    /// 且当前批次存在未完成或失败结果时，优先保留包含完整系统与内容信息的原始扫描报告。
    /// </summary>
    internal static ScanReport? SelectDiagnosticScanReport(
        ScanReport? lastReport,
        ScanReport? caseScan,
        ScanReport? caseContentFollowUp,
        RemediationBatchSession? caseBatch)
    {
        bool isContentFollowUpOnly = lastReport is not null &&
            ReferenceEquals(lastReport, caseContentFollowUp);
        bool batchHasIncompleteOrFailed = caseBatch is not null &&
            (caseBatch.InterruptionReasonCode is not null ||
             caseBatch.FailedCount > 0 ||
             caseBatch.Targets.Any(t => t.State != RemediationTargetState.Completed) ||
             caseBatch.Results.Any(r => !r.Success || r.Disposition != RemediationRunDisposition.Completed));
        if (caseScan is not null && isContentFollowUpOnly && batchHasIncompleteOrFailed)
        {
            return caseScan;
        }

        return lastReport;
    }

    private TelemetrySanitizationInput BuildDiagnosticTelemetryInput(
        string? userNote,
        ClosurePreflightSnapshot? closurePreflightOverride = null,
        bool includeBlockerIdentifiers = false)
    {
        ScanReport report = SelectDiagnosticScanReport(_lastReport, _caseScan, _caseContentFollowUp, _caseBatch)
            ?? new ScanReport
            {
                ProductVersion = ProductInfo.Version,
                BuildIdentity = ProductInfo.BuildIdentity,
                RuleSetVersion = _activeRulesSnapshot?.Metadata.Version ?? _coordinator.Rules.Version,
                Mode = ScanMode.Quick,
                Coverage = ScanCoverage.Skipped,
                StatusSchemaVersion = ScanExecution.SchemaVersion,
                ExecutionState = ScanExecutionState.Completed,
                CompletedAtUtc = DateTimeOffset.UtcNow
            };

        return new TelemetrySanitizationInput
        {
            ScanReport = report,
            BatchSession = _caseBatch,
            Plan = _casePlan,
            RunResult = _caseResult,
            CaseRecord = _loadedCase ?? _persistedCase,
            SteamLayout = _findingScopeLayout,
            UserNote = userNote,
            RecentErrorLogs = ReadRecentErrorLogsForDiagnostic(),
            ClosurePreflight = closurePreflightOverride ?? _activeClosurePreflight,
            IncludeBlockerIdentifiers = includeBlockerIdentifiers
        };
    }

    private IReadOnlyList<string> ReadRecentErrorLogsForDiagnostic() =>
        ReadRecentErrorLogs(
            _errorLogsDirectoryOverride ?? Path.Combine(AppPaths.UserStateRoot, "Logs"),
            DateTimeOffset.UtcNow,
            ProductInfo.Version,
            TelemetrySanitizer.DefaultRecentErrorLogMaxAge);

    /// <summary>从本机状态日志目录安全读取近期且与当前大版本一致的错误日志原文。</summary>
    internal static IReadOnlyList<string> ReadRecentErrorLogs(
        string directory,
        DateTimeOffset nowUtc,
        string currentVersion,
        TimeSpan? maxAge = null)
    {
        try
        {
            if (!ContentDiscovery.IsLocalSafePath(directory) ||
                !Directory.Exists(directory) ||
                Validation.ContainsReparsePoint(directory))
            {
                return [];
            }

            TimeSpan effectiveMaxAge = maxAge.HasValue && maxAge.Value > TimeSpan.Zero
                ? maxAge.Value
                : TelemetrySanitizer.DefaultRecentErrorLogMaxAge;
            DateTime cutoffUtc = (nowUtc - effectiveMaxAge).UtcDateTime;

            List<(DateTime ModifiedUtc, string Path)> files = [];
            foreach (string path in Directory.EnumerateFiles(directory, "error-*.log", SearchOption.TopDirectoryOnly))
            {
                try
                {
                    if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                    {
                        continue;
                    }
                    FileInfo info = new(path);
                    if (info.Length is <= 0 or > AppErrorLog.MaximumReportBytes || info.LastWriteTimeUtc < cutoffUtc)
                    {
                        continue;
                    }
                    files.Add((info.LastWriteTimeUtc, path));
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // 忽略单个日志枚举失败，不影响主工单生成。
                }
            }

            List<string> logs = [];
            foreach ((_, string path) in files.OrderByDescending(item => item.ModifiedUtc).Take(16))
            {
                try
                {
                    string text = File.ReadAllText(path);
                    if (text.Length > 16_384)
                    {
                        text = text[..16_384];
                    }

                    if (!TelemetrySanitizer.IsErrorLogRelevantForDiagnostic(text, currentVersion, nowUtc, effectiveMaxAge))
                    {
                        continue;
                    }

                    logs.Add(text);
                    if (logs.Count >= TelemetrySanitizer.MaximumRecentErrorLogs)
                    {
                        break;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // 忽略单份不可读日志。
                }
            }

            return logs;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    /// <summary>
    /// 静默调度 L2 匿名雷达脉冲：仅当 OptInAnonymousPulse 明确启用且处于自动模式时，
    /// 在后台上报无路径故障码或公开创意工坊高分未知启发式项，全程绝不弹窗或阻塞主流程。
    /// </summary>
    internal Task TryDispatchScanTelemetryPulsesAsync(ScanReport? report, Exception? scanFailure)
    {
        NetworkSettings settings = NetworkSettingsStore.Read(_networkSettingsPath).Settings;
        if (!settings.OptInAnonymousPulse || settings.UpdateMode == NetworkUpdateMode.OfflineManualOnly)
        {
            _lastBackgroundPulseTask = Task.CompletedTask;
            return _lastBackgroundPulseTask;
        }

        CloudTelemetryClient client = GetOrCreateCloudTelemetryClient();
        List<PulseSubmissionPayload> payloads = [];

        if (scanFailure is not null)
        {
            try
            {
                string reasonCode = ReasonCodes.ForFailureType(scanFailure.GetType().Name);
                payloads.Add(client.BuildFailurePulse(reasonCode, scanFailure.HResult));
            }
            catch (ArgumentException)
            {
                // 防御性兜底：任何非法脉冲参数均直接忽略。
            }
        }
        else if (report is not null)
        {
            if (report.ExecutionState == ScanExecutionState.Failed)
            {
                string reason = string.IsNullOrWhiteSpace(report.ExecutionReasonCode)
                    ? ReasonCodes.ComponentFailed
                    : report.ExecutionReasonCode;
                try
                {
                    payloads.Add(client.BuildFailurePulse(reason));
                }
                catch (ArgumentException)
                {
                    // 忽略非法原因码。
                }
            }

            IReadOnlyList<PulseSubmissionPayload> workshopPulses =
                client.BuildWorkshopHeuristicPulses(report, _findingScopeLayout);
            foreach (PulseSubmissionPayload pulse in workshopPulses.Take(5))
            {
                payloads.Add(pulse);
            }
        }

        if (payloads.Count == 0)
        {
            _lastBackgroundPulseTask = Task.CompletedTask;
            return _lastBackgroundPulseTask;
        }

        Task sendTask = Task.Run(async () =>
        {
            foreach (PulseSubmissionPayload payload in payloads)
            {
                if (_windowClosed)
                {
                    break;
                }

                try
                {
                    await client.TrySendAnonymousPulseAsync(settings, payload, CancellationToken.None)
                        .ConfigureAwait(false);
                }
                catch
                {
                    // L2 匿名脉冲异常一律静默吞掉。
                }
            }
        });

        _lastBackgroundPulseTask = sendTask;
        return sendTask;
    }

    internal Task WaitForBackgroundPulsesForTestingAsync() => _lastBackgroundPulseTask;

    /// <summary>在处置结束或显式测试驱动时评估 Steam 账号暴露面并刷新四步保库存止损向导卡片。</summary>
    internal void UpdateAccountStopLossCard(ScanReport? explicitReport = null, SteamLayout? explicitLayout = null)
    {
        if (AccountStopLossCard is null)
        {
            return;
        }

        if (explicitReport is not null)
        {
            _stopLossExplicitReport = explicitReport;
            _stopLossExplicitLayout = explicitLayout;
        }

        ScanReport? effectiveReport = explicitReport ?? _stopLossExplicitReport;
        if (effectiveReport is null)
        {
            if (_caseBatch is not { ExecutionFinished: true })
            {
                _lastAccountStopLossAssessment = null;
                AccountStopLossCard.Visibility = Visibility.Collapsed;
                UpdateCompactHeader();
                return;
            }

            effectiveReport = BuildCombinedPostRemediationAssessmentReport();
        }

        SteamLayout effectiveLayout = explicitLayout ?? _stopLossExplicitLayout ?? _findingScopeLayout;
        SteamAccountExposureAssessment assessment = SteamAccountExposureAssessor.Assess(effectiveReport, effectiveLayout);
        bool firstActivation = _lastAccountStopLossAssessment is null;
        _lastAccountStopLossAssessment = assessment;

        RenderAccountStopLossAssessment(assessment);
        AccountStopLossCard.Visibility = Visibility.Visible;

        if (firstActivation)
        {
            bool tallViewport = WindowLayout.ActualHeight <= 0 || WindowLayout.ActualHeight >= 680;
            AccountStopLossCard.IsExpanded = tallViewport && assessment.ExposureLevel >= SteamAccountExposureLevel.Elevated;
        }

        UpdateCompactHeader();
    }

    private ScanReport BuildCombinedPostRemediationAssessmentReport()
    {
        List<Finding> mergedFindings = [];
        HashSet<string> seenIds = new(StringComparer.Ordinal);

        foreach (ScanReport? source in new[] { _caseScan, _caseContentFollowUp, _caseFollowUp, _lastReport })
        {
            if (source is null)
            {
                continue;
            }

            foreach (Finding finding in source.Findings)
            {
                if (finding is null)
                {
                    continue;
                }

                string dedupKey = string.IsNullOrWhiteSpace(finding.Id)
                    ? $"{finding.RuleId}|{finding.Target}"
                    : finding.Id;
                if (seenIds.Add(dedupKey))
                {
                    mergedFindings.Add(finding);
                }
            }
        }

        return new ScanReport
        {
            Mode = _caseScan?.Mode ?? _lastReport?.Mode ?? ScanMode.Quick,
            Coverage = _caseFollowUp?.Coverage ?? _caseScan?.Coverage ?? ScanCoverage.Complete,
            Findings = mergedFindings
        };
    }

    private void RenderAccountStopLossAssessment(SteamAccountExposureAssessment assessment)
    {
        if (AccountStopLossCard is null || AccountStopLossHeaderText is null ||
            AccountStopLossAccountsText is null || AccountStopLossSummaryText is null ||
            AccountStopLossReasonsText is null)
        {
            return;
        }

        (Brush bg, Brush border, Brush fg, string levelKey) = assessment.ExposureLevel switch
        {
            SteamAccountExposureLevel.Critical => (StopLossCriticalBackground, StopLossCriticalBorder, StopLossCriticalForeground, "V050.Ui.StopLoss.Level.Critical"),
            SteamAccountExposureLevel.Elevated => (StopLossElevatedBackground, StopLossElevatedBorder, StopLossElevatedForeground, "V050.Ui.StopLoss.Level.Elevated"),
            SteamAccountExposureLevel.Low => (StopLossLowBackground, StopLossLowBorder, StopLossLowForeground, "V050.Ui.StopLoss.Level.Low"),
            _ => (StopLossNoneBackground, StopLossNoneBorder, StopLossNoneForeground, "V050.Ui.StopLoss.Level.None")
        };

        AccountStopLossCard.Background = bg;
        AccountStopLossCard.BorderBrush = border;
        AccountStopLossHeaderText.Foreground = fg;
        AccountStopLossHeaderText.Text = DisplayText.Format("V050.Ui.StopLoss.CardHeader", DisplayText.Get(levelKey));

        if (assessment.Accounts.Count > 0)
        {
            string recentTag = DisplayText.Get("V050.Ui.StopLoss.AccountRecentTag");
            string accountsText = string.Join(" · ", assessment.Accounts.Select(a =>
                $"{a.AccountMask} (**{a.SteamIdSuffix}){(a.MostRecent ? recentTag : string.Empty)}"));
            AccountStopLossAccountsText.Text = DisplayText.Format("V050.Ui.StopLoss.AccountsPrefix", accountsText);
        }
        else
        {
            AccountStopLossAccountsText.Text = DisplayText.Get("V050.Ui.StopLoss.NoAccounts");
        }

        AccountStopLossSummaryText.Text = assessment.SummaryText.Display;
        AccountStopLossReasonsText.Text = string.Join(" ", assessment.ReasonTexts.Select(r => r.Display));

        CheckBox?[] stepBoxes =
        [
            StopLossStep1CheckBox,
            StopLossStep2CheckBox,
            StopLossStep3CheckBox,
            StopLossStep4CheckBox
        ];

        for (int i = 0; i < stepBoxes.Length; i++)
        {
            CheckBox? box = stepBoxes[i];
            if (box is null)
            {
                continue;
            }

            if (i >= assessment.Checklist.Count)
            {
                box.Visibility = Visibility.Collapsed;
                continue;
            }

            SteamAccountRemediationStep step = assessment.Checklist[i];
            box.Visibility = Visibility.Visible;
            box.Tag = step.StepKey;
            bool isChecked = _stopLossCheckedSteps.GetValueOrDefault(step.StepKey, false);
            box.IsChecked = isChecked;

            string title = step.TitleText.Display;
            string action = step.ActionText.Display;
            bool shortViewport = WindowLayout.ActualHeight > 0 && WindowLayout.ActualHeight < 540;

            StackPanel stepPanel = new();
            stepPanel.Children.Add(new TextBlock
            {
                Text = title,
                FontSize = 11,
                FontWeight = FontWeights.SemiBold,
                Foreground = FreezeBrush(0x0F, 0x17, 0x2A),
                TextWrapping = TextWrapping.Wrap
            });
            stepPanel.Children.Add(new TextBlock
            {
                Tag = "StopLossActionDetail",
                Text = action,
                FontSize = 10.5,
                Foreground = FreezeBrush(0x47, 0x55, 0x69),
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 1, 0, 0),
                Visibility = shortViewport ? Visibility.Collapsed : Visibility.Visible
            });

            box.Content = stepPanel;
            box.ToolTip = $"{title}\n{action}";
            AutomationProperties.SetName(box, title);
        }

        UpdateStopLossChecklistProgress();
    }

    private void StopLossStepCheckBox_Changed(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox { Tag: string stepKey } box)
        {
            _stopLossCheckedSteps[stepKey] = box.IsChecked == true;
            UpdateStopLossChecklistProgress();
        }
    }

    private void UpdateStopLossChecklistProgress()
    {
        if (AccountStopLossProgressText is null)
        {
            return;
        }

        int total = _lastAccountStopLossAssessment?.Checklist.Count ?? 4;
        int completed = (_lastAccountStopLossAssessment?.Checklist ?? [])
            .Count(step => _stopLossCheckedSteps.GetValueOrDefault(step.StepKey, false));
        AccountStopLossProgressText.Text = DisplayText.Format("V050.Ui.StopLoss.ChecklistProgress", completed, total);
    }

    private void RefreshCloudSyncLocalizedUi()
    {
        RefreshAppUpdateBanner();

        if (_footerShowsRulesHotUpdated && _activeRulesSnapshot is { } snap && _lastReport is null && !_busy && FooterText is not null)
        {
            FooterText.Text = DisplayText.Format(
                "V050.Ui.Footer.RulesUpdated",
                snap.Metadata.Version,
                snap.Metadata.HashRuleCount);
        }

        if (_lastAccountStopLossAssessment is not null && AccountStopLossCard?.Visibility == Visibility.Visible)
        {
            UpdateAccountStopLossCard();
        }
    }

    private void AccountStopLossCard_Expanded(object sender, RoutedEventArgs e)
    {
        if (ScanOptionsExpander is not null && WindowLayout.ActualHeight < 680)
        {
            ScanOptionsExpander.IsExpanded = false;
        }
    }
}
