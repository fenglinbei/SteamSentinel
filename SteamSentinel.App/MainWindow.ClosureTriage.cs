using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Threading;
using SteamSentinel.App.Controls;
using SteamSentinel.App.Dialogs;
using SteamSentinel.App.Services;
using SteamSentinel.App.ViewModels;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Reporting;

namespace SteamSentinel.App;

public partial class MainWindow
{
    internal const string ScheduledTasksAccessDeniedCheck = "closure.scheduled_tasks_access_denied";

    private static readonly Regex ClosureSubCodeRegex = new(
        @"\[(closure\.[A-Za-z0-9_.-]+)\]",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private ClosurePreflightSnapshot? _activeClosurePreflight;
    private ClosureWaitCoordinator? _closureWaitCoordinator;
    private DispatcherTimer? _closureWaitPollTimer;
    private CancellationTokenSource? _closureWaitPollCts;
    private bool _closureWaitPollInFlight;
    private bool _closureRulesUpdateAvailable;

    /// <summary>当前生效的闭合预检快照（若未执行预检则为 null）。</summary>
    internal ClosurePreflightSnapshot? ActiveClosurePreflight => _activeClosurePreflight;

    /// <summary>是否存在导致整批清理锁定的闭合阻塞或等待状态（禁止通过取消部分勾选产生假清理）。</summary>
    internal bool IsClosureRemediationLocked =>
        _activeClosurePreflight is { IsBlocked: true } ||
        _closureWaitCoordinator is { State: ClosureWaitState.Waiting };

    /// <summary>检查预检快照是否包含“计划任务无权限未检”缺口。</summary>
    internal static bool HasScheduledTasksIncompleteCheck(ClosurePreflightSnapshot? snapshot) =>
        snapshot is not null &&
        snapshot.IncompleteChecks.Contains(ScheduledTasksAccessDeniedCheck, StringComparer.Ordinal);

    private void InitializeClosureTriageIntegration()
    {
        if (this.ClosureTriageCard is null)
        {
            return;
        }

        this.ClosureTriageCard.PreviewProvider = BuildClosureDiagnosticPreviewJson;
        this.ClosureTriageCard.PrimaryActionRequested += OnClosureTriagePrimaryActionRequested;
        this.ClosureTriageCard.SubmitDiagnosticRequested += OnClosureTriageSubmitDiagnosticRequested;
        this.ClosureTriageCard.CancelWaitRequested += OnClosureTriageCancelWaitRequested;
    }

    private void DisposeClosureTriageIntegration()
    {
        StopClosureWaitPollTimer();

        if (_closureWaitPollCts is not null)
        {
            try { _closureWaitPollCts.Cancel(); }
            catch (ObjectDisposedException) { }
            _closureWaitPollCts.Dispose();
            _closureWaitPollCts = null;
        }

        if (this.ClosureTriageCard is not null)
        {
            this.ClosureTriageCard.PreviewProvider = null;
            this.ClosureTriageCard.PrimaryActionRequested -= OnClosureTriagePrimaryActionRequested;
            this.ClosureTriageCard.SubmitDiagnosticRequested -= OnClosureTriageSubmitDiagnosticRequested;
            this.ClosureTriageCard.CancelWaitRequested -= OnClosureTriageCancelWaitRequested;
        }
    }

    private ClosureWaitCoordinator GetOrCreateClosureWaitCoordinator()
    {
        if (_closureWaitCoordinator is null)
        {
            _closureWaitCoordinator = new ClosureWaitCoordinator(
                new PendingClosureWaitStore(),
                new WindowsRunOnceStartupRegistration(),
                () => DateTimeOffset.UtcNow,
                FetchLatestRulesForClosureWaitAsync);
        }

        return _closureWaitCoordinator;
    }

    /// <summary>仅在真实交互窗口启动后恢复跨重启等待或已就绪的续清状态。</summary>
    private async Task RestorePendingClosureWaitOnStartupAsync()
    {
        if (!ShouldRunInteractiveCloudStartup() ||
            _windowClosed ||
            Application.Current is App { AdministratorWindowRequested: true })
        {
            return;
        }

        try
        {
            ClosureWaitCoordinator coordinator = GetOrCreateClosureWaitCoordinator();
            ClosureWaitState restoredState = coordinator.Restore();
            if (_windowClosed)
            {
                return;
            }

            if (restoredState == ClosureWaitState.Waiting && coordinator.Current is { } waitingRecord)
            {
                this.ClosureTriageCard?.ShowWaiting(waitingRecord, coordinator.ResumesAfterRestart);
                UpdateRemediationEligibility();
                UpdateCompactHeader();
                ScheduleNextClosureWaitPoll();

                if (coordinator.GetDelayUntilNextPoll() == TimeSpan.Zero)
                {
                    await PollClosureWaitOnceAsync();
                }
            }
            else if (restoredState == ClosureWaitState.ReadyToContinue && coordinator.Current is { } readyRecord)
            {
                PresentClosureWaitReadyToContinue(readyRecord);
                if (Visibility != Visibility.Visible)
                {
                    ShowAndActivateFromTray();
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppErrorLog.Write("RestorePendingClosureWait", ex);
        }
    }

    private void ClearTransientClosurePreflightForNewScan()
    {
        _activeClosurePreflight = null;
        _closureRulesUpdateAvailable = false;
        if (this.ClosureTriageCard?.State == ClosureWaitState.NeedsAction)
        {
            this.ClosureTriageCard.HideCard();
        }
    }

    /// <summary>
    /// 扫描完成后执行纯只读闭合预检；遇未知阻塞项且非离线模式时先尝试拉取一次在线签名规则，
    /// 若仍存在未知阻塞项则展示状态一单卡片并锁定整批清理。
    /// </summary>
    internal async Task EvaluatePostScanClosurePreflightAsync(ScanReport report, CancellationToken cancellationToken)
    {
        if (_windowClosed || report is null)
        {
            return;
        }

        try
        {
            ClosurePreflightSnapshot snapshot = await Task.Run(
                () => SteamAlertClosurePreflight.Evaluate(report, _coordinator.Rules, _findingScopeLayout),
                cancellationToken);

            if (_windowClosed)
            {
                return;
            }

            bool rulesUpdateAvailable = false;
            if (snapshot.IsBlocked &&
                snapshot.Blockers.Any(b => b.Reason == ClosureBlockReason.UnknownPayload))
            {
                NetworkSettings settings = NetworkSettingsStore.Read(_networkSettingsPath).Settings;
                bool canCheckOnline = settings.UpdateMode != NetworkUpdateMode.OfflineManualOnly &&
                                      (ShouldRunInteractiveCloudStartup() || _onlineUpdateService is not null);
                if (canCheckOnline)
                {
                    try
                    {
                        UpdateCheckResult updateResult = await GetOrCreateOnlineUpdateService()
                            .CheckForUpdatesAsync(settings, isManualCheck: false, cancellationToken);
                        if (!_windowClosed)
                        {
                            ApplyUpdateCheckResult(updateResult, persistSyncState: true);
                            if (updateResult.RulesUpdated)
                            {
                                snapshot = await Task.Run(
                                    () => SteamAlertClosurePreflight.Evaluate(report, _coordinator.Rules, _findingScopeLayout),
                                    cancellationToken);
                            }
                            else if (!string.IsNullOrWhiteSpace(updateResult.RemoteRuleVersion) &&
                                     !string.Equals(updateResult.RemoteRuleVersion, updateResult.CurrentRuleVersion, StringComparison.OrdinalIgnoreCase))
                            {
                                rulesUpdateAvailable = true;
                            }
                        }
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        AppErrorLog.Write("ClosurePreflightRuleCheck", ex);
                    }
                }
            }

            if (!_windowClosed)
            {
                ApplyClosurePreflightSnapshot(snapshot, rulesUpdateAvailable);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // 扫描取消时静默退出预检。
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppErrorLog.Write("EvaluatePostScanClosurePreflight", ex);
            if (!_windowClosed)
            {
                ApplyClosurePreflightSnapshot(BuildFallbackClosureSnapshotFromCode("closure.preflight_failed"), rulesUpdateAvailable: false);
            }
        }
    }

    internal void ApplyClosurePreflightSnapshot(ClosurePreflightSnapshot? snapshot, bool rulesUpdateAvailable = false)
    {
        _activeClosurePreflight = snapshot;
        _closureRulesUpdateAvailable = rulesUpdateAvailable;

        if (snapshot is { IsBlocked: true })
        {
            if (_closureWaitCoordinator is not { State: ClosureWaitState.Waiting or ClosureWaitState.ReadyToContinue })
            {
                this.ClosureTriageCard?.ShowNeedsAction(snapshot, rulesUpdateAvailable);
            }
        }
        else if (this.ClosureTriageCard?.State == ClosureWaitState.NeedsAction)
        {
            this.ClosureTriageCard.HideCard();
        }

        if (_lastReport is not null &&
            (snapshot is { IsBlocked: true } || HasScheduledTasksIncompleteCheck(snapshot)))
        {
            UpdateSummary(_lastReport);
        }

        UpdateRemediationEligibility();
        UpdateBatchOutcomeBanner();
        UpdateCompactHeader();
    }

    /// <summary>将 Broker 抛出的 ClosureBlockedException 收敛到单卡片状态一，替代旧多行报错弹窗。</summary>
    internal void ConvergeClosureBlockedException(ClosureBlockedException exception)
    {
        ArgumentNullException.ThrowIfNull(exception);

        _activeClosurePreflight = exception.Snapshot;
        _closureRulesUpdateAvailable = false;
        if (ResultTabs is not null)
        {
            ResultTabs.SelectedIndex = 0;
        }

        this.ClosureTriageCard?.ShowNeedsAction(exception.Snapshot, rulesUpdateAvailable: false);
        HeaderStatusText.Text = DisplayText.Get("V053.ClosureCard.Title.NeedsAction");
        HeaderDetailText.Text = string.Empty;
        UpdateHeaderStatusTone(HeaderStatusTone.Warning);
        UpdateRemediationEligibility();
        UpdateBatchOutcomeBanner();
        UpdateCompactHeader();
    }

    /// <summary>
    /// 检测 Broker 执行回执中是否包含 [closure.*] 闭合阻断子码；
    /// 若命中则重新执行只读预检并收敛至单卡片状态一，返回 true 以避免弹出旧多行报错窗。
    /// </summary>
    internal async Task<bool> TryConvergeBrokerClosureReceiptAsync(RemediationBatchSession batch, ScanReport original)
    {
        if (!TryExtractClosureSubCode(batch, out string? subCode))
        {
            return false;
        }

        ClosurePreflightSnapshot? refreshed = null;
        try
        {
            ScanReport augmented = AugmentReportWithPlanSeeds(original, batch);
            refreshed = await Task.Run(
                () => SteamAlertClosurePreflight.Evaluate(augmented, _coordinator.Rules, _findingScopeLayout));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppErrorLog.Write("ReevaluatePreflightAfterBrokerClosure", ex);
        }

        ClosurePreflightSnapshot effective = refreshed is { IsBlocked: true }
            ? refreshed
            : BuildFallbackClosureSnapshotFromCode(subCode!);

        _activeClosurePreflight = effective;
        _closureRulesUpdateAvailable = false;

        if (ResultTabs is not null)
        {
            ResultTabs.SelectedIndex = 0;
        }

        this.ClosureTriageCard?.ShowNeedsAction(effective, rulesUpdateAvailable: false);
        HeaderStatusText.Text = DisplayText.Get("V053.ClosureCard.Title.NeedsAction");
        HeaderDetailText.Text = string.Empty;
        UpdateHeaderStatusTone(HeaderStatusTone.Warning);
        UpdateRemediationEligibility();
        UpdateBatchOutcomeBanner();
        UpdateCompactHeader();
        return true;
    }

    private string BuildClosureDiagnosticPreviewJson(bool includeBlockerIdentifiers)
    {
        CloudTelemetryClient client = GetOrCreateCloudTelemetryClient();
        TelemetrySanitizationInput input = BuildDiagnosticTelemetryInput(
            userNote: null,
            closurePreflightOverride: _activeClosurePreflight,
            includeBlockerIdentifiers: includeBlockerIdentifiers);
        return client.BuildTicketPreview(input).PreviewJson;
    }

    private async void OnClosureTriagePrimaryActionRequested(object? sender, ClosureTriagePrimaryAction action)
    {
        if (_busy || _windowClosed)
        {
            return;
        }

        switch (action)
        {
            case ClosureTriagePrimaryAction.UpdateRulesAndRetry:
                await HandleClosureUpdateRulesAndRetryAsync();
                break;

            case ClosureTriagePrimaryAction.SubmitDiagnostic:
                OpenClosureDiagnosticTicketDialog();
                break;

            case ClosureTriagePrimaryAction.RetryAsAdministrator:
                await OpenAdministratorWindowAsync();
                break;

            case ClosureTriagePrimaryAction.Rescan:
                await HandleClosureRescanAsync();
                break;

            case ClosureTriagePrimaryAction.ContinueCleanup:
                await HandleClosureContinueCleanupAsync();
                break;
        }
    }

    private void OnClosureTriageSubmitDiagnosticRequested(object? sender, EventArgs e)
    {
        if (_busy || _windowClosed)
        {
            return;
        }

        OpenClosureDiagnosticTicketDialog();
    }

    private void OnClosureTriageCancelWaitRequested(object? sender, EventArgs e)
    {
        _closureWaitCoordinator?.CancelWait();
        StopClosureWaitPollTimer();

        if (_activeClosurePreflight is { IsBlocked: true } snapshot)
        {
            this.ClosureTriageCard?.ShowNeedsAction(snapshot, _closureRulesUpdateAvailable);
        }
        else
        {
            this.ClosureTriageCard?.HideCard();
        }

        UpdateRemediationEligibility();
        UpdateCompactHeader();
    }

    private async Task HandleClosureUpdateRulesAndRetryAsync()
    {
        if (_busy || _windowClosed)
        {
            return;
        }

        SetBusy(true);
        ShowActivity(ActivityPhase.Working);
        try
        {
            NetworkSettings settings = NetworkSettingsStore.Read(_networkSettingsPath).Settings;
            UpdateCheckResult updateResult = await GetOrCreateOnlineUpdateService()
                .CheckForUpdatesAsync(settings, isManualCheck: true);
            if (_windowClosed)
            {
                return;
            }

            ApplyUpdateCheckResult(updateResult, persistSyncState: true);
            if (_lastReport is not null)
            {
                ClosurePreflightSnapshot snapshot = await Task.Run(
                    () => SteamAlertClosurePreflight.Evaluate(_lastReport, _coordinator.Rules, _findingScopeLayout));
                ApplyClosurePreflightSnapshot(snapshot, rulesUpdateAvailable: false);
            }
            else if (_activeClosurePreflight is { IsBlocked: true } previous)
            {
                ApplyClosurePreflightSnapshot(previous, rulesUpdateAvailable: false);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppErrorLog.Write("ClosureUpdateRulesAndRetry", ex);
            FooterText.Text = MessageExceptions.Display(ex);
            if (_activeClosurePreflight is { IsBlocked: true } previous)
            {
                ApplyClosurePreflightSnapshot(previous, rulesUpdateAvailable: false);
            }
        }
        finally
        {
            SetBusy(false);
        }
    }

    private async Task HandleClosureRescanAsync()
    {
        if (_busy || _windowClosed)
        {
            return;
        }

        if (_lastReport is not null)
        {
            (ScanMode mode, List<string> roots, ScanOptions? settings) = CreateRemediationRescanRequest(_lastReport);
            await StartScanAsync(mode, roots, suppliedContentOptions: settings);
        }
        else
        {
            await StartScanAsync(ScanMode.Quick, []);
        }
    }

    /// <summary>
    /// 构造用于闭合分流卡片的加密诊断与可选样本上传对话窗口，
    /// 将卡片上的识别码开关与 2A 独立样本勾选状态完整透传至弹窗。
    /// </summary>
    internal DiagnosticTicketDialog CreateClosureDiagnosticTicketDialog(
        Action<string>? copyToClipboard = null,
        Func<string, string, Window?>? previewWindowFactory = null,
        ClosurePreflightSnapshot? closurePreflight = null,
        bool? includeBlockerIdentifiers = null,
        bool? allowBlockerIdentifierToggle = null,
        bool? includeSuspectedSamples = null,
        IReadOnlyList<string>? selectedSampleLocalPaths = null)
    {
        ClosurePreflightSnapshot? effectiveClosure = closurePreflight ?? _activeClosurePreflight;
        bool effectiveIncludeIdentifiers = includeBlockerIdentifiers ?? (this.ClosureTriageCard?.IncludeBlockerIdentifiers == true);
        bool effectiveAllowToggle = allowBlockerIdentifierToggle ??
            (effectiveClosure is { Blockers.Count: > 0 } snap &&
             !snap.Blockers.All(b => b.Reason == ClosureBlockReason.ReparsePointRejected));
        bool effectiveIncludeSamples = includeSuspectedSamples ?? (this.ClosureTriageCard?.IncludeSuspectedSamples == true);
        IReadOnlyList<string>? effectiveSelectedSamplePaths = selectedSampleLocalPaths ??
            (effectiveIncludeSamples ? this.ClosureTriageCard?.SelectedSampleLocalPaths : null);

        CloudTelemetryClient telemetryClient = GetOrCreateCloudTelemetryClient();
        return new DiagnosticTicketDialog(
            telemetryClient,
            () => NetworkSettingsStore.Read(_networkSettingsPath).Settings,
            note => BuildDiagnosticTelemetryInput(note, effectiveClosure, effectiveIncludeIdentifiers),
            copyToClipboard,
            previewWindowFactory,
            effectiveClosure,
            effectiveIncludeIdentifiers,
            effectiveAllowToggle,
            effectiveIncludeSamples,
            effectiveSelectedSamplePaths);
    }

    private void OpenClosureDiagnosticTicketDialog()
    {
        if (_busy || _windowClosed)
        {
            return;
        }

        DiagnosticTicketDialog dialog = CreateClosureDiagnosticTicketDialog();
        dialog.Owner = this;
        dialog.ShowDialog();

        // 只要 L1 诊断工单成功（dialog.LastReceipt 非空），即照常进入 1A 跨重启等待，
        // 绝不受 L2 样本上传未勾选或部分失败阻塞。
        if (dialog.LastReceipt is { } receipt &&
            _activeClosurePreflight is { Blockers.Count: > 0 } currentSnapshot &&
            currentSnapshot.Blockers.All(b => b.Reason == ClosureBlockReason.UnknownPayload))
        {
            BeginClosureWaitFromReceipt(receipt.TicketCode, currentSnapshot);
        }
    }

    private void BeginClosureWaitFromReceipt(string ticketCode, ClosurePreflightSnapshot snapshot)
    {
        List<string> localPaths = [];
        List<string> displayPaths = [];
        foreach (ClosureBlockerItem blocker in snapshot.Blockers)
        {
            string local = string.IsNullOrWhiteSpace(blocker.LocalPath) ? blocker.DisplayPath : blocker.LocalPath;
            if (string.IsNullOrWhiteSpace(local))
            {
                continue;
            }

            string display = SteamAlertClosurePreflight.FormatMaskedDisplayPath(
                string.IsNullOrWhiteSpace(blocker.DisplayPath) ? local : blocker.DisplayPath);
            localPaths.Add(local.Trim());
            displayPaths.Add(display);
        }

        if (localPaths.Count == 0)
        {
            return;
        }

        try
        {
            ClosureWaitCoordinator coordinator = GetOrCreateClosureWaitCoordinator();
            IReadOnlyList<string> intendedKeys = CaptureIntendedTargetKeys();
            string baseRuleVersion = _activeRulesSnapshot?.Metadata.Version ?? _coordinator.Rules.Version;
            PendingClosureWaitRecord record = coordinator.BeginWait(
                ticketCode,
                localPaths,
                displayPaths,
                intendedKeys,
                baseRuleVersion,
                preserveEmptySelection: intendedKeys.Count == 0);

            this.ClosureTriageCard?.ShowWaiting(record, coordinator.ResumesAfterRestart);
            ScheduleNextClosureWaitPoll();
            UpdateRemediationEligibility();
            UpdateCompactHeader();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppErrorLog.Write("BeginClosureWait", ex);
        }
    }

    private async Task HandleClosureContinueCleanupAsync()
    {
        if (_busy || _windowClosed)
        {
            return;
        }

        PendingClosureWaitRecord? resolvedRecord = _closureWaitCoordinator?.Current;
        IReadOnlyList<string> intendedKeys = resolvedRecord?.IntendedTargetKeys ?? [];
        bool preserveEmptySelection = resolvedRecord?.PreserveEmptySelection == true;
        // 严禁在重启后丢失 ConfirmedMalwarePaths 时回退到整组 BlockerLocalPaths，防止把良性/未确认项误勾回。
        IReadOnlyList<string> confirmedBlockerPaths = resolvedRecord?.Resolution == ClosureWaitResolution.ConfirmedMalware
            ? (resolvedRecord.ConfirmedMalwarePaths ?? _closureWaitCoordinator?.ConfirmedMalwarePaths ?? [])
            : [];

        _closureWaitCoordinator?.CompleteWait();
        StopClosureWaitPollTimer();
        this.ClosureTriageCard?.HideCard();
        _activeClosurePreflight = null;
        _closureRulesUpdateAvailable = false;

        try
        {
            ApplyActiveRulesSnapshot(_loadActiveRules(), announceInFooter: false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppErrorLog.Write("ReloadRulesBeforeContinueCleanup", ex);
        }

        if (_lastReport is not null)
        {
            (ScanMode mode, List<string> roots, ScanOptions? settings) = CreateRemediationRescanRequest(_lastReport);
            await StartScanAsync(mode, roots, suppliedContentOptions: settings);
        }
        else
        {
            await StartScanAsync(ScanMode.Quick, []);
        }

        if (_windowClosed)
        {
            return;
        }

        if (intendedKeys.Count > 0 || preserveEmptySelection || confirmedBlockerPaths.Count > 0)
        {
            IReadOnlyList<string> addedDisplayPaths = RestoreIntendedSelectionsAfterWait(intendedKeys, confirmedBlockerPaths, preserveEmptySelection);
            if (addedDisplayPaths.Count > 0 && FooterText is not null)
            {
                FooterText.Text = DisplayText.Format(
                    "V053.ClosureWait.AddedItemsHeader",
                    string.Join(", ", addedDisplayPaths));
            }
        }
    }

    private void PresentClosureWaitReadyToContinue(PendingClosureWaitRecord record)
    {
        IReadOnlyList<string>? addedItems = null;
        if (record.Resolution == ClosureWaitResolution.ConfirmedMalware)
        {
            IReadOnlyList<string> malwarePaths = record.ConfirmedMalwarePaths ?? _closureWaitCoordinator?.ConfirmedMalwarePaths ?? [];
            addedItems = malwarePaths.Select(SteamAlertClosurePreflight.FormatMaskedDisplayPath).ToArray();
        }
        this.ClosureTriageCard?.ShowReadyToContinue(record, addedItems);
        UpdateRemediationEligibility();
        UpdateCompactHeader();
    }

    private void ScheduleNextClosureWaitPoll()
    {
        StopClosureWaitPollTimer();
        if (_windowClosed || _closureWaitCoordinator is not { State: ClosureWaitState.Waiting } coordinator)
        {
            return;
        }

        TimeSpan delay = coordinator.GetDelayUntilNextPoll() ?? ClosureWaitCoordinator.GetBackoffDelay(0);
        if (delay < TimeSpan.FromSeconds(5))
        {
            delay = TimeSpan.FromSeconds(5);
        }

        _closureWaitPollTimer = new DispatcherTimer(DispatcherPriority.Background, Dispatcher)
        {
            Interval = delay
        };
        _closureWaitPollTimer.Tick += async (_, _) => await PollClosureWaitOnceAsync();
        _closureWaitPollTimer.Start();
    }

    private void StopClosureWaitPollTimer()
    {
        if (_closureWaitPollTimer is null)
        {
            return;
        }

        _closureWaitPollTimer.Stop();
        _closureWaitPollTimer = null;
    }

    private async Task PollClosureWaitOnceAsync()
    {
        if (_windowClosed ||
            _closureWaitPollInFlight ||
            _closureWaitCoordinator is not { State: ClosureWaitState.Waiting } coordinator)
        {
            return;
        }

        _closureWaitPollInFlight = true;
        StopClosureWaitPollTimer();
        _closureWaitPollCts?.Cancel();
        _closureWaitPollCts?.Dispose();
        _closureWaitPollCts = new CancellationTokenSource();

        try
        {
            ClosureWaitState newState = await coordinator.PollAsync(_closureWaitPollCts.Token);
            if (_windowClosed)
            {
                return;
            }

            if (newState == ClosureWaitState.ReadyToContinue && coordinator.Current is { } readyRecord)
            {
                try
                {
                    ApplyActiveRulesSnapshot(_loadActiveRules(), announceInFooter: false);
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    AppErrorLog.Write("ApplyRulesAfterClosureWaitResolved", ex);
                }

                PresentClosureWaitReadyToContinue(readyRecord);
                if (Visibility != Visibility.Visible)
                {
                    ShowAndActivateFromTray();
                }
            }
            else if (newState == ClosureWaitState.Waiting)
            {
                ScheduleNextClosureWaitPoll();
            }
        }
        catch (OperationCanceledException)
        {
            // 窗口关闭或重调度时静默取消。
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppErrorLog.Write("PollClosureWaitOnce", ex);
            if (!_windowClosed && coordinator.State == ClosureWaitState.Waiting)
            {
                ScheduleNextClosureWaitPoll();
            }
        }
        finally
        {
            _closureWaitPollInFlight = false;
        }
    }

    private async Task<RuleSet?> FetchLatestRulesForClosureWaitAsync(CancellationToken cancellationToken)
    {
        NetworkSettings settings = NetworkSettingsStore.Read(_networkSettingsPath).Settings;
        if (settings.UpdateMode == NetworkUpdateMode.OfflineManualOnly)
        {
            return _loadActiveRules().Rules;
        }

        UpdateCheckResult result = await GetOrCreateOnlineUpdateService()
            .CheckForUpdatesAsync(settings, isManualCheck: false, cancellationToken)
            .ConfigureAwait(false);

        if (result.RulesUpdated && !_windowClosed && !Dispatcher.HasShutdownStarted)
        {
            await Dispatcher.InvokeAsync(() => ApplyUpdateCheckResult(result, persistSyncState: true));
        }

        return _loadActiveRules().Rules;
    }

    internal static string BuildIntendedTargetKey(Finding finding)
    {
        string normalized = (finding.Target ?? string.Empty).Trim().ToUpperInvariant();
        string hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(normalized)));
        string actions = string.Join(",", finding.SuggestedActions.OrderBy(a => (int)a).Select(a => ((int)a).ToString()));
        return $"ak|{(int)finding.Category}|{actions}|{hash}";
    }

    private IReadOnlyList<string> CaptureIntendedTargetKeys() =>
        Findings
            .Where(item => item.IsSelected && item.CanSelect)
            .Select(item => BuildIntendedTargetKey(item.Finding))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

    private IReadOnlyList<string> RestoreIntendedSelectionsAfterWait(
        IReadOnlyList<string> intendedKeys,
        IReadOnlyList<string> confirmedBlockerPaths,
        bool preserveEmptySelection = false)
    {
        HashSet<string> intendedSet = new(intendedKeys, StringComparer.OrdinalIgnoreCase);
        HashSet<string> confirmedBlockerSet = new(confirmedBlockerPaths, StringComparer.OrdinalIgnoreCase);
        List<string> newlyAddedDisplayPaths = [];

        foreach (FindingItemViewModel item in Findings)
        {
            if (!item.CanSelect)
            {
                continue;
            }

            string key = BuildIntendedTargetKey(item.Finding);
            bool wasIntended = intendedSet.Contains(key);
            // 仅将确诊恶意文件及其精确关联行纳入续清勾选，绝不因同路径进程行而静默勾回取消勾选的薄壳文件。
            bool isConfirmedBlocker = confirmedBlockerSet.Contains(item.Finding.Target) ||
                (!string.IsNullOrWhiteSpace(item.Finding.RelatedFilePath) &&
                 confirmedBlockerSet.Contains(item.Finding.RelatedFilePath));

            if (wasIntended)
            {
                item.IsSelected = true;
            }
            else if (isConfirmedBlocker)
            {
                item.IsSelected = true;
                string displaySource = string.IsNullOrWhiteSpace(item.Finding.RelatedFilePath)
                    ? item.Finding.Target
                    : item.Finding.RelatedFilePath;
                string masked = SteamAlertClosurePreflight.FormatMaskedDisplayPath(displaySource);
                if (!newlyAddedDisplayPaths.Contains(masked, StringComparer.OrdinalIgnoreCase))
                {
                    newlyAddedDisplayPaths.Add(masked);
                }
            }
            else if (intendedSet.Count > 0 || preserveEmptySelection)
            {
                item.IsSelected = false;
            }
        }

        UpdateRemediationEligibility();
        return newlyAddedDisplayPaths;
    }

    private static ScanReport AugmentReportWithPlanSeeds(ScanReport original, RemediationBatchSession batch)
    {
        List<Finding> merged = [.. original.Findings];
        foreach (RemediationPlan plan in batch.Plans)
        {
            foreach (RemediationAction action in plan.Actions)
            {
                if (action.Type != RemediationActionType.QuarantineFile ||
                    string.IsNullOrWhiteSpace(action.Target) ||
                    string.IsNullOrWhiteSpace(action.ExpectedSha256))
                {
                    continue;
                }

                if (merged.Any(f => string.Equals(f.Target, action.Target, StringComparison.OrdinalIgnoreCase) &&
                                    string.Equals(f.Sha256, action.ExpectedSha256, StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                merged.Add(new Finding
                {
                    RuleId = action.ContentEvidenceRuleId ?? "BROKER-PLAN-SEED",
                    Category = FindingCategory.File,
                    Target = action.Target,
                    Sha256 = action.ExpectedSha256,
                    TargetSha256 = action.ExpectedSha256,
                    ContentPath = action.Target,
                    CanRemediate = true,
                    SuggestedActions = [SuggestedActionKind.QuarantineFile]
                });
            }
        }

        return new ScanReport
        {
            ScanId = original.ScanId,
            ProductVersion = original.ProductVersion,
            BuildIdentity = original.BuildIdentity,
            RuleSetVersion = original.RuleSetVersion,
            Mode = original.Mode,
            Coverage = original.Coverage,
            StatusSchemaVersion = original.StatusSchemaVersion,
            ExecutionState = original.ExecutionState,
            CompletedAtUtc = original.CompletedAtUtc,
            Roots = original.Roots,
            Findings = merged
        };
    }

    private static bool TryExtractClosureSubCode(RemediationBatchSession batch, out string? subCode)
    {
        subCode = null;
        IEnumerable<string?> candidates = batch.Results
            .SelectMany(r => r.DisplayErrors.Concat(r.Actions.Select(a => a.Message)))
            .Concat(batch.Targets.SelectMany(t => new[] { t.Reason, t.ReasonDetailsText.OriginalText }));

        foreach (string? text in candidates)
        {
            if (string.IsNullOrWhiteSpace(text))
            {
                continue;
            }

            Match match = ClosureSubCodeRegex.Match(text);
            if (match.Success)
            {
                subCode = match.Groups[1].Value;
                return true;
            }
        }

        return false;
    }

    private static ClosurePreflightSnapshot BuildFallbackClosureSnapshotFromCode(string subCode)
    {
        List<string> incompleteChecks = string.Equals(subCode, ScheduledTasksAccessDeniedCheck, StringComparison.Ordinal)
            ? [ScheduledTasksAccessDeniedCheck]
            : [];

        return new ClosurePreflightSnapshot(
            IsBlocked: true,
            SummaryErrorCode: subCode,
            Blockers: [],
            PlaceholderNotes: [],
            IncompleteChecks: incompleteChecks,
            CheckedAtUtc: DateTimeOffset.UtcNow);
    }
}
