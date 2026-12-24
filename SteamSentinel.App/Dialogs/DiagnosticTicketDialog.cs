using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using SteamSentinel.App.Controls;
using SteamSentinel.App.Localization;
using SteamSentinel.App.Services;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Telemetry;

namespace SteamSentinel.App.Dialogs;

/// <summary>
/// 一键加密诊断码对话窗口。
/// 支持输入可选 200 字备注、调用 TelemetrySanitizer 预览脱敏内容、求解 MicroPow 并上传 SSDIAG1 密文，
/// 上传成功后自动复制短码 SS-XXXX-XXXX 至剪贴板并展示本地 SentTickets 留档路径。
/// </summary>
internal sealed class DiagnosticTicketDialog : Window
{
    private const int MaximumNoteCharacters = 200;

    private static readonly Brush NeutralStatusBrush = FreezeBrush(0x47, 0x55, 0x69);
    private static readonly Brush ErrorStatusBrush = FreezeBrush(0xB4, 0x23, 0x18);
    private static readonly Brush SuccessStatusBrush = FreezeBrush(0x04, 0x78, 0x57);
    private static readonly Brush SampleWarningBackground = FreezeBrush(0xFF, 0xF7, 0xED);
    private static readonly Brush SampleWarningBorder = FreezeBrush(0xFD, 0xBA, 0x74);
    private static readonly Brush SampleWarningTextBrush = FreezeBrush(0x9A, 0x34, 0x12);
    private static readonly Brush SampleSuccessBackground = FreezeBrush(0xEC, 0xFD, 0xF5);
    private static readonly Brush SampleSuccessBorder = FreezeBrush(0xA7, 0xF3, 0xD0);
    private static readonly Brush SampleUploadingBackground = FreezeBrush(0xF8, 0xFA, 0xFC);
    private static readonly Brush SampleUploadingBorder = FreezeBrush(0xCB, 0xD5, 0xE1);
    private static readonly Brush SampleBoxBackground = FreezeBrush(0xF8, 0xFA, 0xFC);
    private static readonly Brush SampleBoxBorder = FreezeBrush(0xE2, 0xE8, 0xF0);
    private static readonly Brush BodyTextBrush = FreezeBrush(0x0F, 0x17, 0x2A);

    private readonly CloudTelemetryClient _telemetryClient;
    private readonly Func<NetworkSettings> _loadSettings;
    private readonly Func<string?, TelemetrySanitizationInput> _buildInput;
    private readonly Action<string> _copyToClipboard;
    private readonly Func<string, string, Window?>? _previewWindowFactory;
    private readonly ClosurePreflightSnapshot? _closurePreflight;
    private readonly bool _allowBlockerIdentifierToggle;
    private readonly IReadOnlyList<ClosureSampleCandidate> _eligibleSampleCandidates;
    private readonly List<ClosureSampleCandidate> _selectedSampleCandidates = [];

    private readonly TextBlock _headingText;
    private readonly TextBlock _descriptionText;
    private readonly TextBlock _noteLabelText;
    private readonly TextBox _noteTextBox;
    private readonly TextBlock _noteCounterText;
    private readonly CheckBox _includeBlockerIdentifiersCheckBox;
    private readonly Border _sampleUploadPanel;
    private readonly CheckBox _sampleUploadCheckBox;
    private readonly TextBlock _sampleUploadNoticeText;
    private readonly Border _sampleListBorder;
    private readonly TextBlock _sampleSelectionCountText;
    private readonly StackPanel _sampleListPanel;
    private readonly TextBlock _previewSummaryText;
    private readonly Border _resultBanner;
    private readonly TextBlock _resultHeadingText;
    private readonly TextBox _ticketCodeBox;
    private readonly Button _copyAgainButton;
    private readonly TextBlock _archivePathText;
    private readonly Border _sampleStatusBanner;
    private readonly TextBlock _sampleStatusText;
    private readonly TextBlock _sampleArchivePathText;
    private readonly Button _retrySampleUploadButton;
    private readonly TextBlock _statusText;
    private readonly Button _previewButton;
    private readonly Button _submitButton;
    private readonly Button _closeButton;

    private CancellationTokenSource? _submitCts;
    private bool _submitting;
    private bool _suppressSampleSwitchEvents;
    private StatusKind _statusKind;
    private SampleStatusKind _sampleStatusKind;
    private string? _lastErrorMessage;
    private string? _lastSampleErrorMessage;
    private bool? _lastCopySucceeded;

    internal DiagnosticTicketPreview? LastPreview { get; private set; }
    internal TicketSubmissionReceipt? LastReceipt { get; private set; }
    internal SampleUploadReceipt? LastSampleReceipt { get; private set; }
    internal string? LastPreviewJson => LastPreview?.PreviewJson;
    internal bool IncludeBlockerIdentifiers =>
        _includeBlockerIdentifiersCheckBox.Visibility == Visibility.Visible &&
        _includeBlockerIdentifiersCheckBox.IsChecked == true;
    internal bool IncludeSuspectedSamples =>
        _sampleUploadPanel.Visibility == Visibility.Visible &&
        _sampleUploadCheckBox.Visibility == Visibility.Visible &&
        _sampleUploadCheckBox.IsChecked == true &&
        _selectedSampleCandidates.Count > 0;
    internal IReadOnlyList<string> SelectedSampleLocalPaths =>
        IncludeSuspectedSamples
            ? _selectedSampleCandidates.Select(candidate => candidate.LocalPath).ToArray()
            : [];

    private enum StatusKind { None, Uploading, Success, Failed }
    private enum SampleStatusKind { None, Uploading, Success, AlreadyUploaded, Failed }

    internal DiagnosticTicketDialog(
        CloudTelemetryClient telemetryClient,
        Func<NetworkSettings> loadSettings,
        Func<string?, TelemetrySanitizationInput> buildInput,
        Action<string>? copyToClipboard = null,
        Func<string, string, Window?>? previewWindowFactory = null,
        ClosurePreflightSnapshot? closurePreflight = null,
        bool includeBlockerIdentifiers = false,
        bool allowBlockerIdentifierToggle = true,
        bool includeSuspectedSamples = false,
        IReadOnlyList<string>? selectedSampleLocalPaths = null)
    {
        _telemetryClient = telemetryClient ?? throw new ArgumentNullException(nameof(telemetryClient));
        _loadSettings = loadSettings ?? throw new ArgumentNullException(nameof(loadSettings));
        _buildInput = buildInput ?? throw new ArgumentNullException(nameof(buildInput));
        _copyToClipboard = copyToClipboard ?? (text => Clipboard.SetText(text));
        _previewWindowFactory = previewWindowFactory;
        _closurePreflight = closurePreflight;
        _allowBlockerIdentifierToggle = allowBlockerIdentifierToggle &&
            closurePreflight is { Blockers.Count: > 0 } &&
            !closurePreflight.Blockers.All(b => b.Reason == ClosureBlockReason.ReparsePointRejected);
        _eligibleSampleCandidates = ClosureSampleCollector.ExtractEligibleCandidates(closurePreflight);

        Width = 660;
        Height = _eligibleSampleCandidates.Count > 0 ? 520 : 450;
        MinWidth = 480;
        MinHeight = 360;
        FontFamily = new FontFamily("Microsoft YaHei UI, Segoe UI");
        FontSize = 12;
        Background = new SolidColorBrush(Color.FromRgb(0xF4, 0xF6, 0xF9));
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ShowInTaskbar = false;
        UseLayoutRounding = true;
        SnapsToDevicePixels = true;

        NameScope.SetNameScope(this, new NameScope());

        Grid layout = new() { Name = "DiagnosticTicketLayout", Margin = new Thickness(14) };
        layout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        StackPanel body = new();

        _headingText = new TextBlock
        {
            Name = "TicketHeadingText",
            FontSize = 17,
            FontWeight = FontWeights.SemiBold,
            Foreground = new SolidColorBrush(Color.FromRgb(0x0F, 0x17, 0x2A)),
            TextWrapping = TextWrapping.Wrap
        };
        body.Children.Add(_headingText);

        _descriptionText = new TextBlock
        {
            Name = "TicketDescriptionText",
            Foreground = new SolidColorBrush(Color.FromRgb(0x33, 0x41, 0x55)),
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 6, 0, 10)
        };
        body.Children.Add(_descriptionText);

        DockPanel noteHeader = new() { Margin = new Thickness(0, 0, 0, 4) };
        _noteCounterText = new TextBlock
        {
            Name = "TicketNoteCounterText",
            Foreground = new SolidColorBrush(Color.FromRgb(0x64, 0x74, 0x8B)),
            FontSize = 11.5,
            VerticalAlignment = VerticalAlignment.Center
        };
        DockPanel.SetDock(_noteCounterText, Dock.Right);
        noteHeader.Children.Add(_noteCounterText);

        _noteLabelText = new TextBlock
        {
            Name = "TicketNoteLabelText",
            FontWeight = FontWeights.SemiBold,
            Foreground = new SolidColorBrush(Color.FromRgb(0x0F, 0x17, 0x2A)),
            TextWrapping = TextWrapping.Wrap
        };
        noteHeader.Children.Add(_noteLabelText);
        body.Children.Add(noteHeader);

        _noteTextBox = new TextBox
        {
            Name = "TicketNoteTextBox",
            MaxLength = MaximumNoteCharacters,
            AcceptsReturn = true,
            TextWrapping = TextWrapping.Wrap,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            Height = 56,
            Padding = new Thickness(8, 6, 8, 6)
        };
        _noteTextBox.TextChanged += (_, _) =>
        {
            UpdateNoteCounter();
            LastPreview = null;
        };
        body.Children.Add(_noteTextBox);

        _includeBlockerIdentifiersCheckBox = new CheckBox
        {
            Name = "TicketIncludeBlockerIdentifiersCheckBox",
            IsChecked = _allowBlockerIdentifierToggle && includeBlockerIdentifiers,
            Visibility = _allowBlockerIdentifierToggle ? Visibility.Visible : Visibility.Collapsed,
            Foreground = new SolidColorBrush(Color.FromRgb(0x0F, 0x17, 0x2A)),
            FontSize = 11.5,
            Margin = new Thickness(0, 8, 0, 0)
        };
        _includeBlockerIdentifiersCheckBox.Checked += (_, _) =>
        {
            if (!_submitting) BuildCurrentPreview();
        };
        _includeBlockerIdentifiersCheckBox.Unchecked += (_, _) =>
        {
            if (!_submitting) BuildCurrentPreview();
        };
        body.Children.Add(_includeBlockerIdentifiersCheckBox);

        // 2A 独立加密样本上传开关与轻量单删列表（与诊断信息完全独立，无合格样本时默认折叠）
        StackPanel samplePanelContent = new();
        _sampleUploadCheckBox = new CheckBox
        {
            Name = "TicketSampleUploadCheckBox",
            IsChecked = false,
            Foreground = BodyTextBrush,
            FontSize = 11.5
        };
        _sampleUploadCheckBox.Checked += OnSampleUploadCheckBoxChecked;
        _sampleUploadCheckBox.Unchecked += OnSampleUploadCheckBoxUnchecked;
        samplePanelContent.Children.Add(_sampleUploadCheckBox);

        _sampleUploadNoticeText = new TextBlock
        {
            Name = "TicketSampleUploadNoticeText",
            Foreground = NeutralStatusBrush,
            FontSize = 11,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(20, 2, 0, 0)
        };
        samplePanelContent.Children.Add(_sampleUploadNoticeText);

        StackPanel sampleListWrapper = new();
        _sampleSelectionCountText = new TextBlock
        {
            Name = "TicketSampleSelectionCountText",
            Foreground = BodyTextBrush,
            FontSize = 11,
            FontWeight = FontWeights.SemiBold,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 4)
        };
        sampleListWrapper.Children.Add(_sampleSelectionCountText);

        _sampleListPanel = new StackPanel
        {
            Name = "TicketSampleListPanel"
        };
        sampleListWrapper.Children.Add(_sampleListPanel);

        _sampleListBorder = new Border
        {
            Name = "TicketSampleListBorder",
            Background = Brushes.White,
            BorderBrush = SampleBoxBorder,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(8, 6, 8, 6),
            Margin = new Thickness(20, 6, 0, 0),
            Visibility = Visibility.Collapsed,
            Child = sampleListWrapper
        };
        samplePanelContent.Children.Add(_sampleListBorder);

        _sampleUploadPanel = new Border
        {
            Name = "TicketSampleUploadPanel",
            Background = SampleBoxBackground,
            BorderBrush = SampleBoxBorder,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(10, 8, 10, 8),
            Margin = new Thickness(0, 8, 0, 0),
            Visibility = _eligibleSampleCandidates.Count > 0 ? Visibility.Visible : Visibility.Collapsed,
            Child = samplePanelContent
        };
        body.Children.Add(_sampleUploadPanel);

        InitializeSampleSelection(includeSuspectedSamples, selectedSampleLocalPaths);

        _previewSummaryText = new TextBlock
        {
            Name = "TicketPreviewSummaryText",
            Foreground = new SolidColorBrush(Color.FromRgb(0x47, 0x55, 0x69)),
            FontSize = 11.5,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 8, 0, 0)
        };
        body.Children.Add(_previewSummaryText);

        // 上传成功回执与本地 SentTickets 留档展示条（默认折叠）
        StackPanel resultContent = new();
        _resultHeadingText = new TextBlock
        {
            Name = "TicketResultHeadingText",
            FontWeight = FontWeights.SemiBold,
            Foreground = new SolidColorBrush(Color.FromRgb(0x06, 0x5F, 0x46)),
            TextWrapping = TextWrapping.Wrap
        };
        resultContent.Children.Add(_resultHeadingText);

        DockPanel codeRow = new() { Margin = new Thickness(0, 4, 0, 4) };
        _copyAgainButton = new Button
        {
            Name = "CopyTicketCodeButton",
            Margin = new Thickness(8, 0, 0, 0),
            VerticalAlignment = VerticalAlignment.Center
        };
        if (TryFindResource("SubtleCompactButton") is Style compactStyle)
        {
            _copyAgainButton.Style = compactStyle;
        }
        _copyAgainButton.Click += (_, _) => CopyCurrentTicketCode();
        DockPanel.SetDock(_copyAgainButton, Dock.Right);
        codeRow.Children.Add(_copyAgainButton);

        _ticketCodeBox = new TextBox
        {
            Name = "TicketCodeBox",
            IsReadOnly = true,
            FontFamily = new FontFamily("Consolas, Cascadia Mono, Segoe UI"),
            FontSize = 15,
            FontWeight = FontWeights.Bold,
            Foreground = new SolidColorBrush(Color.FromRgb(0x06, 0x5F, 0x46)),
            Background = Brushes.White,
            Padding = new Thickness(8, 3, 8, 3),
            VerticalContentAlignment = VerticalAlignment.Center
        };
        codeRow.Children.Add(_ticketCodeBox);
        resultContent.Children.Add(codeRow);

        _archivePathText = new TextBlock
        {
            Name = "TicketArchivePathText",
            Foreground = new SolidColorBrush(Color.FromRgb(0x04, 0x78, 0x57)),
            FontSize = 11.5,
            TextWrapping = TextWrapping.Wrap
        };
        resultContent.Children.Add(_archivePathText);

        _resultBanner = new Border
        {
            Name = "TicketResultBanner",
            Visibility = Visibility.Collapsed,
            Background = new SolidColorBrush(Color.FromRgb(0xEC, 0xFD, 0xF5)),
            BorderBrush = new SolidColorBrush(Color.FromRgb(0xA7, 0xF3, 0xD0)),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(10, 8, 10, 8),
            Margin = new Thickness(0, 8, 0, 0),
            Child = resultContent
        };
        body.Children.Add(_resultBanner);

        // 独立样本上传状态区（成功展示 7 天销毁与脱敏回执；部分失败以温和橙色提示 + 重试按钮优雅降级）
        StackPanel sampleStatusContent = new();
        _sampleStatusText = new TextBlock
        {
            Name = "TicketSampleStatusText",
            FontSize = 11.5,
            FontWeight = FontWeights.SemiBold,
            Foreground = NeutralStatusBrush,
            TextWrapping = TextWrapping.Wrap
        };
        AutomationProperties.SetLiveSetting(_sampleStatusText, AutomationLiveSetting.Polite);
        sampleStatusContent.Children.Add(_sampleStatusText);

        _sampleArchivePathText = new TextBlock
        {
            Name = "TicketSampleArchivePathText",
            FontSize = 11,
            Foreground = SuccessStatusBrush,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 4, 0, 0),
            Visibility = Visibility.Collapsed
        };
        sampleStatusContent.Children.Add(_sampleArchivePathText);

        _retrySampleUploadButton = new Button
        {
            Name = "RetrySampleUploadButton",
            HorizontalAlignment = HorizontalAlignment.Left,
            Margin = new Thickness(0, 6, 0, 0),
            Visibility = Visibility.Collapsed
        };
        if (TryFindResource("SubtleCompactButton") is Style retryCompactStyle)
        {
            _retrySampleUploadButton.Style = retryCompactStyle;
        }
        _retrySampleUploadButton.Click += async (_, _) => await RetrySampleUploadAsync();
        sampleStatusContent.Children.Add(_retrySampleUploadButton);

        _sampleStatusBanner = new Border
        {
            Name = "TicketSampleStatusBanner",
            Visibility = Visibility.Collapsed,
            Background = SampleUploadingBackground,
            BorderBrush = SampleUploadingBorder,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(10, 8, 10, 8),
            Margin = new Thickness(0, 8, 0, 0),
            Child = sampleStatusContent
        };
        body.Children.Add(_sampleStatusBanner);

        _statusText = new TextBlock
        {
            Name = "TicketStatusText",
            Visibility = Visibility.Collapsed,
            Foreground = NeutralStatusBrush,
            FontSize = 11.5,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 8, 0, 0)
        };
        AutomationProperties.SetLiveSetting(_statusText, AutomationLiveSetting.Polite);
        body.Children.Add(_statusText);

        Border card = new()
        {
            Background = Brushes.White,
            BorderBrush = new SolidColorBrush(Color.FromRgb(0xE2, 0xE8, 0xF0)),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(14, 12, 14, 12),
            Child = body
        };

        ScrollViewer scroll = new()
        {
            Name = "DiagnosticTicketScroll",
            Content = card,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
        };
        Grid.SetRow(scroll, 0);
        layout.Children.Add(scroll);

        WrapPanel actions = new()
        {
            Name = "DiagnosticTicketActionsBar",
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 10, 0, 0)
        };

        _previewButton = new Button { Name = "PreviewTicketPayloadButton" };
        _previewButton.Click += (_, _) => ShowPreviewDialog();
        actions.Children.Add(_previewButton);

        _submitButton = new Button { Name = "SubmitTicketButton" };
        if (TryFindResource("PrimaryButton") is Style primaryStyle)
        {
            _submitButton.Style = primaryStyle;
        }
        _submitButton.Click += async (_, _) => await SubmitAsync();
        actions.Children.Add(_submitButton);

        _closeButton = new Button
        {
            Name = "CloseTicketDialogButton",
            IsCancel = true,
            Margin = new Thickness(0)
        };
        _closeButton.Click += (_, _) => Close();
        actions.Children.Add(_closeButton);

        Grid.SetRow(actions, 1);
        layout.Children.Add(actions);
        Content = layout;

        foreach (FrameworkElement named in new FrameworkElement[]
        {
            layout, scroll, _headingText, _descriptionText, _noteLabelText, _noteTextBox,
            _noteCounterText, _includeBlockerIdentifiersCheckBox, _sampleUploadPanel, _sampleUploadCheckBox,
            _sampleUploadNoticeText, _sampleSelectionCountText, _sampleListBorder, _sampleListPanel,
            _previewSummaryText, _resultBanner, _resultHeadingText, _ticketCodeBox,
            _copyAgainButton, _archivePathText, _sampleStatusBanner, _sampleStatusText,
            _sampleArchivePathText, _retrySampleUploadButton, _statusText, actions, _previewButton, _submitButton, _closeButton
        })
        {
            RegisterName(named.Name, named);
        }

        RefreshLocalizedTexts();
        BuildCurrentPreview();
        DialogLayout.ConstrainToWorkArea(this);

        Localizer.Instance.LanguageChanged += OnLanguageChanged;
        Closed += (_, _) =>
        {
            Localizer.Instance.LanguageChanged -= OnLanguageChanged;
            _submitCts?.Cancel();
            _submitCts?.Dispose();
            _submitCts = null;
        };
    }

    /// <summary>基于当前可选备注重新脱敏并刷新本地预览摘要。</summary>
    internal DiagnosticTicketPreview BuildCurrentPreview()
    {
        string? note = string.IsNullOrWhiteSpace(_noteTextBox.Text) ? null : _noteTextBox.Text.Trim();
        if (note is { Length: > MaximumNoteCharacters })
        {
            note = note[..MaximumNoteCharacters];
        }

        TelemetrySanitizationInput baseInput = _buildInput(note);
        TelemetrySanitizationInput effectiveInput = _closurePreflight is null
            ? baseInput
            : new TelemetrySanitizationInput
            {
                ScanReport = baseInput.ScanReport,
                BatchSession = baseInput.BatchSession,
                Plan = baseInput.Plan,
                RunResult = baseInput.RunResult,
                CaseRecord = baseInput.CaseRecord,
                SteamLayout = baseInput.SteamLayout,
                UserNote = baseInput.UserNote,
                RecentErrorLogs = baseInput.RecentErrorLogs,
                EnvironmentOverrides = baseInput.EnvironmentOverrides,
                ClosurePreflight = baseInput.ClosurePreflight ?? _closurePreflight,
                IncludeBlockerIdentifiers = IncludeBlockerIdentifiers
            };

        DiagnosticTicketPreview preview = _telemetryClient.BuildTicketPreview(effectiveInput);
        LastPreview = preview;
        _previewSummaryText.Text = preview.SummaryText;
        return preview;
    }

    /// <summary>生成脱敏内容预览并打开只读详情窗口展示完整 JSON。</summary>
    internal void ShowPreviewDialog()
    {
        DiagnosticTicketPreview preview = BuildCurrentPreview();
        string title = DisplayText.Get("V050.Ui.DiagnosticTicket.PreviewWindowTitle");
        if (_previewWindowFactory is not null)
        {
            _ = _previewWindowFactory(title, preview.PreviewJson);
            return;
        }

        TextDetailsWindow details = new(title, preview.PreviewJson) { Owner = this };
        details.ShowDialog();
    }

    /// <summary>
    /// 执行 L1 加密诊断上传与自动复制短码；若用户勾选疑似样本，继续执行 L2 加密样本上传。
    /// 若 L2 样本上传失败，绝不清空或作废已成功的 LastReceipt，而是以温和橙色提示并显示重试按钮。
    /// </summary>
    internal async Task<TicketSubmissionReceipt?> SubmitAsync(CancellationToken cancellationToken = default)
    {
        if (_submitting)
        {
            return null;
        }

        _submitting = true;
        _submitCts?.Dispose();
        _submitCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        CancellationToken ct = _submitCts.Token;

        SetUiBusy(true);
        _statusKind = StatusKind.Uploading;
        _lastErrorMessage = null;
        _sampleStatusKind = SampleStatusKind.None;
        _lastSampleErrorMessage = null;
        LastSampleReceipt = null;
        RefreshStatusText();
        RefreshSampleStatusBanner();

        TicketSubmissionReceipt? receipt = null;
        try
        {
            // 直接上传用户当前已审阅的预览快照，避免提交瞬间重读磁盘日志造成预览与实际上传内容不一致。
            DiagnosticTicketPreview preview = LastPreview ?? BuildCurrentPreview();
            NetworkSettings settings = _loadSettings();
            receipt = await _telemetryClient.SubmitDiagnosticTicketAsync(settings, preview, ct);
            LastReceipt = receipt;

            _ticketCodeBox.Text = receipt.TicketCode;
            _resultBanner.Visibility = Visibility.Visible;
            _lastCopySucceeded = TryCopyText(receipt.TicketCode);
            _statusKind = StatusKind.Success;
            RefreshLocalizedTexts();

            IReadOnlyList<string> selectedSamplePaths = SelectedSampleLocalPaths;
            if (_closurePreflight is not null && selectedSamplePaths.Count > 0)
            {
                await UploadSamplesForCurrentReceiptCoreAsync(
                    settings,
                    receipt.TicketCode,
                    _closurePreflight,
                    selectedSamplePaths,
                    ct);
            }

            return receipt;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            if (receipt is null)
            {
                _statusKind = StatusKind.None;
                RefreshStatusText();
            }

            return receipt;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppErrorLog.Write("DiagnosticTicketSubmit", ex);
            _statusKind = StatusKind.Failed;
            _lastErrorMessage = MessageExceptions.Display(ex);
            RefreshStatusText();
            return null;
        }
        finally
        {
            _submitting = false;
            SetUiBusy(false);
        }
    }

    /// <summary>仅针对已生成的 LastReceipt.TicketCode 重试上传加密样本，绝不重复提交诊断工单。</summary>
    internal async Task<SampleUploadReceipt?> RetrySampleUploadAsync(CancellationToken cancellationToken = default)
    {
        if (_submitting ||
            LastReceipt is not { } receipt ||
            _closurePreflight is null)
        {
            return null;
        }

        IReadOnlyList<string> selectedSamplePaths = SelectedSampleLocalPaths;
        if (selectedSamplePaths.Count == 0)
        {
            return null;
        }

        _submitting = true;
        _submitCts?.Dispose();
        _submitCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        CancellationToken ct = _submitCts.Token;

        SetUiBusy(true);
        try
        {
            NetworkSettings settings = _loadSettings();
            return await UploadSamplesForCurrentReceiptCoreAsync(
                settings,
                receipt.TicketCode,
                _closurePreflight,
                selectedSamplePaths,
                ct);
        }
        finally
        {
            _submitting = false;
            SetUiBusy(false);
        }
    }

    private async Task<SampleUploadReceipt?> UploadSamplesForCurrentReceiptCoreAsync(
        NetworkSettings settings,
        string ticketCode,
        ClosurePreflightSnapshot snapshot,
        IReadOnlyList<string> selectedSamplePaths,
        CancellationToken ct)
    {
        _sampleStatusKind = SampleStatusKind.Uploading;
        _lastSampleErrorMessage = null;
        RefreshSampleStatusBanner();

        try
        {
            SampleUploadReceipt sampleReceipt = await _telemetryClient.UploadClosureSamplesAsync(
                settings,
                ticketCode,
                snapshot,
                selectedSamplePaths,
                ct);
            LastSampleReceipt = sampleReceipt;
            _sampleStatusKind = SampleStatusKind.Success;
            _lastSampleErrorMessage = null;
            RefreshSampleStatusBanner();
            RenderSampleUploadSection();
            return sampleReceipt;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            _sampleStatusKind = SampleStatusKind.Failed;
            _lastSampleErrorMessage = DisplayText.Get("V054.Sample.Ui.UploadCancelled");
            RefreshSampleStatusBanner();
            return null;
        }
        catch (System.Net.Http.HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.Conflict)
        {
            _sampleStatusKind = SampleStatusKind.AlreadyUploaded;
            _lastSampleErrorMessage = null;
            RefreshSampleStatusBanner();
            RenderSampleUploadSection();
            return null;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppErrorLog.Write("DiagnosticSampleUpload", ex);
            _sampleStatusKind = SampleStatusKind.Failed;
            _lastSampleErrorMessage = MessageExceptions.Display(ex);
            RefreshSampleStatusBanner();
            return null;
        }
    }

    /// <summary>按当前界面语言即时刷新全部静态标签、计数器、预览摘要与结果回执文本。</summary>
    internal void RefreshLocalizedTexts()
    {
        Title = DisplayText.Get("V050.Ui.DiagnosticTicket.WindowTitle");
        _headingText.Text = DisplayText.Get("V050.Ui.DiagnosticTicket.WindowTitle");
        _descriptionText.Text = DisplayText.Get("V050.Ui.DiagnosticTicket.Description");

        string noteLabel = DisplayText.Get("V050.Ui.DiagnosticTicket.NoteLabel");
        _noteLabelText.Text = noteLabel;
        AutomationProperties.SetName(_noteTextBox, noteLabel);
        UpdateNoteCounter();

        string switchLabel = DisplayText.Get("V053.DiagnosticSwitch.Label");
        _includeBlockerIdentifiersCheckBox.Content = switchLabel;
        _includeBlockerIdentifiersCheckBox.ToolTip = DisplayText.Get("V053.DiagnosticSwitch.PreviewSummary");
        AutomationProperties.SetName(_includeBlockerIdentifiersCheckBox, switchLabel);

        if (LastPreview is not null)
        {
            BuildCurrentPreview();
        }

        string previewText = DisplayText.Get("V050.Ui.DiagnosticTicket.PreviewButton");
        _previewButton.Content = previewText;
        AutomationProperties.SetName(_previewButton, previewText);

        string submitText = DisplayText.Get("V050.Ui.DiagnosticTicket.SubmitButton");
        _submitButton.Content = submitText;
        AutomationProperties.SetName(_submitButton, submitText);

        string closeText = DisplayText.Get("V050.Ui.DiagnosticTicket.CloseButton");
        _closeButton.Content = closeText;
        AutomationProperties.SetName(_closeButton, closeText);

        string copyText = DisplayText.Get("V050.Ui.DiagnosticTicket.CopyAgainButton");
        _copyAgainButton.Content = copyText;
        AutomationProperties.SetName(_copyAgainButton, copyText);

        string retrySampleText = DisplayText.Get("V054.Sample.Ui.RetryButton");
        _retrySampleUploadButton.Content = retrySampleText;
        AutomationProperties.SetName(_retrySampleUploadButton, retrySampleText);

        RenderSampleUploadSection();

        if (LastReceipt is { } receipt)
        {
            _resultHeadingText.Text = DisplayText.Format("V050.Ui.DiagnosticTicket.SuccessHeading", receipt.ExpiresInDays);
            _archivePathText.Text = DisplayText.Format("V050.Ui.DiagnosticTicket.ArchivePath", receipt.LocalArchivePath);
        }

        RefreshStatusText();
        RefreshSampleStatusBanner();
    }

    private void CopyCurrentTicketCode()
    {
        if (LastReceipt is not { } receipt)
        {
            return;
        }

        _lastCopySucceeded = TryCopyText(receipt.TicketCode);
        _statusKind = StatusKind.Success;
        RefreshStatusText();
    }

    private bool TryCopyText(string text)
    {
        try
        {
            _copyToClipboard(text);
            return true;
        }
        catch (ExternalException)
        {
            return false;
        }
        catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException)
        {
            return false;
        }
    }

    private void SetUiBusy(bool busy)
    {
        _previewButton.IsEnabled = !busy;
        _submitButton.IsEnabled = !busy;
        _noteTextBox.IsReadOnly = busy;
        _includeBlockerIdentifiersCheckBox.IsEnabled = !busy;
        bool offlineBlocked = LastSampleReceipt is null &&
            _sampleStatusKind != SampleStatusKind.AlreadyUploaded &&
            _loadSettings().UpdateMode == NetworkUpdateMode.OfflineManualOnly;
        _sampleUploadCheckBox.IsEnabled = !busy &&
            !offlineBlocked &&
            LastSampleReceipt is null &&
            _sampleStatusKind != SampleStatusKind.AlreadyUploaded;
        UpdateRetryButtonState();
        UpdateSampleListButtonsEnabled();
    }

    private void InitializeSampleSelection(bool includeSuspectedSamples, IReadOnlyList<string>? selectedSampleLocalPaths)
    {
        _selectedSampleCandidates.Clear();
        if (_eligibleSampleCandidates.Count == 0 || !includeSuspectedSamples)
        {
            SetSampleCheckBoxChecked(false);
            return;
        }

        if (selectedSampleLocalPaths is null)
        {
            _selectedSampleCandidates.AddRange(_eligibleSampleCandidates);
        }
        else if (selectedSampleLocalPaths.Count > 0)
        {
            HashSet<string> allowedPaths = new(
                selectedSampleLocalPaths
                    .Select(NormalizePathKey)
                    .Where(path => !string.IsNullOrEmpty(path)),
                StringComparer.OrdinalIgnoreCase);

            foreach (ClosureSampleCandidate candidate in _eligibleSampleCandidates)
            {
                if (allowedPaths.Contains(NormalizePathKey(candidate.LocalPath)))
                {
                    _selectedSampleCandidates.Add(candidate);
                }
            }
        }

        SetSampleCheckBoxChecked(_selectedSampleCandidates.Count > 0);
    }

    private void OnSampleUploadCheckBoxChecked(object sender, RoutedEventArgs e)
    {
        if (_suppressSampleSwitchEvents)
        {
            return;
        }

        if (_eligibleSampleCandidates.Count == 0)
        {
            SetSampleCheckBoxChecked(false);
            RenderSampleUploadSection();
            return;
        }

        _selectedSampleCandidates.Clear();
        _selectedSampleCandidates.AddRange(_eligibleSampleCandidates);
        RenderSampleUploadSection();
        UpdateRetryButtonState();
    }

    private void OnSampleUploadCheckBoxUnchecked(object sender, RoutedEventArgs e)
    {
        if (_suppressSampleSwitchEvents)
        {
            return;
        }

        _selectedSampleCandidates.Clear();
        RenderSampleUploadSection();
        UpdateRetryButtonState();
    }

    private void RemoveSelectedSample(string localPath)
    {
        if (_submitting || LastSampleReceipt is not null)
        {
            return;
        }

        int removed = _selectedSampleCandidates.RemoveAll(candidate =>
            string.Equals(candidate.LocalPath, localPath, StringComparison.OrdinalIgnoreCase));
        if (removed <= 0)
        {
            return;
        }

        if (_selectedSampleCandidates.Count == 0)
        {
            SetSampleCheckBoxChecked(false);
        }

        RenderSampleUploadSection();
        UpdateRetryButtonState();
    }

    private void SetSampleCheckBoxChecked(bool isChecked)
    {
        _suppressSampleSwitchEvents = true;
        try
        {
            _sampleUploadCheckBox.IsChecked = isChecked;
        }
        finally
        {
            _suppressSampleSwitchEvents = false;
        }
    }

    private void RenderSampleUploadSection()
    {
        if (_eligibleSampleCandidates.Count == 0)
        {
            _sampleUploadPanel.Visibility = Visibility.Collapsed;
            _sampleListBorder.Visibility = Visibility.Collapsed;
            _sampleListPanel.Children.Clear();
            return;
        }

        bool offlineBlocked = LastSampleReceipt is null &&
            _sampleStatusKind != SampleStatusKind.AlreadyUploaded &&
            _loadSettings().UpdateMode == NetworkUpdateMode.OfflineManualOnly;
        bool isChecked = !offlineBlocked && _sampleUploadCheckBox.IsChecked == true && _selectedSampleCandidates.Count > 0;
        if (!isChecked && _sampleUploadCheckBox.IsChecked == true)
        {
            SetSampleCheckBoxChecked(false);
        }

        string switchLabel = isChecked
            ? DisplayText.Format("V054.Sample.Ui.SwitchLabelSelected", _selectedSampleCandidates.Count, _eligibleSampleCandidates.Count)
            : DisplayText.Format("V054.Sample.Ui.SwitchLabel", _eligibleSampleCandidates.Count);
        _sampleUploadCheckBox.Content = switchLabel;
        AutomationProperties.SetName(_sampleUploadCheckBox, switchLabel);
        _sampleUploadCheckBox.IsEnabled = !_submitting &&
            !offlineBlocked &&
            LastSampleReceipt is null &&
            _sampleStatusKind != SampleStatusKind.AlreadyUploaded;

        _sampleUploadNoticeText.Text = DisplayText.Get(offlineBlocked
            ? "V054.Sample.OfflineBlocked"
            : "V054.Sample.Ui.PrivacyNotice");
        _sampleUploadPanel.Visibility = Visibility.Visible;

        _sampleListPanel.Children.Clear();
        if (!isChecked)
        {
            _sampleListBorder.Visibility = Visibility.Collapsed;
            return;
        }

        _sampleSelectionCountText.Text = DisplayText.Format(
            "V054.Sample.Ui.SelectionCount",
            _selectedSampleCandidates.Count,
            _eligibleSampleCandidates.Count);

        string removeLabel = DisplayText.Get("V054.Sample.Ui.RemoveButton");
        bool canModifyList = !_submitting &&
            LastSampleReceipt is null &&
            _sampleStatusKind != SampleStatusKind.AlreadyUploaded;
        foreach (ClosureSampleCandidate candidate in _selectedSampleCandidates)
        {
            DockPanel row = new()
            {
                Margin = new Thickness(0, 2, 0, 2),
                LastChildFill = true
            };

            string candidateLocalPath = candidate.LocalPath;
            Button removeButton = new()
            {
                Content = removeLabel,
                Margin = new Thickness(8, 0, 0, 0),
                VerticalAlignment = VerticalAlignment.Center,
                IsEnabled = canModifyList,
                Tag = candidateLocalPath
            };
            if (TryFindResource("SubtleCompactButton") is Style compactStyle)
            {
                removeButton.Style = compactStyle;
            }
            AutomationProperties.SetName(
                removeButton,
                DisplayText.Format("V054.Sample.Ui.RemoveItemAutomation", candidate.MaskedPath));
            removeButton.Click += (_, _) => RemoveSelectedSample(candidateLocalPath);
            DockPanel.SetDock(removeButton, Dock.Right);
            row.Children.Add(removeButton);

            TextBlock itemText = new()
            {
                Text = DisplayText.Format(
                    "V054.Sample.Ui.ItemEntry",
                    candidate.MaskedPath,
                    ClosureTriageCard.FormatSampleFileSize(candidate.FileSizeBytes)),
                FontFamily = new FontFamily("Consolas, Cascadia Mono, Microsoft YaHei UI"),
                FontSize = 11,
                Foreground = BodyTextBrush,
                TextWrapping = TextWrapping.Wrap,
                VerticalAlignment = VerticalAlignment.Center
            };
            row.Children.Add(itemText);

            _sampleListPanel.Children.Add(row);
        }

        _sampleListBorder.Visibility = Visibility.Visible;
    }

    private void UpdateSampleListButtonsEnabled()
    {
        bool canModifyList = !_submitting &&
            LastSampleReceipt is null &&
            _sampleStatusKind != SampleStatusKind.AlreadyUploaded;
        foreach (UIElement child in _sampleListPanel.Children)
        {
            if (child is DockPanel row)
            {
                foreach (UIElement rowChild in row.Children)
                {
                    if (rowChild is Button button)
                    {
                        button.IsEnabled = canModifyList;
                    }
                }
            }
        }
    }

    private void UpdateRetryButtonState()
    {
        _retrySampleUploadButton.IsEnabled = !_submitting &&
            LastReceipt is not null &&
            LastSampleReceipt is null &&
            _sampleStatusKind != SampleStatusKind.AlreadyUploaded &&
            SelectedSampleLocalPaths.Count > 0;
    }

    private void RefreshSampleStatusBanner()
    {
        switch (_sampleStatusKind)
        {
            case SampleStatusKind.Uploading:
                _sampleStatusBanner.Background = SampleUploadingBackground;
                _sampleStatusBanner.BorderBrush = SampleUploadingBorder;
                _sampleStatusText.Foreground = NeutralStatusBrush;
                _sampleStatusText.Text = DisplayText.Get("V054.Sample.Ui.Uploading");
                _sampleArchivePathText.Text = string.Empty;
                _sampleArchivePathText.Visibility = Visibility.Collapsed;
                _retrySampleUploadButton.Visibility = Visibility.Collapsed;
                _sampleStatusBanner.Visibility = Visibility.Visible;
                break;

            case SampleStatusKind.Success when LastSampleReceipt is { } sampleReceipt:
                _sampleStatusBanner.Background = SampleSuccessBackground;
                _sampleStatusBanner.BorderBrush = SampleSuccessBorder;
                _sampleStatusText.Foreground = SuccessStatusBrush;
                _sampleStatusText.Text = sampleReceipt.SkippedItems.Count > 0
                    ? DisplayText.Format(
                        "V054.Sample.Ui.UploadSucceededWithSkipped",
                        sampleReceipt.SampleCount,
                        sampleReceipt.SkippedItems.Count,
                        sampleReceipt.ExpiresInDays)
                    : DisplayText.Format(
                        "V054.Sample.Ui.UploadSucceeded",
                        sampleReceipt.SampleCount,
                        sampleReceipt.ExpiresInDays);
                if (string.IsNullOrWhiteSpace(sampleReceipt.LocalMetaArchivePath))
                {
                    _sampleArchivePathText.Text = string.Empty;
                    _sampleArchivePathText.Visibility = Visibility.Collapsed;
                }
                else
                {
                    _sampleArchivePathText.Text = DisplayText.Format(
                        "V054.Sample.Ui.MetaArchivePath",
                        sampleReceipt.LocalMetaArchivePath);
                    _sampleArchivePathText.Visibility = Visibility.Visible;
                }
                _retrySampleUploadButton.Visibility = Visibility.Collapsed;
                _sampleStatusBanner.Visibility = Visibility.Visible;
                break;

            case SampleStatusKind.AlreadyUploaded:
                _sampleStatusBanner.Background = SampleSuccessBackground;
                _sampleStatusBanner.BorderBrush = SampleSuccessBorder;
                _sampleStatusText.Foreground = SuccessStatusBrush;
                _sampleStatusText.Text = DisplayText.Get("V054.Sample.Ui.AlreadyExistsOnServer");
                _sampleArchivePathText.Text = string.Empty;
                _sampleArchivePathText.Visibility = Visibility.Collapsed;
                _retrySampleUploadButton.Visibility = Visibility.Collapsed;
                _sampleStatusBanner.Visibility = Visibility.Visible;
                break;

            case SampleStatusKind.Failed:
                _sampleStatusBanner.Background = SampleWarningBackground;
                _sampleStatusBanner.BorderBrush = SampleWarningBorder;
                _sampleStatusText.Foreground = SampleWarningTextBrush;
                _sampleStatusText.Text = DisplayText.Format(
                    "V054.Sample.Ui.PartialFailure",
                    _lastSampleErrorMessage ?? string.Empty);
                _sampleArchivePathText.Text = string.Empty;
                _sampleArchivePathText.Visibility = Visibility.Collapsed;
                _retrySampleUploadButton.Visibility = LastReceipt is not null && _eligibleSampleCandidates.Count > 0
                    ? Visibility.Visible
                    : Visibility.Collapsed;
                UpdateRetryButtonState();
                _sampleStatusBanner.Visibility = Visibility.Visible;
                break;

            default:
                _sampleStatusText.Text = string.Empty;
                _sampleArchivePathText.Text = string.Empty;
                _sampleArchivePathText.Visibility = Visibility.Collapsed;
                _retrySampleUploadButton.Visibility = Visibility.Collapsed;
                _sampleStatusBanner.Visibility = Visibility.Collapsed;
                break;
        }
    }

    private static string NormalizePathKey(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        string trimmed = path.Trim();
        try
        {
            return Path.GetFullPath(trimmed);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return trimmed;
        }
    }

    private void UpdateNoteCounter()
    {
        int length = _noteTextBox.Text?.Length ?? 0;
        _noteCounterText.Text = DisplayText.Format("V050.Ui.DiagnosticTicket.NoteCounter", length);
    }

    private void RefreshStatusText()
    {
        switch (_statusKind)
        {
            case StatusKind.Uploading:
                _statusText.Foreground = NeutralStatusBrush;
                _statusText.Text = DisplayText.Get("V050.Ui.DiagnosticTicket.Uploading");
                _statusText.Visibility = Visibility.Visible;
                break;

            case StatusKind.Success:
                bool copied = _lastCopySucceeded != false;
                _statusText.Foreground = copied ? SuccessStatusBrush : NeutralStatusBrush;
                _statusText.Text = DisplayText.Get(copied
                    ? "V050.Ui.DiagnosticTicket.CopiedStatus"
                    : "V050.Ui.DiagnosticTicket.ClipboardUnavailable");
                _statusText.Visibility = Visibility.Visible;
                break;

            case StatusKind.Failed:
                _statusText.Foreground = ErrorStatusBrush;
                _statusText.Text = DisplayText.Format("V050.Ui.DiagnosticTicket.Failed", _lastErrorMessage ?? string.Empty);
                _statusText.Visibility = Visibility.Visible;
                break;

            default:
                _statusText.Text = string.Empty;
                _statusText.Visibility = Visibility.Collapsed;
                break;
        }
    }

    private void OnLanguageChanged(object? sender, EventArgs e) => RefreshLocalizedTexts();

    private static Brush FreezeBrush(byte r, byte g, byte b)
    {
        SolidColorBrush brush = new(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }
}
