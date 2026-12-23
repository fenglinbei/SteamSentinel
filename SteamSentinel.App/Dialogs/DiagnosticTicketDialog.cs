using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using SteamSentinel.App.Localization;
using SteamSentinel.App.Services;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Reporting;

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

    private readonly CloudTelemetryClient _telemetryClient;
    private readonly Func<NetworkSettings> _loadSettings;
    private readonly Func<string?, TelemetrySanitizationInput> _buildInput;
    private readonly Action<string> _copyToClipboard;
    private readonly Func<string, string, Window?>? _previewWindowFactory;
    private readonly ClosurePreflightSnapshot? _closurePreflight;
    private readonly bool _allowBlockerIdentifierToggle;

    private readonly TextBlock _headingText;
    private readonly TextBlock _descriptionText;
    private readonly TextBlock _noteLabelText;
    private readonly TextBox _noteTextBox;
    private readonly TextBlock _noteCounterText;
    private readonly CheckBox _includeBlockerIdentifiersCheckBox;
    private readonly TextBlock _previewSummaryText;
    private readonly Border _resultBanner;
    private readonly TextBlock _resultHeadingText;
    private readonly TextBox _ticketCodeBox;
    private readonly Button _copyAgainButton;
    private readonly TextBlock _archivePathText;
    private readonly TextBlock _statusText;
    private readonly Button _previewButton;
    private readonly Button _submitButton;
    private readonly Button _closeButton;

    private CancellationTokenSource? _submitCts;
    private bool _submitting;
    private StatusKind _statusKind;
    private string? _lastErrorMessage;
    private bool? _lastCopySucceeded;

    internal DiagnosticTicketPreview? LastPreview { get; private set; }
    internal TicketSubmissionReceipt? LastReceipt { get; private set; }
    internal string? LastPreviewJson => LastPreview?.PreviewJson;
    internal bool IncludeBlockerIdentifiers =>
        _includeBlockerIdentifiersCheckBox.Visibility == Visibility.Visible &&
        _includeBlockerIdentifiersCheckBox.IsChecked == true;

    private enum StatusKind { None, Uploading, Success, Failed }

    internal DiagnosticTicketDialog(
        CloudTelemetryClient telemetryClient,
        Func<NetworkSettings> loadSettings,
        Func<string?, TelemetrySanitizationInput> buildInput,
        Action<string>? copyToClipboard = null,
        Func<string, string, Window?>? previewWindowFactory = null,
        ClosurePreflightSnapshot? closurePreflight = null,
        bool includeBlockerIdentifiers = false,
        bool allowBlockerIdentifierToggle = true)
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

        Width = 660;
        Height = 450;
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
            _noteCounterText, _includeBlockerIdentifiersCheckBox, _previewSummaryText, _resultBanner, _resultHeadingText, _ticketCodeBox,
            _copyAgainButton, _archivePathText, _statusText, actions, _previewButton, _submitButton, _closeButton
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

    /// <summary>执行加密上传、自动复制诊断短码并展示 SentTickets 留档路径。</summary>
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
        RefreshStatusText();

        try
        {
            // 直接上传用户当前已审阅的预览快照，避免提交瞬间重读磁盘日志造成预览与实际上传内容不一致。
            DiagnosticTicketPreview preview = LastPreview ?? BuildCurrentPreview();
            NetworkSettings settings = _loadSettings();
            TicketSubmissionReceipt receipt = await _telemetryClient.SubmitDiagnosticTicketAsync(settings, preview, ct);
            LastReceipt = receipt;

            _ticketCodeBox.Text = receipt.TicketCode;
            _resultBanner.Visibility = Visibility.Visible;
            _lastCopySucceeded = TryCopyText(receipt.TicketCode);
            _statusKind = StatusKind.Success;
            RefreshLocalizedTexts();
            return receipt;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            _statusKind = StatusKind.None;
            RefreshStatusText();
            return null;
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

        if (LastReceipt is { } receipt)
        {
            _resultHeadingText.Text = DisplayText.Format("V050.Ui.DiagnosticTicket.SuccessHeading", receipt.ExpiresInDays);
            _archivePathText.Text = DisplayText.Format("V050.Ui.DiagnosticTicket.ArchivePath", receipt.LocalArchivePath);
        }

        RefreshStatusText();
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
