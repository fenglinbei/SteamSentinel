using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using SteamSentinel.App.Services;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Telemetry;

namespace SteamSentinel.App.Controls;

/// <summary>单卡片闭合阻塞分流的主操作枚举。</summary>
public enum ClosureTriagePrimaryAction
{
    None = 0,
    UpdateRulesAndRetry = 1,
    SubmitDiagnostic = 2,
    RetryAsAdministrator = 3,
    Rescan = 4,
    ContinueCleanup = 5
}

/// <summary>
/// 闭合阻塞三状态单卡片控件（NeedsAction / Waiting / ReadyToContinue）。
/// 严禁提供“打开位置”、L3 离线导包或针对未知载荷的管理员重扫误导。
/// </summary>
public sealed class ClosureTriageCard : UserControl
{
    private static readonly Brush NeedsActionBackground = FreezeBrush(0xFF, 0xFB, 0xEB);
    private static readonly Brush NeedsActionBorder = FreezeBrush(0xFD, 0xE6, 0x8A);
    private static readonly Brush NeedsActionTitleBrush = FreezeBrush(0x92, 0x40, 0x0E);

    private static readonly Brush UnknownPayloadBackground = FreezeBrush(0xFE, 0xF2, 0xF2);
    private static readonly Brush UnknownPayloadBorder = FreezeBrush(0xFE, 0xCA, 0xCA);
    private static readonly Brush UnknownPayloadTitleBrush = FreezeBrush(0x99, 0x1B, 0x1B);

    private static readonly Brush WaitingBackground = FreezeBrush(0xEF, 0xF6, 0xFF);
    private static readonly Brush WaitingBorder = FreezeBrush(0xBF, 0xDB, 0xFE);
    private static readonly Brush WaitingTitleBrush = FreezeBrush(0x1E, 0x3A, 0x8A);

    private static readonly Brush ReadyBackground = FreezeBrush(0xEC, 0xFD, 0xF5);
    private static readonly Brush ReadyBorder = FreezeBrush(0xA7, 0xF3, 0xD0);
    private static readonly Brush ReadyTitleBrush = FreezeBrush(0x06, 0x5F, 0x46);

    private static readonly Brush BodyTextBrush = FreezeBrush(0x1E, 0x29, 0x3B);
    private static readonly Brush MutedTextBrush = FreezeBrush(0x47, 0x55, 0x69);
    private static readonly Brush SafetyBoxBackground = FreezeBrush(0xFF, 0xFF, 0xFF);
    private static readonly Brush SafetyBoxBorder = FreezeBrush(0xE2, 0xE8, 0xF0);
    private static readonly Brush IncompleteTextBrush = FreezeBrush(0xB4, 0x53, 0x09);
    private static readonly Brush TicketCodeBrush = FreezeBrush(0x1D, 0x4E, 0xD8);

    private readonly Border _cardBorder;
    private readonly TextBlock _titleText;
    private readonly TextBlock _reasonText;
    private readonly TextBlock _blockersListText;
    private readonly Border _accountSafetyBox;
    private readonly TextBlock _accountSafetyText;
    private readonly TextBlock _incompleteChecksText;
    private readonly TextBlock _ticketCodeText;
    private readonly TextBlock _waitHintText;
    private readonly StackPanel _diagnosticOptionsPanel;
    private readonly CheckBox _identifierSwitch;
    private readonly TextBlock _previewSummaryText;
    private readonly Button _previewButton;
    private readonly TextBox _previewText;
    private readonly StackPanel _sampleUploadPanel;
    private readonly CheckBox _sampleUploadSwitch;
    private readonly TextBlock _sampleUploadNoticeText;
    private readonly Border _sampleListBorder;
    private readonly TextBlock _sampleSelectionCountText;
    private readonly StackPanel _sampleListPanel;
    private readonly Button _primaryButton;
    private readonly Button _submitDiagnosticButton;
    private readonly Button _cancelWaitButton;
    private readonly Button _copyInfoButton;
    private readonly Button _copyPathButton;
    private readonly TextBlock _copyFeedbackText;

    private ClosurePreflightSnapshot? _snapshot;
    private bool _rulesUpdateAvailable;
    private PendingClosureWaitRecord? _waitRecord;
    private bool _resumesAfterRestart = true;
    private IReadOnlyList<string>? _addedItems;
    private bool _lastPreviewIncludedIdentifiers;
    private IReadOnlyList<ClosureSampleCandidate> _eligibleSampleCandidates = [];
    private readonly List<ClosureSampleCandidate> _selectedSampleCandidates = [];
    private bool _suppressSampleSwitchEvents;

    public ClosureTriageCard()
    {
        Visibility = Visibility.Collapsed;
        UseLayoutRounding = true;
        SnapsToDevicePixels = true;

        NameScope.SetNameScope(this, new NameScope());

        StackPanel rootStack = new();

        _titleText = new TextBlock
        {
            Name = "ClosureTitleText",
            FontSize = 13,
            FontWeight = FontWeights.SemiBold,
            Foreground = NeedsActionTitleBrush,
            TextWrapping = TextWrapping.Wrap
        };
        rootStack.Children.Add(_titleText);

        _reasonText = new TextBlock
        {
            Name = "ClosureReasonText",
            Margin = new Thickness(0, 4, 0, 0),
            FontSize = 12,
            Foreground = BodyTextBrush,
            TextWrapping = TextWrapping.Wrap
        };
        rootStack.Children.Add(_reasonText);

        _blockersListText = new TextBlock
        {
            Margin = new Thickness(0, 4, 0, 0),
            FontFamily = new FontFamily("Consolas, Cascadia Mono, Microsoft YaHei UI"),
            FontSize = 11.5,
            Foreground = MutedTextBrush,
            TextWrapping = TextWrapping.Wrap,
            Visibility = Visibility.Collapsed
        };
        rootStack.Children.Add(_blockersListText);

        _accountSafetyText = new TextBlock
        {
            FontSize = 11.5,
            Foreground = BodyTextBrush,
            TextWrapping = TextWrapping.Wrap
        };
        _accountSafetyBox = new Border
        {
            Margin = new Thickness(0, 6, 0, 0),
            Padding = new Thickness(8, 5, 8, 5),
            CornerRadius = new CornerRadius(6),
            Background = SafetyBoxBackground,
            BorderBrush = SafetyBoxBorder,
            BorderThickness = new Thickness(1),
            Visibility = Visibility.Collapsed,
            Child = _accountSafetyText
        };
        rootStack.Children.Add(_accountSafetyBox);

        _incompleteChecksText = new TextBlock
        {
            Name = "ClosureIncompleteChecksText",
            Margin = new Thickness(0, 6, 0, 0),
            FontSize = 11.5,
            FontWeight = FontWeights.SemiBold,
            Foreground = IncompleteTextBrush,
            TextWrapping = TextWrapping.Wrap,
            Visibility = Visibility.Collapsed
        };
        rootStack.Children.Add(_incompleteChecksText);

        _ticketCodeText = new TextBlock
        {
            Name = "ClosureTicketCodeText",
            Margin = new Thickness(0, 6, 0, 0),
            FontFamily = new FontFamily("Consolas, Cascadia Mono, Segoe UI"),
            FontSize = 13,
            FontWeight = FontWeights.Bold,
            Foreground = TicketCodeBrush,
            TextWrapping = TextWrapping.Wrap,
            Visibility = Visibility.Collapsed
        };
        rootStack.Children.Add(_ticketCodeText);

        _waitHintText = new TextBlock
        {
            Name = "ClosureWaitHintText",
            Margin = new Thickness(0, 4, 0, 0),
            FontSize = 11.5,
            Foreground = MutedTextBrush,
            TextWrapping = TextWrapping.Wrap,
            Visibility = Visibility.Collapsed
        };
        rootStack.Children.Add(_waitHintText);

        _diagnosticOptionsPanel = new StackPanel
        {
            Margin = new Thickness(0, 6, 0, 0),
            Visibility = Visibility.Collapsed
        };

        _identifierSwitch = new CheckBox
        {
            Name = "ClosureIdentifierSwitch",
            IsChecked = false,
            FontSize = 11.5,
            Foreground = BodyTextBrush,
            Margin = new Thickness(0, 0, 0, 3)
        };
        _identifierSwitch.Checked += OnIdentifierSwitchChanged;
        _identifierSwitch.Unchecked += OnIdentifierSwitchChanged;
        _diagnosticOptionsPanel.Children.Add(_identifierSwitch);

        WrapPanel previewHeaderRow = new() { VerticalAlignment = VerticalAlignment.Center };
        _previewSummaryText = new TextBlock
        {
            Name = "ClosurePreviewSummaryText",
            FontSize = 11,
            Foreground = MutedTextBrush,
            TextWrapping = TextWrapping.Wrap,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 8, 2)
        };
        previewHeaderRow.Children.Add(_previewSummaryText);

        _previewButton = new Button
        {
            Name = "ClosurePreviewButton",
            Margin = new Thickness(0, 0, 0, 2)
        };
        ApplyStyleIfFound(_previewButton, "SubtleCompactButton");
        _previewButton.Click += OnPreviewButtonClick;
        previewHeaderRow.Children.Add(_previewButton);
        _diagnosticOptionsPanel.Children.Add(previewHeaderRow);

        _previewText = new TextBox
        {
            Name = "ClosurePreviewText",
            IsReadOnly = true,
            AcceptsReturn = true,
            TextWrapping = TextWrapping.Wrap,
            FontFamily = new FontFamily("Consolas, Cascadia Mono, Segoe UI"),
            FontSize = 11,
            MaxHeight = 132,
            Margin = new Thickness(0, 4, 0, 0),
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            Visibility = Visibility.Collapsed
        };
        _diagnosticOptionsPanel.Children.Add(_previewText);

        // 2A 独立加密样本上传开关与轻量全选+单删列表（默认折叠，与识别码开关完全独立）。
        _sampleUploadPanel = new StackPanel
        {
            Name = "ClosureSampleUploadPanel",
            Margin = new Thickness(0, 6, 0, 0),
            Visibility = Visibility.Collapsed
        };

        _sampleUploadSwitch = new CheckBox
        {
            Name = "ClosureSampleUploadSwitch",
            IsChecked = false,
            FontSize = 11.5,
            Foreground = BodyTextBrush,
            Margin = new Thickness(0, 0, 0, 2)
        };
        _sampleUploadSwitch.Checked += OnSampleUploadSwitchChecked;
        _sampleUploadSwitch.Unchecked += OnSampleUploadSwitchUnchecked;
        _sampleUploadPanel.Children.Add(_sampleUploadSwitch);

        _sampleUploadNoticeText = new TextBlock
        {
            Name = "ClosureSampleUploadNoticeText",
            FontSize = 11,
            Foreground = MutedTextBrush,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(20, 0, 0, 2)
        };
        _sampleUploadPanel.Children.Add(_sampleUploadNoticeText);

        StackPanel sampleListContainer = new();
        _sampleSelectionCountText = new TextBlock
        {
            Name = "ClosureSampleSelectionCountText",
            FontSize = 11,
            FontWeight = FontWeights.SemiBold,
            Foreground = BodyTextBrush,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 4)
        };
        sampleListContainer.Children.Add(_sampleSelectionCountText);

        _sampleListPanel = new StackPanel
        {
            Name = "ClosureSampleListPanel"
        };
        sampleListContainer.Children.Add(_sampleListPanel);

        _sampleListBorder = new Border
        {
            Name = "ClosureSampleListBorder",
            Margin = new Thickness(20, 4, 0, 0),
            Padding = new Thickness(8, 6, 8, 6),
            CornerRadius = new CornerRadius(6),
            Background = SafetyBoxBackground,
            BorderBrush = SafetyBoxBorder,
            BorderThickness = new Thickness(1),
            Visibility = Visibility.Collapsed,
            Child = sampleListContainer
        };
        _sampleUploadPanel.Children.Add(_sampleListBorder);
        _diagnosticOptionsPanel.Children.Add(_sampleUploadPanel);

        rootStack.Children.Add(_diagnosticOptionsPanel);

        WrapPanel actionsRow = new() { Margin = new Thickness(0, 8, 0, 0) };

        _primaryButton = new Button
        {
            Name = "ClosurePrimaryButton",
            Visibility = Visibility.Collapsed
        };
        ApplyStyleIfFound(_primaryButton, "PrimaryButton");
        _primaryButton.Click += OnPrimaryButtonClick;
        actionsRow.Children.Add(_primaryButton);

        _submitDiagnosticButton = new Button
        {
            Name = "ClosureSubmitDiagnosticButton",
            Visibility = Visibility.Collapsed
        };
        _submitDiagnosticButton.Click += (_, _) => SubmitDiagnosticRequested?.Invoke(this, EventArgs.Empty);
        actionsRow.Children.Add(_submitDiagnosticButton);

        _cancelWaitButton = new Button
        {
            Name = "ClosureCancelWaitButton",
            Visibility = Visibility.Collapsed
        };
        _cancelWaitButton.Click += (_, _) => CancelWaitRequested?.Invoke(this, EventArgs.Empty);
        actionsRow.Children.Add(_cancelWaitButton);

        _copyInfoButton = new Button
        {
            Name = "ClosureCopyInfoButton",
            Visibility = Visibility.Collapsed
        };
        ApplyStyleIfFound(_copyInfoButton, "SubtleCompactButton");
        _copyInfoButton.Click += (_, _) => CopyTechnicalInfo();
        actionsRow.Children.Add(_copyInfoButton);

        _copyPathButton = new Button
        {
            Name = "ClosureCopyPathButton",
            Visibility = Visibility.Collapsed
        };
        ApplyStyleIfFound(_copyPathButton, "SubtleCompactButton");
        _copyPathButton.Click += (_, _) => CopyMaskedPaths();
        actionsRow.Children.Add(_copyPathButton);

        _copyFeedbackText = new TextBlock
        {
            FontSize = 11,
            Foreground = MutedTextBrush,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(4, 0, 0, 0),
            Visibility = Visibility.Collapsed
        };
        actionsRow.Children.Add(_copyFeedbackText);

        rootStack.Children.Add(actionsRow);

        ScrollViewer scrollViewer = new()
        {
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            Content = rootStack
        };

        _cardBorder = new Border
        {
            Background = NeedsActionBackground,
            BorderBrush = NeedsActionBorder,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(12, 9, 12, 9),
            SnapsToDevicePixels = true,
            Child = scrollViewer
        };

        Content = _cardBorder;
        AutomationProperties.SetLiveSetting(this, AutomationLiveSetting.Polite);

        foreach (FrameworkElement named in new FrameworkElement[]
        {
            _titleText,
            _reasonText,
            _identifierSwitch,
            _previewButton,
            _previewSummaryText,
            _previewText,
            _sampleUploadPanel,
            _sampleUploadSwitch,
            _sampleUploadNoticeText,
            _sampleSelectionCountText,
            _sampleListBorder,
            _sampleListPanel,
            _primaryButton,
            _submitDiagnosticButton,
            _copyInfoButton,
            _copyPathButton,
            _ticketCodeText,
            _waitHintText,
            _cancelWaitButton,
            _incompleteChecksText
        })
        {
            RegisterName(named.Name, named);
        }
    }

    /// <summary>当前卡片所处的状态（初始为 None 且整体折叠隐藏）。</summary>
    public ClosureWaitState State { get; private set; } = ClosureWaitState.None;

    /// <summary>当前主按钮对应的动作（状态二或隐藏时为 None）。</summary>
    public ClosureTriagePrimaryAction PrimaryAction { get; private set; } = ClosureTriagePrimaryAction.None;

    /// <summary>是否勾选附加阻塞文件识别码（仅当开关可见且用户勾选时为 true）。</summary>
    public bool IncludeBlockerIdentifiers =>
        _identifierSwitch.Visibility == Visibility.Visible &&
        _identifierSwitch.IsChecked == true;

    /// <summary>是否勾选额外加密上传疑似阻塞文件样本（与识别码开关完全独立，默认关闭）。</summary>
    public bool IncludeSuspectedSamples =>
        State == ClosureWaitState.NeedsAction &&
        _sampleUploadPanel.Visibility == Visibility.Visible &&
        _sampleUploadSwitch.Visibility == Visibility.Visible &&
        _sampleUploadSwitch.IsChecked == true &&
        _selectedSampleCandidates.Count > 0;

    /// <summary>当前已选中待加密上传的疑似阻塞文件本地路径列表（顺序稳定，未勾选时为空）。</summary>
    public IReadOnlyList<string> SelectedSampleLocalPaths =>
        IncludeSuspectedSamples
            ? _selectedSampleCandidates.Select(candidate => candidate.LocalPath).ToArray()
            : [];

    /// <summary>脱敏诊断预览提供委托：入参为是否附识别码，返回与实际外发完全一致的脱敏 JSON。</summary>
    public Func<bool, string>? PreviewProvider { get; set; }

    /// <summary>剪贴板写入委托（未注入时默认调用系统剪贴板）。</summary>
    public Action<string>? CopyToClipboard { get; set; }

    /// <summary>主按钮点击时派发当前对应的主操作。</summary>
    public event EventHandler<ClosureTriagePrimaryAction>? PrimaryActionRequested;

    /// <summary>次按钮「提交诊断」点击时触发（仅当主按钮不是提交诊断时显示）。</summary>
    public event EventHandler? SubmitDiagnosticRequested;

    /// <summary>状态二「不再等待」按钮点击时触发。</summary>
    public event EventHandler? CancelWaitRequested;

    /// <summary>切换至状态一（需要处理），每次进入均强制将识别码开关与独立样本上传开关复位为关闭。</summary>
    public void ShowNeedsAction(ClosurePreflightSnapshot snapshot, bool rulesUpdateAvailable = false)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        _snapshot = snapshot;
        _rulesUpdateAvailable = rulesUpdateAvailable;
        _waitRecord = null;
        _addedItems = null;

        State = ClosureWaitState.NeedsAction;
        _identifierSwitch.IsChecked = false;
        _eligibleSampleCandidates = ClosureSampleCollector.ExtractEligibleCandidates(snapshot);
        _selectedSampleCandidates.Clear();
        SetSampleSwitchChecked(false);
        _previewText.Text = string.Empty;
        _previewText.Visibility = Visibility.Collapsed;
        _copyFeedbackText.Text = string.Empty;
        _copyFeedbackText.Visibility = Visibility.Collapsed;

        ApplyCurrentStateVisuals();
        Visibility = Visibility.Visible;
    }

    /// <summary>切换至状态二（跨重启等待中），展示诊断码、自动等待提示与「不再等待」按钮。</summary>
    public void ShowWaiting(PendingClosureWaitRecord record, bool resumesAfterRestart = true)
    {
        ArgumentNullException.ThrowIfNull(record);

        _waitRecord = record;
        _resumesAfterRestart = resumesAfterRestart;
        _addedItems = null;

        State = ClosureWaitState.Waiting;
        _identifierSwitch.IsChecked = false;
        ResetSampleUploadSelection(clearCandidates: true);
        _previewText.Text = string.Empty;
        _previewText.Visibility = Visibility.Collapsed;
        _copyFeedbackText.Text = string.Empty;
        _copyFeedbackText.Visibility = Visibility.Collapsed;

        ApplyCurrentStateVisuals();
        Visibility = Visibility.Visible;
    }

    /// <summary>切换至状态三（已确认结果，可继续清理），展示确认结论与「继续清理」主按钮。</summary>
    public void ShowReadyToContinue(PendingClosureWaitRecord record, IReadOnlyList<string>? addedItems = null)
    {
        ArgumentNullException.ThrowIfNull(record);

        _waitRecord = record;
        _addedItems = addedItems is null ? null : addedItems.Where(item => !string.IsNullOrWhiteSpace(item)).ToArray();

        State = ClosureWaitState.ReadyToContinue;
        _identifierSwitch.IsChecked = false;
        ResetSampleUploadSelection(clearCandidates: true);
        _previewText.Text = string.Empty;
        _previewText.Visibility = Visibility.Collapsed;
        _copyFeedbackText.Text = string.Empty;
        _copyFeedbackText.Visibility = Visibility.Collapsed;

        ApplyCurrentStateVisuals();
        Visibility = Visibility.Visible;
    }

    /// <summary>收起并重置单卡片至初始 None 状态。</summary>
    public void HideCard()
    {
        State = ClosureWaitState.None;
        PrimaryAction = ClosureTriagePrimaryAction.None;
        _snapshot = null;
        _rulesUpdateAvailable = false;
        _waitRecord = null;
        _addedItems = null;
        _identifierSwitch.IsChecked = false;
        ResetSampleUploadSelection(clearCandidates: true);
        _previewText.Text = string.Empty;
        _previewText.Visibility = Visibility.Collapsed;
        _copyFeedbackText.Text = string.Empty;
        _copyFeedbackText.Visibility = Visibility.Collapsed;
        Visibility = Visibility.Collapsed;
    }

    /// <summary>按当前显示语言即时刷新卡片内全部文本、按钮与无障碍标签，并保留识别码与样本勾选/单删状态。</summary>
    public void RefreshLocalizedTexts()
    {
        if (State == ClosureWaitState.None)
        {
            return;
        }

        bool preserveChecked = _identifierSwitch.IsChecked == true;
        bool preservePreviewVisible = _previewText.Visibility == Visibility.Visible;
        bool preserveSampleChecked = _sampleUploadSwitch.IsChecked == true;
        List<ClosureSampleCandidate> preservedSamples = [.. _selectedSampleCandidates];

        ApplyCurrentStateVisuals();

        if (State == ClosureWaitState.NeedsAction && _identifierSwitch.Visibility == Visibility.Visible)
        {
            _identifierSwitch.IsChecked = preserveChecked;
        }

        if (State == ClosureWaitState.NeedsAction && _eligibleSampleCandidates.Count > 0)
        {
            _selectedSampleCandidates.Clear();
            if (preserveSampleChecked && preservedSamples.Count > 0)
            {
                _selectedSampleCandidates.AddRange(preservedSamples);
                SetSampleSwitchChecked(true);
            }
            else
            {
                SetSampleSwitchChecked(false);
            }

            RenderSampleUploadSection();
        }

        if (State == ClosureWaitState.NeedsAction && preservePreviewVisible)
        {
            RefreshPreviewText();
            _previewText.Visibility = Visibility.Visible;
        }
    }

    private void ApplyCurrentStateVisuals()
    {
        switch (State)
        {
            case ClosureWaitState.NeedsAction when _snapshot is not null:
                RenderNeedsAction(_snapshot, _rulesUpdateAvailable);
                break;

            case ClosureWaitState.Waiting when _waitRecord is not null:
                RenderWaiting(_waitRecord, _resumesAfterRestart);
                break;

            case ClosureWaitState.ReadyToContinue when _waitRecord is not null:
                RenderReadyToContinue(_waitRecord, _addedItems);
                break;

            default:
                PrimaryAction = ClosureTriagePrimaryAction.None;
                Visibility = Visibility.Collapsed;
                break;
        }
    }

    private void RenderNeedsAction(ClosurePreflightSnapshot snapshot, bool rulesUpdateAvailable)
    {
        ClosureBlockReason? effectiveReason = ResolveEffectiveReason(snapshot);
        PrimaryAction = ResolvePrimaryAction(effectiveReason, rulesUpdateAvailable);

        bool isUnknown = effectiveReason == ClosureBlockReason.UnknownPayload;
        _cardBorder.Background = isUnknown ? UnknownPayloadBackground : NeedsActionBackground;
        _cardBorder.BorderBrush = isUnknown ? UnknownPayloadBorder : NeedsActionBorder;
        _titleText.Foreground = isUnknown ? UnknownPayloadTitleBrush : NeedsActionTitleBrush;

        _titleText.Text = DisplayText.Get("V053.ClosureCard.Title.NeedsAction");
        _reasonText.Text = BuildNeedsActionReasonText(effectiveReason, snapshot.Blockers.Count, rulesUpdateAvailable);

        string blockersListing = BuildBlockersDisplayListing(snapshot.Blockers);
        _blockersListText.Text = blockersListing;
        _blockersListText.Visibility = string.IsNullOrWhiteSpace(blockersListing)
            ? Visibility.Collapsed
            : Visibility.Visible;

        _accountSafetyText.Text = DisplayText.Get("V053.ClosureCard.AccountSafetyNotice");
        _accountSafetyBox.Visibility = Visibility.Visible;

        string incompleteSummary = BuildIncompleteChecksText(snapshot.IncompleteChecks);
        _incompleteChecksText.Text = incompleteSummary;
        _incompleteChecksText.Visibility = string.IsNullOrWhiteSpace(incompleteSummary)
            ? Visibility.Collapsed
            : Visibility.Visible;

        _ticketCodeText.Text = string.Empty;
        _ticketCodeText.Visibility = Visibility.Collapsed;
        _waitHintText.Text = string.Empty;
        _waitHintText.Visibility = Visibility.Collapsed;

        bool showIdentifierSwitch = snapshot.Blockers.Count > 0 &&
                                    !snapshot.Blockers.All(b => b.Reason == ClosureBlockReason.ReparsePointRejected);
        _identifierSwitch.Content = DisplayText.Get("V053.DiagnosticSwitch.Label");
        AutomationProperties.SetName(_identifierSwitch, DisplayText.Get("V053.DiagnosticSwitch.Label"));
        _identifierSwitch.Visibility = showIdentifierSwitch ? Visibility.Visible : Visibility.Collapsed;
        if (!showIdentifierSwitch)
        {
            _identifierSwitch.IsChecked = false;
        }

        _previewSummaryText.Text = DisplayText.Get("V053.DiagnosticSwitch.PreviewSummary");
        _previewSummaryText.Visibility = Visibility.Visible;
        SetButtonLabel(_previewButton, DisplayText.Get("V053.DiagnosticSwitch.PreviewButton"));
        _previewButton.Visibility = Visibility.Visible;
        RenderSampleUploadSection();
        _diagnosticOptionsPanel.Visibility = Visibility.Visible;

        SetButtonLabel(_primaryButton, GetPrimaryActionLabel(PrimaryAction));
        _primaryButton.Visibility = PrimaryAction == ClosureTriagePrimaryAction.None
            ? Visibility.Collapsed
            : Visibility.Visible;

        bool showSecondaryDiagnostic = PrimaryAction != ClosureTriagePrimaryAction.SubmitDiagnostic;
        SetButtonLabel(_submitDiagnosticButton, DisplayText.Get("V053.ClosureCard.Action.SubmitDiagnostic"));
        _submitDiagnosticButton.Visibility = showSecondaryDiagnostic ? Visibility.Visible : Visibility.Collapsed;

        _cancelWaitButton.Visibility = Visibility.Collapsed;

        SetButtonLabel(_copyInfoButton, DisplayText.Get("V053.ClosureCard.Action.CopyInfo"));
        _copyInfoButton.Visibility = Visibility.Visible;
        SetButtonLabel(_copyPathButton, DisplayText.Get("V053.ClosureCard.Action.CopyPath"));
        _copyPathButton.Visibility = Visibility.Visible;
    }

    private void RenderWaiting(PendingClosureWaitRecord record, bool resumesAfterRestart)
    {
        PrimaryAction = ClosureTriagePrimaryAction.None;

        _cardBorder.Background = WaitingBackground;
        _cardBorder.BorderBrush = WaitingBorder;
        _titleText.Foreground = WaitingTitleBrush;

        _titleText.Text = DisplayText.Get("V053.ClosureCard.Title.Waiting");
        _reasonText.Text = DisplayText.Format("V053.ClosureWait.Reason.Waiting", record.BlockerDisplayPaths.Count);

        string displayPaths = string.Join(
            Environment.NewLine,
            record.BlockerDisplayPaths.Select(SteamAlertClosurePreflight.FormatMaskedDisplayPath));
        _blockersListText.Text = displayPaths;
        _blockersListText.Visibility = string.IsNullOrWhiteSpace(displayPaths)
            ? Visibility.Collapsed
            : Visibility.Visible;

        _accountSafetyText.Text = DisplayText.Get("V053.ClosureCard.AccountSafetyNotice");
        _accountSafetyBox.Visibility = Visibility.Visible;

        _incompleteChecksText.Text = string.Empty;
        _incompleteChecksText.Visibility = Visibility.Collapsed;

        _ticketCodeText.Text = DisplayText.Format("V053.ClosureWait.TicketCode", record.TicketCode);
        _ticketCodeText.Visibility = Visibility.Visible;

        _waitHintText.Text = DisplayText.Get(resumesAfterRestart
            ? "V053.ClosureWait.Hint.AutoResume"
            : "V053.ClosureWait.Hint.SessionOnly");
        _waitHintText.Visibility = Visibility.Visible;

        _identifierSwitch.IsChecked = false;
        _identifierSwitch.Visibility = Visibility.Collapsed;
        _previewSummaryText.Visibility = Visibility.Collapsed;
        _previewButton.Visibility = Visibility.Collapsed;
        _previewText.Visibility = Visibility.Collapsed;
        HideSampleUploadVisuals();
        _diagnosticOptionsPanel.Visibility = Visibility.Collapsed;

        _primaryButton.Visibility = Visibility.Collapsed;
        _submitDiagnosticButton.Visibility = Visibility.Collapsed;
        _copyInfoButton.Visibility = Visibility.Collapsed;
        _copyPathButton.Visibility = Visibility.Collapsed;

        SetButtonLabel(_cancelWaitButton, DisplayText.Get("V053.ClosureWait.Action.StopWaiting"));
        _cancelWaitButton.Visibility = Visibility.Visible;
    }

    private void RenderReadyToContinue(PendingClosureWaitRecord record, IReadOnlyList<string>? addedItems)
    {
        PrimaryAction = ClosureTriagePrimaryAction.ContinueCleanup;

        _cardBorder.Background = ReadyBackground;
        _cardBorder.BorderBrush = ReadyBorder;
        _titleText.Foreground = ReadyTitleBrush;

        _titleText.Text = DisplayText.Get("V053.ClosureCard.Title.ReadyToContinue");
        string ruleVersionText = string.IsNullOrWhiteSpace(record.ResolvedRuleVersion)
            ? record.BaseRuleVersion
            : record.ResolvedRuleVersion;
        _reasonText.Text = record.Resolution switch
        {
            ClosureWaitResolution.ConfirmedMalware =>
                DisplayText.Format("V053.ClosureWait.Resolution.ConfirmedMalware", ruleVersionText),
            ClosureWaitResolution.ConfirmedBenign =>
                DisplayText.Format("V053.ClosureWait.Resolution.ConfirmedBenign", ruleVersionText),
            _ => DisplayText.Get("V053.ClosureWait.Resolution.FileGone")
        };

        _blockersListText.Text = string.Empty;
        _blockersListText.Visibility = Visibility.Collapsed;
        _accountSafetyBox.Visibility = Visibility.Collapsed;
        _incompleteChecksText.Text = string.Empty;
        _incompleteChecksText.Visibility = Visibility.Collapsed;

        _ticketCodeText.Text = DisplayText.Format("V053.ClosureWait.TicketCode", record.TicketCode);
        _ticketCodeText.Visibility = string.IsNullOrWhiteSpace(record.TicketCode)
            ? Visibility.Collapsed
            : Visibility.Visible;

        if (addedItems is { Count: > 0 })
        {
            string formattedAdded = string.Join(
                ", ",
                addedItems.Select(SteamAlertClosurePreflight.FormatMaskedDisplayPath));
            _waitHintText.Text = DisplayText.Format("V053.ClosureWait.AddedItemsHeader", formattedAdded);
        }
        else
        {
            _waitHintText.Text = DisplayText.Get("V053.ClosureWait.ReadyHint");
        }
        _waitHintText.Visibility = Visibility.Visible;

        _identifierSwitch.IsChecked = false;
        _identifierSwitch.Visibility = Visibility.Collapsed;
        _previewSummaryText.Visibility = Visibility.Collapsed;
        _previewButton.Visibility = Visibility.Collapsed;
        _previewText.Visibility = Visibility.Collapsed;
        HideSampleUploadVisuals();
        _diagnosticOptionsPanel.Visibility = Visibility.Collapsed;

        SetButtonLabel(_primaryButton, DisplayText.Get("V053.ClosureWait.Action.Continue"));
        _primaryButton.Visibility = Visibility.Visible;

        _submitDiagnosticButton.Visibility = Visibility.Collapsed;
        _cancelWaitButton.Visibility = Visibility.Collapsed;
        _copyInfoButton.Visibility = Visibility.Collapsed;
        _copyPathButton.Visibility = Visibility.Collapsed;
    }

    private void OnIdentifierSwitchChanged(object sender, RoutedEventArgs e)
    {
        if (_previewText.Visibility == Visibility.Visible)
        {
            RefreshPreviewText();
        }
    }

    private void OnSampleUploadSwitchChecked(object sender, RoutedEventArgs e)
    {
        if (_suppressSampleSwitchEvents)
        {
            return;
        }

        if (_eligibleSampleCandidates.Count == 0)
        {
            SetSampleSwitchChecked(false);
            RenderSampleUploadSection();
            return;
        }

        // 2A 极简全选：每次勾选或删空复位后再次勾选，均恢复全部合格未知阻塞文件。
        _selectedSampleCandidates.Clear();
        _selectedSampleCandidates.AddRange(_eligibleSampleCandidates);
        RenderSampleUploadSection();
    }

    private void OnSampleUploadSwitchUnchecked(object sender, RoutedEventArgs e)
    {
        if (_suppressSampleSwitchEvents)
        {
            return;
        }

        _selectedSampleCandidates.Clear();
        RenderSampleUploadSection();
    }

    private void RemoveSelectedSample(string localPath)
    {
        int removed = _selectedSampleCandidates.RemoveAll(candidate =>
            string.Equals(candidate.LocalPath, localPath, StringComparison.OrdinalIgnoreCase));
        if (removed <= 0)
        {
            return;
        }

        // 删空自动将开关复位未勾选，再次勾选将恢复全选。
        if (_selectedSampleCandidates.Count == 0)
        {
            SetSampleSwitchChecked(false);
        }

        RenderSampleUploadSection();
    }

    private void ResetSampleUploadSelection(bool clearCandidates)
    {
        if (clearCandidates)
        {
            _eligibleSampleCandidates = [];
        }

        _selectedSampleCandidates.Clear();
        SetSampleSwitchChecked(false);
        HideSampleUploadVisuals();
    }

    private void SetSampleSwitchChecked(bool isChecked)
    {
        _suppressSampleSwitchEvents = true;
        try
        {
            _sampleUploadSwitch.IsChecked = isChecked;
        }
        finally
        {
            _suppressSampleSwitchEvents = false;
        }
    }

    private void HideSampleUploadVisuals()
    {
        _sampleUploadPanel.Visibility = Visibility.Collapsed;
        _sampleUploadSwitch.Visibility = Visibility.Collapsed;
        _sampleListBorder.Visibility = Visibility.Collapsed;
        _sampleListPanel.Children.Clear();
    }

    private void RenderSampleUploadSection()
    {
        if (State != ClosureWaitState.NeedsAction || _eligibleSampleCandidates.Count == 0)
        {
            _selectedSampleCandidates.Clear();
            SetSampleSwitchChecked(false);
            HideSampleUploadVisuals();
            return;
        }

        bool isChecked = _sampleUploadSwitch.IsChecked == true && _selectedSampleCandidates.Count > 0;
        if (!isChecked && _sampleUploadSwitch.IsChecked == true)
        {
            SetSampleSwitchChecked(false);
        }

        string switchLabel = isChecked
            ? DisplayText.Format("V054.Sample.Ui.SwitchLabelSelected", _selectedSampleCandidates.Count, _eligibleSampleCandidates.Count)
            : DisplayText.Format("V054.Sample.Ui.SwitchLabel", _eligibleSampleCandidates.Count);
        _sampleUploadSwitch.Content = switchLabel;
        AutomationProperties.SetName(_sampleUploadSwitch, switchLabel);
        _sampleUploadSwitch.Visibility = Visibility.Visible;

        _sampleUploadNoticeText.Text = DisplayText.Get("V054.Sample.Ui.PrivacyNotice");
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
                Tag = candidateLocalPath
            };
            ApplyStyleIfFound(removeButton, "SubtleCompactButton");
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
                    FormatSampleFileSize(candidate.FileSizeBytes)),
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

    /// <summary>以中英文通用的轻量单位格式化样本文件字节大小。</summary>
    internal static string FormatSampleFileSize(long byteCount)
    {
        if (byteCount < 0)
        {
            return "0 B";
        }

        if (byteCount < 1024)
        {
            return string.Format(CultureInfo.InvariantCulture, "{0} B", byteCount);
        }

        if (byteCount < 1024L * 1024L)
        {
            return string.Format(CultureInfo.InvariantCulture, "{0:0.#} KB", byteCount / 1024d);
        }

        return string.Format(CultureInfo.InvariantCulture, "{0:0.##} MB", byteCount / (1024d * 1024d));
    }

    private void OnPreviewButtonClick(object sender, RoutedEventArgs e)
    {
        bool includeIdentifiers = IncludeBlockerIdentifiers;
        if (_previewText.Visibility == Visibility.Visible &&
            _lastPreviewIncludedIdentifiers == includeIdentifiers)
        {
            _previewText.Visibility = Visibility.Collapsed;
            return;
        }

        RefreshPreviewText();
        _previewText.Visibility = Visibility.Visible;
    }

    private void RefreshPreviewText()
    {
        bool includeIdentifiers = IncludeBlockerIdentifiers;
        _lastPreviewIncludedIdentifiers = includeIdentifiers;
        _previewText.Text = PreviewProvider?.Invoke(includeIdentifiers) ?? BuildFallbackPreviewJson(includeIdentifiers);
    }

    private void OnPrimaryButtonClick(object sender, RoutedEventArgs e)
    {
        if (PrimaryAction != ClosureTriagePrimaryAction.None)
        {
            PrimaryActionRequested?.Invoke(this, PrimaryAction);
        }
    }

    private void CopyTechnicalInfo()
    {
        if (_snapshot is null)
        {
            return;
        }

        StringBuilder builder = new();
        string errorCode = string.IsNullOrWhiteSpace(_snapshot.SummaryErrorCode)
            ? "closure.unknown"
            : _snapshot.SummaryErrorCode;
        builder.AppendLine(DisplayText.Format("V053.ClosureCard.CopyInfo.SummaryHeader", errorCode, _snapshot.Blockers.Count));

        foreach (ClosureBlockerItem blocker in _snapshot.Blockers)
        {
            string displayPath = FormatBlockerDisplayPath(blocker);
            string fileName = SteamAlertClosurePreflight.SanitizeDisplayFileName(blocker.FileName);
            string sizeBucket = string.IsNullOrWhiteSpace(blocker.Fingerprint.SizeBucket)
                ? SteamAlertClosurePreflight.BucketFileSize(blocker.FileSizeBytes)
                : blocker.Fingerprint.SizeBucket;
            builder.AppendLine($"- [{blocker.ErrorCode}] {fileName} | {displayPath} | {sizeBucket} | running={blocker.IsRunning} | autostart={blocker.HasAutostartReference}");
        }

        if (_snapshot.IncompleteChecks.Count > 0)
        {
            builder.AppendLine("IncompleteChecks: " + string.Join(", ", _snapshot.IncompleteChecks));
        }

        TryCopyText(builder.ToString().TrimEnd());
    }

    private void CopyMaskedPaths()
    {
        if (_snapshot is null)
        {
            return;
        }

        string text = _snapshot.Blockers.Count > 0
            ? string.Join(Environment.NewLine, _snapshot.Blockers.Select(FormatBlockerDisplayPath))
            : (_snapshot.SummaryErrorCode ?? "closure.unknown");

        TryCopyText(text);
    }

    private void TryCopyText(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return;
        }

        try
        {
            if (CopyToClipboard is not null)
            {
                CopyToClipboard(text);
            }
            else
            {
                Clipboard.SetText(text);
            }

            _copyFeedbackText.Text = DisplayText.Get("V053.ClosureCard.CopiedNotice");
            _copyFeedbackText.Visibility = Visibility.Visible;
        }
        catch (ExternalException)
        {
            // 剪贴板暂时不可用时不中断主窗口交互。
        }
        catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException)
        {
            // 忽略无剪贴板环境异常。
        }
    }

    private string BuildFallbackPreviewJson(bool includeIdentifiers)
    {
        if (_snapshot is null)
        {
            return "{}";
        }

        object previewPayload = new
        {
            closureBlock = new
            {
                isBlocked = _snapshot.IsBlocked,
                summaryErrorCode = _snapshot.SummaryErrorCode,
                identifiersIncluded = includeIdentifiers,
                blockers = _snapshot.Blockers.Select(b => new
                {
                    reason = b.Reason.ToString(),
                    errorCode = b.ErrorCode,
                    isRunning = b.IsRunning,
                    hasAutostartReference = b.HasAutostartReference,
                    isSigned = b.IsSigned,
                    sizeBucket = b.Fingerprint.SizeBucket,
                    readStatus = b.Fingerprint.ReadStatus,
                    isManagedPe = b.Fingerprint.IsManagedPe,
                    sha256 = includeIdentifiers ? b.Sha256 : null
                }).ToArray(),
                placeholderNotes = _snapshot.PlaceholderNotes,
                incompleteChecks = _snapshot.IncompleteChecks
            }
        };

        return JsonSerializer.Serialize(previewPayload, new JsonSerializerOptions
        {
            WriteIndented = true,
            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
        });
    }

    private static ClosureBlockReason? ResolveEffectiveReason(ClosurePreflightSnapshot snapshot)
    {
        if (snapshot.Blockers.Count == 0)
        {
            return null;
        }

        // 混合原因只要含 UnknownPayload 就一律按 UnknownPayload 处理，绝不误导管理员重扫。
        if (snapshot.Blockers.Any(b => b.Reason == ClosureBlockReason.UnknownPayload))
        {
            return ClosureBlockReason.UnknownPayload;
        }

        if (snapshot.Blockers.Any(b => b.Reason == ClosureBlockReason.ReparsePointRejected))
        {
            return ClosureBlockReason.ReparsePointRejected;
        }

        if (snapshot.Blockers.Any(b => b.Reason == ClosureBlockReason.AccessDenied))
        {
            return ClosureBlockReason.AccessDenied;
        }

        if (snapshot.Blockers.Any(b => b.Reason == ClosureBlockReason.LiveProcessUnreadable))
        {
            return ClosureBlockReason.LiveProcessUnreadable;
        }

        if (snapshot.Blockers.Any(b => b.Reason == ClosureBlockReason.FileChanged))
        {
            return ClosureBlockReason.FileChanged;
        }

        return ClosureBlockReason.Other;
    }

    private static ClosureTriagePrimaryAction ResolvePrimaryAction(
        ClosureBlockReason? effectiveReason,
        bool rulesUpdateAvailable) => effectiveReason switch
        {
            null => ClosureTriagePrimaryAction.Rescan,
            ClosureBlockReason.UnknownPayload => rulesUpdateAvailable
                ? ClosureTriagePrimaryAction.UpdateRulesAndRetry
                : ClosureTriagePrimaryAction.SubmitDiagnostic,
            ClosureBlockReason.AccessDenied or ClosureBlockReason.LiveProcessUnreadable =>
                ClosureTriagePrimaryAction.RetryAsAdministrator,
            ClosureBlockReason.FileChanged => ClosureTriagePrimaryAction.Rescan,
            ClosureBlockReason.ReparsePointRejected => ClosureTriagePrimaryAction.SubmitDiagnostic,
            _ => ClosureTriagePrimaryAction.SubmitDiagnostic
        };

    private static string GetPrimaryActionLabel(ClosureTriagePrimaryAction action) => action switch
    {
        ClosureTriagePrimaryAction.UpdateRulesAndRetry => DisplayText.Get("V053.ClosureCard.Action.UpdateRules"),
        ClosureTriagePrimaryAction.SubmitDiagnostic => DisplayText.Get("V053.ClosureCard.Action.SubmitDiagnostic"),
        ClosureTriagePrimaryAction.RetryAsAdministrator => DisplayText.Get("V053.ClosureCard.Action.RetryAsAdmin"),
        ClosureTriagePrimaryAction.Rescan => DisplayText.Get("V053.ClosureCard.Action.Rescan"),
        ClosureTriagePrimaryAction.ContinueCleanup => DisplayText.Get("V053.ClosureWait.Action.Continue"),
        _ => string.Empty
    };

    private static string BuildNeedsActionReasonText(
        ClosureBlockReason? effectiveReason,
        int blockerCount,
        bool rulesUpdateAvailable) => effectiveReason switch
        {
            null => DisplayText.Get("V053.ClosureCard.Reason.NoDetails"),
            ClosureBlockReason.UnknownPayload => DisplayText.Format(
                rulesUpdateAvailable
                    ? "V053.ClosureCard.Reason.UnknownPayloadUpdateAvailable"
                    : "V053.ClosureCard.Reason.UnknownPayload",
                blockerCount),
            ClosureBlockReason.AccessDenied => DisplayText.Format("V053.ClosureCard.Reason.AccessDenied", blockerCount),
            ClosureBlockReason.LiveProcessUnreadable => DisplayText.Format("V053.ClosureCard.Reason.LiveProcessUnreadable", blockerCount),
            ClosureBlockReason.FileChanged => DisplayText.Format("V053.ClosureCard.Reason.FileChanged", blockerCount),
            ClosureBlockReason.ReparsePointRejected => DisplayText.Format("V053.ClosureCard.Reason.ReparsePointRejected", blockerCount),
            _ => DisplayText.Format("V053.ClosureCard.Reason.Other", blockerCount)
        };

    private static string BuildBlockersDisplayListing(IReadOnlyList<ClosureBlockerItem> blockers)
    {
        if (blockers.Count == 0)
        {
            return string.Empty;
        }

        List<string> lines = new(blockers.Count);
        foreach (ClosureBlockerItem blocker in blockers)
        {
            string displayPath = FormatBlockerDisplayPath(blocker);
            string sanitizedFileName = SteamAlertClosurePreflight.SanitizeDisplayFileName(blocker.FileName);
            string sizeBucket = string.IsNullOrWhiteSpace(blocker.Fingerprint.SizeBucket)
                ? SteamAlertClosurePreflight.BucketFileSize(blocker.FileSizeBytes)
                : blocker.Fingerprint.SizeBucket;

            List<string> tags = [sizeBucket];
            if (blocker.IsRunning)
            {
                tags.Add(DisplayText.Get("V053.ClosureCard.BlockerFlag.Running"));
            }

            if (blocker.HasAutostartReference)
            {
                tags.Add(DisplayText.Get("V053.ClosureCard.BlockerFlag.Autostart"));
            }

            string displayLine = string.IsNullOrWhiteSpace(sanitizedFileName)
                ? $"• {displayPath} ({string.Join(", ", tags)})"
                : $"• {sanitizedFileName} — {displayPath} ({string.Join(", ", tags)})";
            lines.Add(displayLine);
        }

        return string.Join(Environment.NewLine, lines);
    }

    private static string BuildIncompleteChecksText(IReadOnlyList<string> incompleteChecks)
    {
        if (incompleteChecks.Count == 0)
        {
            return string.Empty;
        }

        List<string> notes = [];
        foreach (string check in incompleteChecks.Distinct(StringComparer.Ordinal))
        {
            string message = check switch
            {
                "closure.scheduled_tasks_access_denied" => DisplayText.Get("V053.ClosureCard.Incomplete.ScheduledTasksDenied"),
                "closure.live_process_unreadable" => DisplayText.Get("V053.ClosureCard.Incomplete.LiveProcessUnreadable"),
                "closure.run_unreadable" => DisplayText.Get("V053.ClosureCard.Incomplete.RunUnreadable"),
                "closure.shortcuts_unreadable" => DisplayText.Get("V053.ClosureCard.Incomplete.ShortcutsUnreadable"),
                "closure.autostart_limit" => DisplayText.Get("V053.ClosureCard.Incomplete.AutostartLimit"),
                _ => DisplayText.Get("V053.ClosureCard.Incomplete.Generic")
            };
            if (!notes.Contains(message, StringComparer.Ordinal))
            {
                notes.Add(message);
            }
        }

        return string.Join(Environment.NewLine, notes);
    }

    private static string FormatBlockerDisplayPath(ClosureBlockerItem blocker)
    {
        string raw = string.IsNullOrWhiteSpace(blocker.DisplayPath) ? blocker.LocalPath : blocker.DisplayPath;
        return SteamAlertClosurePreflight.FormatMaskedDisplayPath(raw);
    }

    private void ApplyStyleIfFound(FrameworkElement element, string resourceKey)
    {
        if (TryFindResource(resourceKey) is Style style)
        {
            element.Style = style;
        }
    }

    private static void SetButtonLabel(Button button, string label)
    {
        button.Content = label;
        AutomationProperties.SetName(button, label);
    }

    private static Brush FreezeBrush(byte r, byte g, byte b)
    {
        SolidColorBrush brush = new(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }
}
