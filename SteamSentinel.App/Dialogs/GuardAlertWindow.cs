using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using SteamSentinel.App.Guard;
using SteamSentinel.App.Localization;
using SteamSentinel.Core.Reporting;

namespace SteamSentinel.App.Dialogs;

/// <summary>
/// 右下角无抢焦点红色主动守护预警卡片窗口。
/// 采用 Topmost + ShowActivated=false + 无边框透明圆角红色卡片设计，
/// 明确提示防假红信客服扫码诈骗，并按 SystemParameters.WorkArea 自动适配 100%~200% DPI 与小屏边界。
/// </summary>
internal sealed class GuardAlertWindow : Window, IDisposable
{
    internal const double DefaultCardWidth = 400;
    internal const double DefaultWorkAreaMargin = 16;

    private readonly Rect? _workAreaOverride;
    private readonly Border _cardBorder;
    private readonly TextBlock _headerBadgeText;
    private readonly TextBlock _warningText;
    private readonly TextBlock _titleText;
    private readonly TextBlock _targetText;
    private readonly Button _dismissButton;
    private readonly Button _reviewButton;

    private GuardAlertEvent _alert;
    private bool _disposed;
    private bool _isClosed;

    /// <summary>当用户点击“立即查看并处置”时触发。</summary>
    public event EventHandler<GuardAlertEvent>? ReviewRequested;

    /// <summary>当用户点击“暂忽略本次”时触发。</summary>
    public event EventHandler<GuardAlertEvent>? Dismissed;

    /// <summary>初始化右下角红色无抢焦点预警卡。</summary>
    public GuardAlertWindow(GuardAlertEvent alert, Rect? workAreaOverride = null)
    {
        ArgumentNullException.ThrowIfNull(alert);
        _alert = alert;
        _workAreaOverride = workAreaOverride;

        Rect effectiveWorkArea = GetEffectiveWorkArea();
        (double cardWidth, double maxHeight) = ComputeCardBounds(effectiveWorkArea);

        WindowStyle = WindowStyle.None;
        AllowsTransparency = true;
        Background = Brushes.Transparent;
        Topmost = true;
        ShowActivated = false;
        ShowInTaskbar = false;
        ResizeMode = ResizeMode.NoResize;
        SizeToContent = SizeToContent.Height;
        WindowStartupLocation = WindowStartupLocation.Manual;
        Width = cardWidth;
        MinWidth = Math.Min(260, cardWidth);
        MaxWidth = Math.Max(MinWidth, effectiveWorkArea.Width - 16);
        MaxHeight = maxHeight;
        UseLayoutRounding = true;
        SnapsToDevicePixels = true;
        FontFamily = new FontFamily("Microsoft YaHei UI, Segoe UI");
        FontSize = 12;

        NameScope.SetNameScope(this, new NameScope());

        Grid cardGrid = new() { Name = "GuardAlertCardGrid" };
        cardGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        cardGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        // 顶部醒目红色警告条
        _headerBadgeText = new TextBlock
        {
            Name = "GuardAlertHeaderBadgeText",
            Foreground = Brushes.White,
            FontWeight = FontWeights.Bold,
            FontSize = 12.5,
            TextWrapping = TextWrapping.Wrap
        };
        Border headerBar = new()
        {
            Name = "GuardAlertHeaderBar",
            Background = FreezeBrush(0xB9, 0x1C, 0x1C),
            CornerRadius = new CornerRadius(8, 8, 0, 0),
            Padding = new Thickness(12, 7, 12, 7),
            Child = _headerBadgeText
        };
        Grid.SetRow(headerBar, 0);
        cardGrid.Children.Add(headerBar);

        StackPanel body = new()
        {
            Name = "GuardAlertBodyPanel",
            Margin = new Thickness(12, 9, 12, 10)
        };

        _warningText = new TextBlock
        {
            Name = "GuardAlertWarningText",
            Foreground = FreezeBrush(0x99, 0x1B, 0x1B),
            FontWeight = FontWeights.SemiBold,
            FontSize = 11.5,
            TextWrapping = TextWrapping.Wrap
        };
        AutomationProperties.SetLiveSetting(_warningText, AutomationLiveSetting.Assertive);

        Border warningBanner = new()
        {
            Name = "GuardAlertAntiFraudBanner",
            Background = FreezeBrush(0xFE, 0xF2, 0xF2),
            BorderBrush = FreezeBrush(0xFE, 0xCA, 0xCA),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(8, 5, 8, 5),
            Margin = new Thickness(0, 0, 0, 7),
            Child = _warningText
        };
        body.Children.Add(warningBanner);

        _titleText = new TextBlock
        {
            Name = "GuardAlertTitleText",
            Foreground = FreezeBrush(0x0F, 0x17, 0x2A),
            FontWeight = FontWeights.SemiBold,
            FontSize = 12.5,
            TextWrapping = TextWrapping.Wrap,
            TextTrimming = TextTrimming.CharacterEllipsis,
            MaxHeight = 38
        };
        body.Children.Add(_titleText);

        _targetText = new TextBlock
        {
            Name = "GuardAlertTargetText",
            Foreground = FreezeBrush(0x47, 0x55, 0x69),
            FontSize = 11.5,
            TextWrapping = TextWrapping.Wrap,
            TextTrimming = TextTrimming.CharacterEllipsis,
            MaxHeight = 46,
            Margin = new Thickness(0, 4, 0, 0)
        };
        body.Children.Add(_targetText);

        WrapPanel actions = new()
        {
            Name = "GuardAlertActionsBar",
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 9, 0, 0)
        };

        _dismissButton = new Button
        {
            Name = "DismissAlertButton",
            MinHeight = 28,
            Padding = new Thickness(10, 4, 10, 4),
            Margin = new Thickness(0, 0, 8, 0)
        };
        _dismissButton.Click += (_, _) => OnDismissClicked();
        actions.Children.Add(_dismissButton);

        _reviewButton = new Button
        {
            Name = "ReviewAlertButton",
            MinHeight = 28,
            Padding = new Thickness(12, 4, 12, 4),
            Margin = new Thickness(0)
        };
        if (TryFindResource("DangerButton") is Style dangerStyle)
        {
            _reviewButton.Style = dangerStyle;
        }
        else
        {
            _reviewButton.Background = FreezeBrush(0xB4, 0x23, 0x18);
            _reviewButton.Foreground = Brushes.White;
            _reviewButton.BorderBrush = FreezeBrush(0xB4, 0x23, 0x18);
            _reviewButton.FontWeight = FontWeights.SemiBold;
        }
        _reviewButton.Click += (_, _) => OnReviewClicked();
        actions.Children.Add(_reviewButton);

        body.Children.Add(actions);
        Grid.SetRow(body, 1);
        cardGrid.Children.Add(body);

        _cardBorder = new Border
        {
            Name = "GuardAlertCard",
            Background = Brushes.White,
            BorderBrush = FreezeBrush(0xDC, 0x26, 0x26),
            BorderThickness = new Thickness(2),
            CornerRadius = new CornerRadius(10),
            SnapsToDevicePixels = true,
            Child = cardGrid
        };
        Content = _cardBorder;

        foreach (FrameworkElement named in new FrameworkElement[]
        {
            _cardBorder, cardGrid, headerBar, _headerBadgeText, body, warningBanner,
            _warningText, _titleText, _targetText, actions, _dismissButton, _reviewButton
        })
        {
            RegisterName(named.Name, named);
        }

        WeakEventManager<Localizer, EventArgs>.AddHandler(
            Localizer.Instance,
            nameof(Localizer.LanguageChanged),
            OnLanguageChanged);

        SizeChanged += (_, _) => RepositionToBottomRight();
        Loaded += (_, _) => RepositionToBottomRight();
        Closed += (_, _) =>
        {
            _isClosed = true;
            CleanupLanguageSubscription();
        };

        RefreshLocalizedTexts();
        RepositionToBottomRight();
    }

    /// <summary>当前展示的告警事件载荷。</summary>
    public GuardAlertEvent CurrentAlert => _alert;

    /// <summary>使用新的告警事件刷新卡片内容并重新定位到工作区右下角。</summary>
    public void UpdateAlert(GuardAlertEvent alert)
    {
        ArgumentNullException.ThrowIfNull(alert);
        if (_disposed || _isClosed)
        {
            return;
        }

        _alert = alert;
        RefreshLocalizedTexts();
        RepositionToBottomRight();
    }

    /// <summary>无抢焦点方式在屏幕右下角显示告警卡。</summary>
    public void ShowNonActivating()
    {
        if (_disposed || _isClosed)
        {
            return;
        }

        ShowActivated = false;
        Topmost = true;
        RepositionToBottomRight();
        if (!IsVisible)
        {
            Show();
        }
        RepositionToBottomRight();
    }

    /// <summary>按当前语言即时刷新反诈提示、标题、目标摘要与按钮文本。</summary>
    internal void RefreshLocalizedTexts()
    {
        Title = DisplayText.Get("V050.Tray.Alert.WindowTitle");
        _headerBadgeText.Text = DisplayText.Get("V050.Tray.Alert.HeaderBadge");
        _warningText.Text = DisplayText.Get("V050.Tray.Alert.AntiFraudWarning");
        _titleText.Text = _alert.DisplayTitle;
        _titleText.ToolTip = _alert.DisplayTitle;

        string targetSummary = DisplayText.Format("V050.Tray.Alert.TargetPrefix", _alert.TargetPath);
        if (!string.IsNullOrWhiteSpace(_alert.DisplayDetail))
        {
            targetSummary += "\n" + _alert.DisplayDetail;
        }
        _targetText.Text = targetSummary;
        _targetText.ToolTip = targetSummary;

        string reviewText = DisplayText.Get("V050.Tray.Alert.ReviewButton");
        _reviewButton.Content = reviewText;
        AutomationProperties.SetName(_reviewButton, reviewText);

        string dismissText = DisplayText.Get("V050.Tray.Alert.DismissButton");
        _dismissButton.Content = dismissText;
        AutomationProperties.SetName(_dismissButton, dismissText);

        AutomationProperties.SetName(_cardBorder, $"{_headerBadgeText.Text} - {_titleText.Text}");
    }

    /// <summary>根据工作区尺寸计算安全不溢出的卡片宽度与最大高度（单位：WPF DIP）。</summary>
    internal static (double Width, double MaxHeight) ComputeCardBounds(
        Rect workArea,
        double preferredWidth = DefaultCardWidth,
        double margin = DefaultWorkAreaMargin)
    {
        double safeWidth = workArea.Width > 0 ? workArea.Width : preferredWidth;
        double safeHeight = workArea.Height > 0 ? workArea.Height : 320;
        double maxFitWidth = Math.Max(220, safeWidth - Math.Min(margin * 2, safeWidth * 0.1));
        double width = Math.Min(preferredWidth, maxFitWidth);
        double maxHeight = Math.Max(160, safeHeight - Math.Min(margin * 2, safeHeight * 0.1));
        return (width, maxHeight);
    }

    /// <summary>计算右下角安全定位坐标，确保在 100%~200% DPI 与超小屏幕下不溢出工作区。</summary>
    internal static Point CalculateBottomRightPosition(
        Rect workArea,
        double cardWidth,
        double cardHeight,
        double margin = DefaultWorkAreaMargin)
    {
        double effectiveWidth = Math.Max(0, Math.Min(cardWidth, workArea.Width));
        double effectiveHeight = Math.Max(0, Math.Min(cardHeight, workArea.Height));

        double horizontalSpace = Math.Max(0, workArea.Width - effectiveWidth);
        double verticalSpace = Math.Max(0, workArea.Height - effectiveHeight);
        double effectiveMarginX = Math.Min(margin, horizontalSpace);
        double effectiveMarginY = Math.Min(margin, verticalSpace);

        double left = Math.Max(workArea.Left, workArea.Right - effectiveWidth - effectiveMarginX);
        double top = Math.Max(workArea.Top, workArea.Bottom - effectiveHeight - effectiveMarginY);
        return new Point(left, top);
    }

    /// <summary>将当前窗口定位到工作区右下角。</summary>
    internal void RepositionToBottomRight(Rect? workAreaOverride = null)
    {
        Rect area = workAreaOverride ?? GetEffectiveWorkArea();
        double width = ActualWidth > 0 ? ActualWidth : Width;
        double height = ActualHeight > 0 ? ActualHeight : (double.IsNaN(Height) ? DesiredSize.Height : Height);
        if (height <= 0)
        {
            height = 240;
        }

        Point position = CalculateBottomRightPosition(area, width, height);
        Left = position.X;
        Top = position.Y;
    }

    internal void TriggerReviewForTesting() => OnReviewClicked();

    internal void TriggerDismissForTesting() => OnDismissClicked();

    private void OnReviewClicked()
    {
        GuardAlertEvent snapshot = _alert;
        HideSafe();
        ReviewRequested?.Invoke(this, snapshot);
    }

    private void OnDismissClicked()
    {
        GuardAlertEvent snapshot = _alert;
        HideSafe();
        Dismissed?.Invoke(this, snapshot);
    }

    private void HideSafe()
    {
        if (!_isClosed)
        {
            Hide();
        }
    }

    private Rect GetEffectiveWorkArea() => _workAreaOverride ?? SystemParameters.WorkArea;

    private void OnLanguageChanged(object? sender, EventArgs e)
    {
        RefreshLocalizedTexts();
        RepositionToBottomRight();
    }

    private void CleanupLanguageSubscription() =>
        WeakEventManager<Localizer, EventArgs>.RemoveHandler(
            Localizer.Instance,
            nameof(Localizer.LanguageChanged),
            OnLanguageChanged);

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        CleanupLanguageSubscription();
        if (!_isClosed)
        {
            try
            {
                Close();
            }
            catch
            {
                // 销毁阶段窗口已卸载时静默忽略关闭异常。
            }
        }
    }

    private static Brush FreezeBrush(byte r, byte g, byte b)
    {
        SolidColorBrush brush = new(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }
}
