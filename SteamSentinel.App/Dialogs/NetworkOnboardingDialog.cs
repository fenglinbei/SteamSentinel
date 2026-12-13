using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using SteamSentinel.App.Localization;
using SteamSentinel.App.Services;
using SteamSentinel.Core.Reporting;

namespace SteamSentinel.App.Dialogs;

/// <summary>
/// 首次启动透明联网引导窗口。
/// 明确告知默认零设备指纹、零上传与单向拉取规则清单原则，并严格保持匿名雷达 Opt-in 默认不勾选。
/// </summary>
internal sealed class NetworkOnboardingDialog : Window
{
    private readonly NetworkSettings _baseSettings;
    private readonly TextBlock _heading;
    private readonly TextBlock _privacySummary;
    private readonly RadioButton _autoModeRadio;
    private readonly TextBlock _autoModeLabel;
    private readonly TextBlock _autoModeHint;
    private readonly RadioButton _offlineModeRadio;
    private readonly TextBlock _offlineModeLabel;
    private readonly TextBlock _offlineModeHint;
    private readonly CheckBox _optInCheckBox;
    private readonly TextBlock _optInLabel;
    private readonly TextBlock _optInHint;
    private readonly Button _confirmButton;

    internal NetworkSettings? ResultSettings { get; private set; }

    internal NetworkOnboardingDialog(NetworkSettings? initialSettings = null)
    {
        _baseSettings = initialSettings ?? new NetworkSettings();

        Width = 650;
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

        Grid layout = new() { Name = "OnboardingLayout", Margin = new Thickness(14) };
        layout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        StackPanel body = new();

        _heading = new TextBlock
        {
            Name = "OnboardingHeadingText",
            FontSize = 17,
            FontWeight = FontWeights.SemiBold,
            Foreground = new SolidColorBrush(Color.FromRgb(0x0F, 0x17, 0x2A)),
            TextWrapping = TextWrapping.Wrap
        };
        body.Children.Add(_heading);

        _privacySummary = new TextBlock
        {
            Name = "OnboardingPrivacySummaryText",
            Foreground = new SolidColorBrush(Color.FromRgb(0x33, 0x41, 0x55)),
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 6, 0, 10)
        };
        body.Children.Add(_privacySummary);

        _autoModeLabel = new TextBlock
        {
            FontWeight = FontWeights.SemiBold,
            Foreground = new SolidColorBrush(Color.FromRgb(0x0F, 0x17, 0x2A)),
            TextWrapping = TextWrapping.Wrap
        };
        _autoModeHint = new TextBlock
        {
            Foreground = new SolidColorBrush(Color.FromRgb(0x64, 0x74, 0x8B)),
            FontSize = 11.5,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 2, 0, 0)
        };
        StackPanel autoContent = new();
        autoContent.Children.Add(_autoModeLabel);
        autoContent.Children.Add(_autoModeHint);

        bool startOffline = _baseSettings.UpdateMode == NetworkUpdateMode.OfflineManualOnly;
        _autoModeRadio = new RadioButton
        {
            Name = "AutoUpdateModeRadio",
            GroupName = "OnboardingNetworkMode",
            IsChecked = !startOffline,
            Content = autoContent,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            VerticalContentAlignment = VerticalAlignment.Top,
            Margin = new Thickness(0, 2, 0, 0)
        };
        body.Children.Add(_autoModeRadio);

        _offlineModeLabel = new TextBlock
        {
            FontWeight = FontWeights.SemiBold,
            Foreground = new SolidColorBrush(Color.FromRgb(0x0F, 0x17, 0x2A)),
            TextWrapping = TextWrapping.Wrap
        };
        _offlineModeHint = new TextBlock
        {
            Foreground = new SolidColorBrush(Color.FromRgb(0x64, 0x74, 0x8B)),
            FontSize = 11.5,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 2, 0, 0)
        };
        StackPanel offlineContent = new();
        offlineContent.Children.Add(_offlineModeLabel);
        offlineContent.Children.Add(_offlineModeHint);

        _offlineModeRadio = new RadioButton
        {
            Name = "OfflineModeRadio",
            GroupName = "OnboardingNetworkMode",
            IsChecked = startOffline,
            Content = offlineContent,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            VerticalContentAlignment = VerticalAlignment.Top,
            Margin = new Thickness(0, 8, 0, 0)
        };
        body.Children.Add(_offlineModeRadio);

        Border divider = new()
        {
            Height = 1,
            Background = new SolidColorBrush(Color.FromRgb(0xE2, 0xE8, 0xF0)),
            Margin = new Thickness(0, 10, 0, 10)
        };
        body.Children.Add(divider);

        _optInLabel = new TextBlock
        {
            FontWeight = FontWeights.SemiBold,
            Foreground = new SolidColorBrush(Color.FromRgb(0x0F, 0x17, 0x2A)),
            TextWrapping = TextWrapping.Wrap
        };
        _optInHint = new TextBlock
        {
            Foreground = new SolidColorBrush(Color.FromRgb(0x64, 0x74, 0x8B)),
            FontSize = 11.5,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 2, 0, 0)
        };
        StackPanel optInContent = new();
        optInContent.Children.Add(_optInLabel);
        optInContent.Children.Add(_optInHint);

        // 匿名脉冲严格默认不勾选，仅当历史已明确完成引导并自愿启用时回显勾选态。
        _optInCheckBox = new CheckBox
        {
            Name = "OptInPulseCheckBox",
            IsChecked = _baseSettings.OnboardingCompleted && _baseSettings.OptInAnonymousPulse && !startOffline,
            Content = optInContent,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            VerticalContentAlignment = VerticalAlignment.Top
        };
        body.Children.Add(_optInCheckBox);

        Border card = new()
        {
            Background = Brushes.White,
            BorderBrush = new SolidColorBrush(Color.FromRgb(0xE2, 0xE8, 0xF0)),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(16, 14, 16, 14),
            Child = body
        };

        ScrollViewer scroll = new()
        {
            Name = "OnboardingScroll",
            Content = card,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
        };
        Grid.SetRow(scroll, 0);
        layout.Children.Add(scroll);

        Grid actions = new() { Name = "OnboardingActionsBar", Margin = new Thickness(0, 10, 0, 0) };
        _confirmButton = new Button
        {
            Name = "ConfirmOnboardingButton",
            IsDefault = true,
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0)
        };
        if (TryFindResource("PrimaryButton") is Style primaryStyle)
        {
            _confirmButton.Style = primaryStyle;
        }
        _confirmButton.Click += (_, _) => ConfirmSelection();
        actions.Children.Add(_confirmButton);

        Grid.SetRow(actions, 1);
        layout.Children.Add(actions);
        Content = layout;

        foreach (FrameworkElement named in new FrameworkElement[]
        {
            layout, scroll, _heading, _privacySummary, _autoModeRadio, _offlineModeRadio,
            _optInCheckBox, actions, _confirmButton
        })
        {
            RegisterName(named.Name, named);
        }

        _autoModeRadio.Checked += (_, _) => UpdateOptInAvailability();
        _offlineModeRadio.Checked += (_, _) => UpdateOptInAvailability();

        RefreshLocalizedTexts();
        UpdateOptInAvailability();
        DialogLayout.ConstrainToWorkArea(this);

        Localizer.Instance.LanguageChanged += OnLanguageChanged;
        Closed += (_, _) => Localizer.Instance.LanguageChanged -= OnLanguageChanged;
    }

    /// <summary>按当前 UI 选择生成已完成引导的网络设置，并安全关闭模态对话框。</summary>
    internal NetworkSettings ConfirmSelection()
    {
        NetworkUpdateMode mode = _offlineModeRadio.IsChecked == true
            ? NetworkUpdateMode.OfflineManualOnly
            : NetworkUpdateMode.AutoRulesAndNotifyApp;
        bool optIn = mode == NetworkUpdateMode.AutoRulesAndNotifyApp && _optInCheckBox.IsChecked == true;

        NetworkSettings result = _baseSettings with
        {
            OnboardingCompleted = true,
            UpdateMode = mode,
            OptInAnonymousPulse = optIn
        };
        ResultSettings = result;

        try
        {
            DialogResult = true;
        }
        catch (InvalidOperationException)
        {
            // 在布局测试夹具等非 ShowDialog() 模态上下文中仅更新 ResultSettings。
        }

        return result;
    }

    /// <summary>按当前语言即时刷新引导窗口的全部文本与无障碍名称。</summary>
    internal void RefreshLocalizedTexts()
    {
        Title = DisplayText.Get("V050.Ui.Onboarding.WindowTitle");
        _heading.Text = DisplayText.Get("V050.Ui.Onboarding.Heading");
        _privacySummary.Text = DisplayText.Get("V050.Ui.Onboarding.PrivacySummary");

        string autoLabel = DisplayText.Get("V050.Ui.Onboarding.AutoModeLabel");
        _autoModeLabel.Text = autoLabel;
        _autoModeHint.Text = DisplayText.Get("V050.Ui.Onboarding.AutoModeHint");
        AutomationProperties.SetName(_autoModeRadio, autoLabel);

        string offlineLabel = DisplayText.Get("V050.Ui.Onboarding.OfflineModeLabel");
        _offlineModeLabel.Text = offlineLabel;
        _offlineModeHint.Text = DisplayText.Get("V050.Ui.Onboarding.OfflineModeHint");
        AutomationProperties.SetName(_offlineModeRadio, offlineLabel);

        string optInLabel = DisplayText.Get("V050.Ui.Onboarding.OptInLabel");
        _optInLabel.Text = optInLabel;
        _optInHint.Text = DisplayText.Get("V050.Ui.Onboarding.OptInHint");
        AutomationProperties.SetName(_optInCheckBox, optInLabel);

        string confirmText = DisplayText.Get("V050.Ui.Onboarding.ConfirmButton");
        _confirmButton.Content = confirmText;
        AutomationProperties.SetName(_confirmButton, confirmText);
    }

    private void UpdateOptInAvailability()
    {
        bool autoMode = _offlineModeRadio.IsChecked != true;
        _optInCheckBox.IsEnabled = autoMode;
        if (!autoMode)
        {
            _optInCheckBox.IsChecked = false;
        }
    }

    private void OnLanguageChanged(object? sender, EventArgs e) => RefreshLocalizedTexts();
}
