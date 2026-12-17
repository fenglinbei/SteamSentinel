using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;
using SteamSentinel.App.Services;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Rules;

namespace SteamSentinel.App.Localization;

public sealed class LanguageSettingsView : UserControl
{
    private const double TwoColumnBreakpointWidth = 680;

    private static readonly Brush NeutralStatusBrush = FreezeBrush(0x47, 0x55, 0x69);
    private static readonly Brush ErrorStatusBrush = FreezeBrush(0xB4, 0x23, 0x18);
    private static readonly Brush SuccessStatusBrush = FreezeBrush(0x04, 0x78, 0x57);

    private readonly string _settingsPath;
    private readonly ScrollViewer _scrollViewer;
    private readonly Grid _cardsGrid;
    private readonly Border _languageCard;
    private readonly Border _networkCard;
    private readonly Border _guardCard;

    // 语言设置控件（完整保留既有控件 Name 与交互契约）
    private readonly TextBlock _title;
    private readonly TextBlock _current;
    private readonly TextBlock _startupHelp;
    private readonly TextBlock _label;
    private readonly TextBlock _automaticHelp;
    private readonly ComboBox _choice;
    private readonly Button _save;
    private readonly TextBlock _status;
    private LanguageSettingsError _lastReadError;
    private bool _hasSavedStatus;

    // 规则库与联网隐私设置控件
    private readonly TextBlock _networkTitle;
    private readonly TextBlock _ruleStatusText;
    private readonly Border _ruleNoticeBanner;
    private readonly TextBlock _ruleNoticeText;
    private readonly TextBlock _networkModeLabel;
    private readonly RadioButton _autoModeRadio;
    private readonly RadioButton _offlineModeRadio;
    private readonly CheckBox _optInPulseCheckBox;
    private readonly TextBlock _optInOfflineNoteText;
    private readonly Button _saveNetworkButton;
    private readonly Button _checkUpdatesButton;
    private readonly Button _importRulesButton;
    private readonly TextBlock _networkStatusText;

    // 主动守护与右键预检设置控件
    private readonly TextBlock _guardTitle;
    private readonly TextBlock _guardZeroDriverNote;
    private readonly CheckBox _guardEnabledCheckBox;
    private readonly CheckBox _autoStartTrayCheckBox;
    private readonly CheckBox _minimizeToTrayCheckBox;
    private readonly CheckBox _watchSteamChokepointsCheckBox;
    private readonly CheckBox _watchWorkshopDownloadsCheckBox;
    private readonly CheckBox _contextMenuEnabledCheckBox;
    private readonly Button _saveGuardButton;
    private readonly TextBlock _guardStatusText;

    private string _networkSettingsPath = NetworkSettingsStore.DefaultPath;
    private OnlineUpdateService? _onlineUpdateService;
    private Func<ActiveRuleSnapshot> _loadActiveRules = () => RulePackageManager.LoadActive();
    private Func<string, ActiveRuleSnapshot> _importRulePackage = path => RulePackageManager.Import(path);
    private Func<string?>? _pickRulePackageFile;
    private Action<ActiveRuleSnapshot>? _onRulesChanged;
    private Action<UpdateCheckResult>? _onUpdateChecked;
    private Action<NetworkSettings>? _onNetworkSettingsSaved;

    private NetworkSettings _loadedNetworkSettings = new();
    private NetworkSettingsError _lastNetworkReadError;
    private ActiveRuleSnapshot _activeRulesSnapshot;
    private NetworkStatusKind _networkStatusKind;
    private string? _networkStatusErrorText;
    private UpdateCheckResult? _lastUpdateResult;
    private string? _previousRuleVersionBeforeUpdate;
    private (string Version, int HashCount)? _lastImportedSummary;
    private bool _checkingUpdates;

    private string _guardSettingsPath = GuardSettingsStore.DefaultPath;
    private ShellIntegrationService? _shellIntegrationService;
    private Action<GuardSettings>? _onGuardSettingsSaved;
    private bool _syncShellStateOnLoad;
    private GuardSettings _loadedGuardSettings = new();
    private GuardSettingsError _lastGuardReadError;
    private GuardStatusKind _guardStatusKind;
    private string? _guardStatusErrorText;

    private enum GuardStatusKind
    {
        None,
        ReadError,
        Saved,
        SaveFailed
    }

    private enum NetworkStatusKind
    {
        None,
        ReadError,
        Saved,
        SaveFailed,
        CheckingUpdates,
        UpdateResult,
        CheckFailed,
        ImportSuccess,
        ImportFailed
    }

    public LanguageSettingsView() : this(LanguageSettings.DefaultPath) { }

    internal LanguageSettingsView(string settingsPath)
    {
        _settingsPath = settingsPath;
        LanguageSettingsRead saved = LanguageSettings.Read(settingsPath);
        _lastReadError = saved.Error;

        Background = new SolidColorBrush(Color.FromRgb(0xF4, 0xF6, 0xF9));

        // 1. 左侧/上方：界面语言设置卡片
        StackPanel languageBody = new();
        _title = new TextBlock
        {
            Text = DisplayText.Get("Ui.Language.Title"),
            FontSize = 17,
            FontWeight = FontWeights.SemiBold,
            Foreground = new SolidColorBrush(Color.FromRgb(0x0F, 0x17, 0x2A)),
            TextWrapping = TextWrapping.Wrap
        };
        languageBody.Children.Add(_title);

        _current = Paragraph(DisplayText.Format("Ui.Language.Current", LanguageSettings.CultureLabel(DisplayText.Culture)));
        _current.Foreground = new SolidColorBrush(Color.FromRgb(0x33, 0x41, 0x55));
        languageBody.Children.Add(_current);

        _startupHelp = Paragraph(DisplayText.Get("Ui.Language.StartupHelp"));
        _startupHelp.Foreground = new SolidColorBrush(Color.FromRgb(0x64, 0x74, 0x8B));
        languageBody.Children.Add(_startupHelp);

        _label = Paragraph(DisplayText.Get("Ui.Language.NextStartup"));
        _label.FontWeight = FontWeights.SemiBold;
        _label.Foreground = new SolidColorBrush(Color.FromRgb(0x0F, 0x17, 0x2A));
        _label.Margin = new Thickness(0, 10, 0, 4);
        languageBody.Children.Add(_label);

        _choice = new ComboBox
        {
            Name = "LanguagePreferenceComboBox",
            ItemsSource = LanguageSettings.Options(),
            DisplayMemberPath = nameof(LanguageOption.Label),
            SelectedValuePath = nameof(LanguageOption.Value),
            SelectedValue = saved.Preference,
            MinWidth = 240,
            HorizontalAlignment = HorizontalAlignment.Left,
            Padding = new Thickness(6)
        };
        AutomationProperties.SetName(_choice, DisplayText.Get("Ui.Language.NextStartup"));
        languageBody.Children.Add(_choice);

        _automaticHelp = Paragraph(DisplayText.Get("Ui.Language.AutomaticHelp"));
        _automaticHelp.Foreground = new SolidColorBrush(Color.FromRgb(0x64, 0x74, 0x8B));
        _automaticHelp.FontSize = 11.5;
        languageBody.Children.Add(_automaticHelp);

        _save = new Button
        {
            Name = "SaveLanguageButton",
            Content = DisplayText.Get("Ui.Language.Save"),
            HorizontalAlignment = HorizontalAlignment.Left,
            Margin = new Thickness(0, 10, 0, 0)
        };
        if (TryFindResource("PrimaryButton") is Style primaryStyle)
        {
            _save.Style = primaryStyle;
        }
        _save.Click += (_, _) => SavePreference();
        languageBody.Children.Add(_save);

        _status = Paragraph(LanguageSettings.ErrorText(saved.Error));
        _status.Name = "LanguageSaveStatus";
        _status.Foreground = saved.Error == LanguageSettingsError.None
            ? NeutralStatusBrush
            : ErrorStatusBrush;
        AutomationProperties.SetLiveSetting(_status, AutomationLiveSetting.Polite);
        languageBody.Children.Add(_status);

        _languageCard = new Border
        {
            Name = "LanguageSettingsCard",
            Background = Brushes.White,
            BorderBrush = new SolidColorBrush(Color.FromRgb(0xE2, 0xE8, 0xF0)),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(14),
            VerticalAlignment = VerticalAlignment.Top,
            Child = languageBody
        };

        // 2. 右侧/下方：规则库与联网隐私设置卡片
        StackPanel networkBody = new();
        _networkTitle = new TextBlock
        {
            Name = "NetworkSettingsTitleText",
            FontSize = 17,
            FontWeight = FontWeights.SemiBold,
            Foreground = new SolidColorBrush(Color.FromRgb(0x0F, 0x17, 0x2A)),
            TextWrapping = TextWrapping.Wrap
        };
        networkBody.Children.Add(_networkTitle);

        _ruleStatusText = new TextBlock
        {
            Name = "RuleVersionStatusText",
            Foreground = new SolidColorBrush(Color.FromRgb(0x33, 0x41, 0x55)),
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 6, 0, 0)
        };
        networkBody.Children.Add(_ruleStatusText);

        _ruleNoticeText = new TextBlock
        {
            Name = "RuleDowngradeWarningText",
            Foreground = new SolidColorBrush(Color.FromRgb(0x92, 0x40, 0x0E)),
            FontSize = 11.5,
            TextWrapping = TextWrapping.Wrap
        };
        _ruleNoticeBanner = new Border
        {
            Name = "RuleDowngradeWarningBanner",
            Visibility = Visibility.Collapsed,
            Background = new SolidColorBrush(Color.FromRgb(0xFF, 0xFB, 0xEB)),
            BorderBrush = new SolidColorBrush(Color.FromRgb(0xFD, 0xE6, 0x8A)),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(8, 5, 8, 5),
            Margin = new Thickness(0, 6, 0, 0),
            Child = _ruleNoticeText
        };
        networkBody.Children.Add(_ruleNoticeBanner);

        _networkModeLabel = new TextBlock
        {
            Name = "NetworkModeLabelText",
            FontWeight = FontWeights.SemiBold,
            Foreground = new SolidColorBrush(Color.FromRgb(0x0F, 0x17, 0x2A)),
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 8, 0, 4)
        };
        networkBody.Children.Add(_networkModeLabel);

        _autoModeRadio = new RadioButton
        {
            Name = "NetworkAutoModeRadio",
            GroupName = "SettingsNetworkUpdateMode",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            Margin = new Thickness(0, 0, 0, 4)
        };
        _offlineModeRadio = new RadioButton
        {
            Name = "NetworkOfflineModeRadio",
            GroupName = "SettingsNetworkUpdateMode",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            Margin = new Thickness(0, 0, 0, 6)
        };
        _autoModeRadio.Checked += (_, _) => UpdateOptInControlsAvailability();
        _offlineModeRadio.Checked += (_, _) => UpdateOptInControlsAvailability();
        networkBody.Children.Add(_autoModeRadio);
        networkBody.Children.Add(_offlineModeRadio);

        _optInPulseCheckBox = new CheckBox
        {
            Name = "OptInPulseCheckBox",
            IsChecked = false,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            Margin = new Thickness(0, 0, 0, 2)
        };
        networkBody.Children.Add(_optInPulseCheckBox);

        _optInOfflineNoteText = new TextBlock
        {
            Name = "OptInOfflineNoteText",
            Visibility = Visibility.Collapsed,
            Foreground = new SolidColorBrush(Color.FromRgb(0x64, 0x74, 0x8B)),
            FontSize = 11.5,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(20, 0, 0, 4)
        };
        networkBody.Children.Add(_optInOfflineNoteText);

        WrapPanel networkActions = new() { Margin = new Thickness(0, 8, 0, 0) };
        _saveNetworkButton = new Button
        {
            Name = "SaveNetworkSettingsButton",
            Margin = new Thickness(0, 0, 6, 4)
        };
        if (TryFindResource("PrimaryButton") is Style netPrimaryStyle)
        {
            _saveNetworkButton.Style = netPrimaryStyle;
        }
        _saveNetworkButton.Click += (_, _) => SaveNetworkSettings();
        networkActions.Children.Add(_saveNetworkButton);

        _checkUpdatesButton = new Button
        {
            Name = "CheckUpdatesNowButton",
            Margin = new Thickness(0, 0, 6, 4)
        };
        _checkUpdatesButton.Click += async (_, _) => await CheckUpdatesNowAsync();
        networkActions.Children.Add(_checkUpdatesButton);

        _importRulesButton = new Button
        {
            Name = "ImportRulesPackageButton",
            Margin = new Thickness(0, 0, 0, 4)
        };
        _importRulesButton.Click += (_, _) => ImportLocalRulePackage();
        networkActions.Children.Add(_importRulesButton);
        networkBody.Children.Add(networkActions);

        _networkStatusText = new TextBlock
        {
            Name = "NetworkActionStatusText",
            Visibility = Visibility.Collapsed,
            Foreground = NeutralStatusBrush,
            FontSize = 11.5,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 6, 0, 0)
        };
        AutomationProperties.SetLiveSetting(_networkStatusText, AutomationLiveSetting.Polite);
        networkBody.Children.Add(_networkStatusText);

        _networkCard = new Border
        {
            Name = "NetworkSettingsCard",
            Background = Brushes.White,
            BorderBrush = new SolidColorBrush(Color.FromRgb(0xE2, 0xE8, 0xF0)),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(14),
            VerticalAlignment = VerticalAlignment.Top,
            Child = networkBody
        };

        // 3. 下方全宽：主动守护与右键预检设置卡片
        StackPanel guardBody = new();
        _guardTitle = new TextBlock
        {
            Name = "GuardSettingsTitleText",
            FontSize = 17,
            FontWeight = FontWeights.SemiBold,
            Foreground = new SolidColorBrush(Color.FromRgb(0x0F, 0x17, 0x2A)),
            TextWrapping = TextWrapping.Wrap
        };
        guardBody.Children.Add(_guardTitle);

        _guardZeroDriverNote = new TextBlock
        {
            Name = "GuardZeroDriverNoteText",
            Foreground = new SolidColorBrush(Color.FromRgb(0x64, 0x74, 0x8B)),
            FontSize = 11.5,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 4, 0, 8)
        };
        guardBody.Children.Add(_guardZeroDriverNote);

        _guardEnabledCheckBox = CreateGuardCheckBox("GuardEnabledCheckBox");
        _autoStartTrayCheckBox = CreateGuardCheckBox("AutoStartTrayCheckBox");
        _minimizeToTrayCheckBox = CreateGuardCheckBox("MinimizeToTrayCheckBox");
        _watchSteamChokepointsCheckBox = CreateGuardCheckBox("WatchSteamChokepointsCheckBox");
        _watchWorkshopDownloadsCheckBox = CreateGuardCheckBox("WatchWorkshopDownloadsCheckBox");
        _contextMenuEnabledCheckBox = CreateGuardCheckBox("ContextMenuEnabledCheckBox");

        foreach (CheckBox guardCheck in new[]
        {
            _guardEnabledCheckBox,
            _autoStartTrayCheckBox,
            _minimizeToTrayCheckBox,
            _watchSteamChokepointsCheckBox,
            _watchWorkshopDownloadsCheckBox,
            _contextMenuEnabledCheckBox
        })
        {
            guardBody.Children.Add(guardCheck);
        }

        WrapPanel guardActions = new() { Margin = new Thickness(0, 8, 0, 0) };
        _saveGuardButton = new Button
        {
            Name = "SaveGuardSettingsButton",
            Margin = new Thickness(0, 0, 6, 4)
        };
        if (TryFindResource("PrimaryButton") is Style guardPrimaryStyle)
        {
            _saveGuardButton.Style = guardPrimaryStyle;
        }
        _saveGuardButton.Click += (_, _) => SaveGuardSettings();
        guardActions.Children.Add(_saveGuardButton);
        guardBody.Children.Add(guardActions);

        _guardStatusText = new TextBlock
        {
            Name = "GuardSettingsStatusText",
            Visibility = Visibility.Collapsed,
            Foreground = NeutralStatusBrush,
            FontSize = 11.5,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 6, 0, 0)
        };
        AutomationProperties.SetLiveSetting(_guardStatusText, AutomationLiveSetting.Polite);
        guardBody.Children.Add(_guardStatusText);

        _guardCard = new Border
        {
            Name = "GuardSettingsCard",
            Background = Brushes.White,
            BorderBrush = new SolidColorBrush(Color.FromRgb(0xE2, 0xE8, 0xF0)),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(14),
            VerticalAlignment = VerticalAlignment.Top,
            Child = guardBody
        };

        _cardsGrid = new Grid
        {
            Name = "SettingsCardsGrid",
            Margin = new Thickness(10)
        };
        _cardsGrid.Children.Add(_languageCard);
        _cardsGrid.Children.Add(_networkCard);
        _cardsGrid.Children.Add(_guardCard);

        _scrollViewer = new ScrollViewer
        {
            Content = _cardsGrid,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
        };
        Content = _scrollViewer;

        SizeChanged += (_, e) => ApplyResponsiveCardsLayout(e.NewSize.Width);

        _activeRulesSnapshot = _loadActiveRules();
        ReloadNetworkAndRuleState();
        ReloadGuardSettingsState();
        ApplyResponsiveCardsLayout(double.IsNaN(ActualWidth) || ActualWidth <= 0 ? 784 : ActualWidth);

        WeakEventManager<Localizer, EventArgs>.AddHandler(Localizer.Instance, nameof(Localizer.LanguageChanged), OnLanguageChanged);
        Loaded += (_, _) => RefreshLocalizedTexts();
    }

    /// <summary>注入隔离的网络配置路径、在线更新服务或本地规则存储委托（供主窗口同步与自动化测试使用）。</summary>
    internal void ConfigureNetworkAndRuleServices(
        string? networkSettingsPath = null,
        OnlineUpdateService? onlineUpdateService = null,
        Func<ActiveRuleSnapshot>? loadActiveRules = null,
        Func<string, ActiveRuleSnapshot>? importRulePackage = null,
        Func<string?>? pickRulePackageFile = null,
        Action<ActiveRuleSnapshot>? onRulesChanged = null,
        Action<UpdateCheckResult>? onUpdateChecked = null,
        Action<NetworkSettings>? onNetworkSettingsSaved = null)
    {
        if (!string.IsNullOrWhiteSpace(networkSettingsPath))
        {
            _networkSettingsPath = networkSettingsPath;
        }
        if (onlineUpdateService is not null)
        {
            _onlineUpdateService = onlineUpdateService;
        }
        if (loadActiveRules is not null)
        {
            _loadActiveRules = loadActiveRules;
        }
        if (importRulePackage is not null)
        {
            _importRulePackage = importRulePackage;
        }
        if (pickRulePackageFile is not null)
        {
            _pickRulePackageFile = pickRulePackageFile;
        }
        if (onRulesChanged is not null)
        {
            _onRulesChanged = onRulesChanged;
        }
        if (onUpdateChecked is not null)
        {
            _onUpdateChecked = onUpdateChecked;
        }
        if (onNetworkSettingsSaved is not null)
        {
            _onNetworkSettingsSaved = onNetworkSettingsSaved;
        }

        ReloadNetworkAndRuleState();
    }

    /// <summary>从存储与规则目录只读刷新当前联网设置与生效规则版本快照。</summary>
    internal void ReloadNetworkAndRuleState()
    {
        NetworkSettingsRead read = NetworkSettingsStore.Read(_networkSettingsPath);
        _loadedNetworkSettings = read.Settings;
        _lastNetworkReadError = read.Error;

        if (_lastNetworkReadError != NetworkSettingsError.None)
        {
            _networkStatusKind = NetworkStatusKind.ReadError;
        }
        else if (_networkStatusKind == NetworkStatusKind.ReadError)
        {
            _networkStatusKind = NetworkStatusKind.None;
        }

        bool offline = _loadedNetworkSettings.UpdateMode == NetworkUpdateMode.OfflineManualOnly;
        _autoModeRadio.IsChecked = !offline;
        _offlineModeRadio.IsChecked = offline;
        _optInPulseCheckBox.IsChecked = !offline && _loadedNetworkSettings.OptInAnonymousPulse;
        UpdateOptInControlsAvailability();

        _activeRulesSnapshot = _loadActiveRules();
        RefreshLocalizedTexts();
    }

    internal void DetachForTesting()
    {
        WeakEventManager<Localizer, EventArgs>.RemoveHandler(Localizer.Instance, nameof(Localizer.LanguageChanged), OnLanguageChanged);
        _loadActiveRules = static () => RulePackageManager.LoadActive();
        _importRulePackage = static path => RulePackageManager.Import(path);
        _pickRulePackageFile = null;
        _onlineUpdateService = null;
        _onRulesChanged = null;
        _onUpdateChecked = null;
        _onNetworkSettingsSaved = null;
        _shellIntegrationService = null;
        _onGuardSettingsSaved = null;
        _syncShellStateOnLoad = false;
    }

    /// <summary>注入隔离的守护配置文件路径、外壳注册表集成服务及保存回调（供主窗口与测试使用）。</summary>
    internal void ConfigureGuardServices(
        string? guardSettingsPath = null,
        ShellIntegrationService? shellIntegrationService = null,
        Action<GuardSettings>? onGuardSettingsSaved = null,
        bool? syncShellStateOnLoad = null)
    {
        if (!string.IsNullOrWhiteSpace(guardSettingsPath))
        {
            _guardSettingsPath = guardSettingsPath;
        }

        if (shellIntegrationService is not null)
        {
            _shellIntegrationService = shellIntegrationService;
        }

        if (onGuardSettingsSaved is not null)
        {
            _onGuardSettingsSaved = onGuardSettingsSaved;
        }

        if (syncShellStateOnLoad.HasValue)
        {
            _syncShellStateOnLoad = syncShellStateOnLoad.Value;
        }
        else if (shellIntegrationService is not null)
        {
            _syncShellStateOnLoad = true;
        }

        ReloadGuardSettingsState();
    }

    /// <summary>从本地配置文件及可选外置外壳状态只读刷新主动守护卡片复选框状态。</summary>
    internal void ReloadGuardSettingsState()
    {
        GuardSettingsRead read = GuardSettingsStore.Read(_guardSettingsPath);
        GuardSettings effective = read.Settings;
        _lastGuardReadError = read.Error;

        if (_lastGuardReadError != GuardSettingsError.None)
        {
            _guardStatusKind = GuardStatusKind.ReadError;
        }
        else if (_guardStatusKind == GuardStatusKind.ReadError)
        {
            _guardStatusKind = GuardStatusKind.None;
        }

        if (_syncShellStateOnLoad && _shellIntegrationService is not null)
        {
            ShellIntegrationState shellState = _shellIntegrationService.ReadState();
            if (!File.Exists(_guardSettingsPath))
            {
                effective = effective with
                {
                    AutoStartTray = shellState.AutoStartEnabled,
                    ContextMenuEnabled = shellState.ContextMenuEnabled
                };
            }
            else
            {
                effective = effective with
                {
                    AutoStartTray = effective.AutoStartTray || shellState.AutoStartEnabled,
                    ContextMenuEnabled = effective.ContextMenuEnabled || shellState.ContextMenuEnabled
                };
            }
        }

        _loadedGuardSettings = effective;
        _guardEnabledCheckBox.IsChecked = effective.GuardEnabled;
        _autoStartTrayCheckBox.IsChecked = effective.AutoStartTray;
        _minimizeToTrayCheckBox.IsChecked = effective.MinimizeToTrayOnClose;
        _watchSteamChokepointsCheckBox.IsChecked = effective.WatchSteamChokepoints;
        _watchWorkshopDownloadsCheckBox.IsChecked = effective.WatchWorkshopDownloads;
        _contextMenuEnabledCheckBox.IsChecked = effective.ContextMenuEnabled;

        RefreshLocalizedTexts();
    }

    private void OnLanguageChanged(object? sender, EventArgs e) => RefreshLocalizedTexts();

    /// <summary>按当前界面语言即时刷新语言设置与规则库/联网隐私设置卡片的全部文案与选项。</summary>
    internal void RefreshLocalizedTexts()
    {
        // 语言设置卡片
        _title.Text = DisplayText.Get("Ui.Language.Title");
        _current.Text = DisplayText.Format("Ui.Language.Current", LanguageSettings.CultureLabel(DisplayText.Culture));
        _startupHelp.Text = DisplayText.Get("Ui.Language.StartupHelp");
        _label.Text = DisplayText.Get("Ui.Language.NextStartup");
        _automaticHelp.Text = DisplayText.Get("Ui.Language.AutomaticHelp");
        _save.Content = DisplayText.Get("Ui.Language.Save");
        AutomationProperties.SetName(_choice, DisplayText.Get("Ui.Language.NextStartup"));
        object? selectedValue = _choice.SelectedValue;
        _choice.ItemsSource = LanguageSettings.Options();
        _choice.SelectedValue = selectedValue ?? LanguagePreference.Automatic;
        if (_hasSavedStatus)
        {
            _status.Foreground = NeutralStatusBrush;
            _status.Text = DisplayText.Get("Ui.Language.Saved");
        }
        else if (_lastReadError != LanguageSettingsError.None)
        {
            _status.Text = LanguageSettings.ErrorText(_lastReadError);
        }

        // 规则库与联网隐私卡片（同时重新评估当前语言下的降级/回退提示）
        _activeRulesSnapshot = _loadActiveRules();
        _networkTitle.Text = DisplayText.Get("V050.Ui.NetworkSettings.Title");

        string sourceLabel = _activeRulesSnapshot.Metadata.Source == RulePackageManager.SourceSignedPackage
            ? DisplayText.Get("V050.Ui.NetworkSettings.SourceSignedPackage")
            : DisplayText.Get("V050.Ui.NetworkSettings.SourceBuiltIn");
        _ruleStatusText.Text = DisplayText.Format(
            "V050.Ui.NetworkSettings.RuleStatus",
            _activeRulesSnapshot.Metadata.Version,
            sourceLabel);

        if (!string.IsNullOrWhiteSpace(_activeRulesSnapshot.Metadata.Notice))
        {
            _ruleNoticeText.Text = _activeRulesSnapshot.Metadata.Notice;
            _ruleNoticeBanner.Visibility = Visibility.Visible;
        }
        else
        {
            _ruleNoticeText.Text = string.Empty;
            _ruleNoticeBanner.Visibility = Visibility.Collapsed;
        }

        _networkModeLabel.Text = DisplayText.Get("V050.Ui.NetworkSettings.ModeLabel");

        string autoLabel = DisplayText.Get("V050.Ui.NetworkSettings.AutoMode");
        _autoModeRadio.Content = new TextBlock { Text = autoLabel, TextWrapping = TextWrapping.Wrap };
        AutomationProperties.SetName(_autoModeRadio, autoLabel);

        string offlineLabel = DisplayText.Get("V050.Ui.NetworkSettings.OfflineMode");
        _offlineModeRadio.Content = new TextBlock { Text = offlineLabel, TextWrapping = TextWrapping.Wrap };
        AutomationProperties.SetName(_offlineModeRadio, offlineLabel);

        string optInLabel = DisplayText.Get("V050.Ui.NetworkSettings.OptInPulse");
        _optInPulseCheckBox.Content = new TextBlock { Text = optInLabel, TextWrapping = TextWrapping.Wrap };
        AutomationProperties.SetName(_optInPulseCheckBox, optInLabel);
        _optInOfflineNoteText.Text = DisplayText.Get("V050.Ui.NetworkSettings.OptInOfflineNote");

        string saveNetText = DisplayText.Get("V050.Ui.NetworkSettings.SaveButton");
        _saveNetworkButton.Content = saveNetText;
        AutomationProperties.SetName(_saveNetworkButton, saveNetText);

        string checkText = DisplayText.Get("V050.Ui.NetworkSettings.CheckUpdatesButton");
        _checkUpdatesButton.Content = checkText;
        AutomationProperties.SetName(_checkUpdatesButton, checkText);

        string importText = DisplayText.Get("V050.Ui.NetworkSettings.ImportRulesButton");
        _importRulesButton.Content = importText;
        AutomationProperties.SetName(_importRulesButton, importText);

        RefreshNetworkStatusText();

        // 主动守护与右键预检卡片
        _guardTitle.Text = DisplayText.Get("V050.Tray.Settings.Title");
        _guardZeroDriverNote.Text = DisplayText.Get("V050.Tray.Settings.ZeroDriverNote");
        SetCheckBoxLabel(_guardEnabledCheckBox, DisplayText.Get("V050.Tray.Settings.GuardEnabled"));
        SetCheckBoxLabel(_autoStartTrayCheckBox, DisplayText.Get("V050.Tray.Settings.AutoStartTray"));
        SetCheckBoxLabel(_minimizeToTrayCheckBox, DisplayText.Get("V050.Tray.Settings.MinimizeToTray"));
        SetCheckBoxLabel(_watchSteamChokepointsCheckBox, DisplayText.Get("V050.Tray.Settings.WatchSteamChokepoints"));
        SetCheckBoxLabel(_watchWorkshopDownloadsCheckBox, DisplayText.Get("V050.Tray.Settings.WatchWorkshopDownloads"));
        SetCheckBoxLabel(_contextMenuEnabledCheckBox, DisplayText.Get("V050.Tray.Settings.ContextMenuEnabled"));

        string saveGuardText = DisplayText.Get("V050.Tray.Settings.SaveButton");
        _saveGuardButton.Content = saveGuardText;
        AutomationProperties.SetName(_saveGuardButton, saveGuardText);
        RefreshGuardStatusText();
    }

    internal bool SavePreference()
    {
        if (_choice.SelectedValue is not LanguagePreference preference) return false;
        try
        {
            LanguageSettings.Save(_settingsPath, preference);
            _lastReadError = LanguageSettingsError.None;
            _hasSavedStatus = true;
            CultureInfo target = LanguageSettings.Resolve(preference, CultureInfo.CurrentUICulture);
            Localizer.Instance.ApplyLanguage(target);
            if (_loadedGuardSettings.ContextMenuEnabled && _shellIntegrationService is not null)
            {
                try
                {
                    _shellIntegrationService.RefreshContextMenuLabels(target);
                }
                catch
                {
                    // 注册表标签热刷新失败不影响语言偏好保存。
                }
            }
            RefreshLocalizedTexts();
            _status.Foreground = NeutralStatusBrush;
            _status.Text = DisplayText.Get("Ui.Language.Saved");
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            _hasSavedStatus = false;
            _status.Foreground = ErrorStatusBrush;
            _status.Text = DisplayText.Format("Ui.Language.SaveFailed", ex.Message);
            return false;
        }
    }

    /// <summary>校验并原子保存联网模式与 Opt-in 匿名雷达偏好。</summary>
    internal bool SaveNetworkSettings()
    {
        NetworkUpdateMode mode = _offlineModeRadio.IsChecked == true
            ? NetworkUpdateMode.OfflineManualOnly
            : NetworkUpdateMode.AutoRulesAndNotifyApp;
        bool optIn = mode == NetworkUpdateMode.AutoRulesAndNotifyApp && _optInPulseCheckBox.IsChecked == true;

        NetworkSettings updated = _loadedNetworkSettings with
        {
            UpdateMode = mode,
            OptInAnonymousPulse = optIn
        };

        try
        {
            NetworkSettingsStore.Save(updated, _networkSettingsPath);
            _loadedNetworkSettings = updated;
            _lastNetworkReadError = NetworkSettingsError.None;
            _networkStatusKind = NetworkStatusKind.Saved;
            _networkStatusErrorText = null;
            RefreshNetworkStatusText();
            _onNetworkSettingsSaved?.Invoke(updated);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or System.Security.SecurityException)
        {
            _networkStatusKind = NetworkStatusKind.SaveFailed;
            _networkStatusErrorText = MessageExceptions.Display(ex);
            RefreshNetworkStatusText();
            return false;
        }
    }

    /// <summary>显式手动触发远程清单检查与签名规则热更新，并即时刷新界面状态。</summary>
    internal async Task<UpdateCheckResult?> CheckUpdatesNowAsync(CancellationToken cancellationToken = default)
    {
        if (_checkingUpdates)
        {
            return null;
        }

        _checkingUpdates = true;
        SetNetworkButtonsEnabled(false);
        _networkStatusKind = NetworkStatusKind.CheckingUpdates;
        _networkStatusErrorText = null;
        RefreshNetworkStatusText();

        OnlineUpdateService? ownedService = null;
        try
        {
            _previousRuleVersionBeforeUpdate = _activeRulesSnapshot.Metadata.Version;
            OnlineUpdateService service = _onlineUpdateService ?? (ownedService = new OnlineUpdateService());
            NetworkUpdateMode uiMode = _offlineModeRadio.IsChecked == true
                ? NetworkUpdateMode.OfflineManualOnly
                : NetworkUpdateMode.AutoRulesAndNotifyApp;
            NetworkSettings effectiveSettings = _loadedNetworkSettings with
            {
                UpdateMode = uiMode,
                OptInAnonymousPulse = uiMode == NetworkUpdateMode.AutoRulesAndNotifyApp && _optInPulseCheckBox.IsChecked == true
            };

            UpdateCheckResult result = await service.CheckForUpdatesAsync(
                effectiveSettings,
                isManualCheck: true,
                cancellationToken);

            _lastUpdateResult = result;
            if (result.RulesUpdated)
            {
                _loadedNetworkSettings = _loadedNetworkSettings with
                {
                    LastRuleSyncUtc = result.CheckedAtUtc,
                    LastKnownRemoteAppVersion = result.LatestAppVersion ?? _loadedNetworkSettings.LastKnownRemoteAppVersion
                };
            }
            else if (!string.IsNullOrWhiteSpace(result.LatestAppVersion))
            {
                _loadedNetworkSettings = _loadedNetworkSettings with
                {
                    LastKnownRemoteAppVersion = result.LatestAppVersion
                };
            }

            _networkStatusKind = NetworkStatusKind.UpdateResult;
            RefreshLocalizedTexts();

            if (result.RulesUpdated)
            {
                _onRulesChanged?.Invoke(_activeRulesSnapshot);
            }

            _onUpdateChecked?.Invoke(result);
            return result;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppErrorLog.Write("ManualCheckUpdates", ex);
            _networkStatusKind = NetworkStatusKind.CheckFailed;
            _networkStatusErrorText = MessageExceptions.Display(ex);
            RefreshNetworkStatusText();
            return null;
        }
        finally
        {
            ownedService?.Dispose();
            _checkingUpdates = false;
            SetNetworkButtonsEnabled(true);
        }
    }

    /// <summary>选择并导入本地已签名的 .srules 规则包，立即刷新生效规则版本与警告提示。</summary>
    internal bool ImportLocalRulePackage(string? packagePath = null)
    {
        if (_checkingUpdates)
        {
            return false;
        }

        string? selectedPath = packagePath ?? PickRulePackageFile();
        if (string.IsNullOrWhiteSpace(selectedPath))
        {
            return false;
        }

        try
        {
            ActiveRuleSnapshot imported = _importRulePackage(selectedPath);
            _activeRulesSnapshot = imported;
            _lastImportedSummary = (imported.Metadata.Version, imported.Metadata.HashRuleCount);
            _networkStatusKind = NetworkStatusKind.ImportSuccess;
            _networkStatusErrorText = null;
            RefreshLocalizedTexts();
            _onRulesChanged?.Invoke(imported);
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppErrorLog.Write("ImportLocalRulePackage", ex);
            _networkStatusKind = NetworkStatusKind.ImportFailed;
            _networkStatusErrorText = MessageExceptions.Display(ex);
            RefreshNetworkStatusText();
            return false;
        }
    }

    private string? PickRulePackageFile()
    {
        if (_pickRulePackageFile is not null)
        {
            return _pickRulePackageFile();
        }

        OpenFileDialog dialog = new()
        {
            Title = DisplayText.Get("V050.Ui.NetworkSettings.ImportDialogTitle"),
            Filter = DisplayText.Get("V050.Ui.NetworkSettings.ImportDialogFilter"),
            CheckFileExists = true,
            Multiselect = false
        };
        return dialog.ShowDialog() == true ? dialog.FileName : null;
    }

    private void UpdateOptInControlsAvailability()
    {
        bool autoMode = _offlineModeRadio.IsChecked != true;
        _optInPulseCheckBox.IsEnabled = autoMode;
        if (!autoMode)
        {
            _optInPulseCheckBox.IsChecked = false;
        }
        _optInOfflineNoteText.Visibility = autoMode ? Visibility.Collapsed : Visibility.Visible;
    }

    private void SetNetworkButtonsEnabled(bool enabled)
    {
        _saveNetworkButton.IsEnabled = enabled;
        _checkUpdatesButton.IsEnabled = enabled;
        _importRulesButton.IsEnabled = enabled;
    }

    private void RefreshNetworkStatusText()
    {
        switch (_networkStatusKind)
        {
            case NetworkStatusKind.ReadError:
                _networkStatusText.Foreground = ErrorStatusBrush;
                _networkStatusText.Text = DisplayText.Get("V050.Ui.NetworkSettings.ReadError");
                _networkStatusText.Visibility = Visibility.Visible;
                break;

            case NetworkStatusKind.Saved:
                _networkStatusText.Foreground = SuccessStatusBrush;
                _networkStatusText.Text = DisplayText.Get("V050.Ui.NetworkSettings.Saved");
                _networkStatusText.Visibility = Visibility.Visible;
                break;

            case NetworkStatusKind.SaveFailed:
                _networkStatusText.Foreground = ErrorStatusBrush;
                _networkStatusText.Text = DisplayText.Format("V050.Ui.NetworkSettings.SaveFailed", _networkStatusErrorText ?? string.Empty);
                _networkStatusText.Visibility = Visibility.Visible;
                break;

            case NetworkStatusKind.CheckingUpdates:
                _networkStatusText.Foreground = NeutralStatusBrush;
                _networkStatusText.Text = DisplayText.Get("V050.Ui.NetworkSettings.CheckingUpdates");
                _networkStatusText.Visibility = Visibility.Visible;
                break;

            case NetworkStatusKind.UpdateResult when _lastUpdateResult is not null:
                _networkStatusText.Foreground = _lastUpdateResult.RulesUpdated ? SuccessStatusBrush : NeutralStatusBrush;
                _networkStatusText.Text = FormatLocalizedUpdateSummary(_lastUpdateResult, _previousRuleVersionBeforeUpdate);
                _networkStatusText.Visibility = Visibility.Visible;
                break;

            case NetworkStatusKind.CheckFailed:
                _networkStatusText.Foreground = ErrorStatusBrush;
                _networkStatusText.Text = DisplayText.Format("V050.Ui.NetworkSettings.CheckFailed", _networkStatusErrorText ?? string.Empty);
                _networkStatusText.Visibility = Visibility.Visible;
                break;

            case NetworkStatusKind.ImportSuccess when _lastImportedSummary is { } imported:
                _networkStatusText.Foreground = SuccessStatusBrush;
                _networkStatusText.Text = DisplayText.Format(
                    "V050.Ui.NetworkSettings.ImportSuccess",
                    imported.Version,
                    imported.HashCount);
                _networkStatusText.Visibility = Visibility.Visible;
                break;

            case NetworkStatusKind.ImportFailed:
                _networkStatusText.Foreground = ErrorStatusBrush;
                _networkStatusText.Text = DisplayText.Format("V050.Ui.NetworkSettings.ImportFailed", _networkStatusErrorText ?? string.Empty);
                _networkStatusText.Visibility = Visibility.Visible;
                break;

            default:
                _networkStatusText.Text = string.Empty;
                _networkStatusText.Visibility = Visibility.Collapsed;
                break;
        }
    }

    private static string FormatLocalizedUpdateSummary(UpdateCheckResult result, string? previousRuleVersion) => result.Status switch
    {
        UpdateCheckStatus.SkippedOfflineMode => DisplayText.Get("V050.Update.SkippedOffline"),
        UpdateCheckStatus.RulesUpdatedAndAppAvailable => DisplayText.Format(
            "V050.Update.RulesUpdatedAndAppAvailable",
            result.CurrentRuleVersion,
            result.LatestAppVersion ?? string.Empty),
        UpdateCheckStatus.RulesUpdated => DisplayText.Format(
            "V050.Update.RulesUpdated",
            previousRuleVersion ?? result.CurrentRuleVersion,
            result.CurrentRuleVersion),
        UpdateCheckStatus.AppUpdateAvailable => DisplayText.Format(
            "V050.Update.AppAvailable",
            result.LatestAppVersion ?? string.Empty,
            result.CurrentAppVersion),
        _ => DisplayText.Format(
            "V050.Update.UpToDate",
            result.CurrentRuleVersion,
            result.CurrentAppVersion)
    };

    /// <summary>校验、联动应用外壳注册表开关并原子保存主动守护配置。</summary>
    internal bool SaveGuardSettings()
    {
        GuardSettings updated = _loadedGuardSettings with
        {
            GuardEnabled = _guardEnabledCheckBox.IsChecked == true,
            AutoStartTray = _autoStartTrayCheckBox.IsChecked == true,
            MinimizeToTrayOnClose = _minimizeToTrayCheckBox.IsChecked == true,
            WatchSteamChokepoints = _watchSteamChokepointsCheckBox.IsChecked == true,
            WatchWorkshopDownloads = _watchWorkshopDownloadsCheckBox.IsChecked == true,
            ContextMenuEnabled = _contextMenuEnabledCheckBox.IsChecked == true
        };

        try
        {
            ShellIntegrationService? shellService = _shellIntegrationService;
            if (shellService is null && Application.Current is App { IsInteractiveRuntime: true })
            {
                shellService = new ShellIntegrationService();
                _shellIntegrationService = shellService;
            }

            if (shellService is not null)
            {
                shellService.ApplyAutoStart(updated.AutoStartTray);
                shellService.ApplyContextMenu(updated.ContextMenuEnabled);
            }

            GuardSettingsStore.Save(updated, _guardSettingsPath);
            _loadedGuardSettings = updated;
            _lastGuardReadError = GuardSettingsError.None;
            _guardStatusKind = GuardStatusKind.Saved;
            _guardStatusErrorText = null;
            RefreshGuardStatusText();
            _onGuardSettingsSaved?.Invoke(updated);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or InvalidOperationException or System.Security.SecurityException)
        {
            _guardStatusKind = GuardStatusKind.SaveFailed;
            _guardStatusErrorText = MessageExceptions.Display(ex);
            RefreshGuardStatusText();
            return false;
        }
    }

    private void RefreshGuardStatusText()
    {
        switch (_guardStatusKind)
        {
            case GuardStatusKind.ReadError:
                _guardStatusText.Foreground = ErrorStatusBrush;
                _guardStatusText.Text = DisplayText.Get("V050.Tray.Settings.ReadError");
                _guardStatusText.Visibility = Visibility.Visible;
                break;

            case GuardStatusKind.Saved:
                _guardStatusText.Foreground = SuccessStatusBrush;
                _guardStatusText.Text = DisplayText.Get("V050.Tray.Settings.Saved");
                _guardStatusText.Visibility = Visibility.Visible;
                break;

            case GuardStatusKind.SaveFailed:
                _guardStatusText.Foreground = ErrorStatusBrush;
                _guardStatusText.Text = DisplayText.Format("V050.Tray.Settings.SaveFailed", _guardStatusErrorText ?? string.Empty);
                _guardStatusText.Visibility = Visibility.Visible;
                break;

            default:
                _guardStatusText.Text = string.Empty;
                _guardStatusText.Visibility = Visibility.Collapsed;
                break;
        }
    }

    private static CheckBox CreateGuardCheckBox(string name) => new()
    {
        Name = name,
        IsChecked = false,
        HorizontalAlignment = HorizontalAlignment.Stretch,
        HorizontalContentAlignment = HorizontalAlignment.Stretch,
        Margin = new Thickness(0, 0, 0, 5)
    };

    private static void SetCheckBoxLabel(CheckBox checkBox, string label)
    {
        checkBox.Content = new TextBlock { Text = label, TextWrapping = TextWrapping.Wrap };
        AutomationProperties.SetName(checkBox, label);
    }

    private void ApplyResponsiveCardsLayout(double availableWidth)
    {
        bool twoColumns = availableWidth >= TwoColumnBreakpointWidth;

        _cardsGrid.ColumnDefinitions.Clear();
        _cardsGrid.RowDefinitions.Clear();

        if (twoColumns)
        {
            double leftWidth = availableWidth >= 880 ? 340 : 295;
            _cardsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(leftWidth) });
            _cardsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            _cardsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            _cardsGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            _cardsGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            Grid.SetColumn(_languageCard, 0);
            Grid.SetColumnSpan(_languageCard, 1);
            Grid.SetRow(_languageCard, 0);
            _languageCard.MaxWidth = leftWidth;
            _languageCard.HorizontalAlignment = HorizontalAlignment.Stretch;
            _languageCard.Margin = new Thickness(0);

            Grid.SetColumn(_networkCard, 2);
            Grid.SetColumnSpan(_networkCard, 1);
            Grid.SetRow(_networkCard, 0);
            _networkCard.MaxWidth = 580;
            _networkCard.HorizontalAlignment = HorizontalAlignment.Stretch;
            _networkCard.Margin = new Thickness(0);

            Grid.SetColumn(_guardCard, 0);
            Grid.SetColumnSpan(_guardCard, 3);
            Grid.SetRow(_guardCard, 1);
            _guardCard.MaxWidth = 930;
            _guardCard.HorizontalAlignment = HorizontalAlignment.Stretch;
            _guardCard.Margin = new Thickness(0, 10, 0, 0);
        }
        else
        {
            _cardsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            _cardsGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            _cardsGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            _cardsGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            Grid.SetColumn(_languageCard, 0);
            Grid.SetColumnSpan(_languageCard, 1);
            Grid.SetRow(_languageCard, 0);
            _languageCard.MaxWidth = 620;
            _languageCard.HorizontalAlignment = HorizontalAlignment.Left;
            _languageCard.Margin = new Thickness(0, 0, 0, 10);

            Grid.SetColumn(_networkCard, 0);
            Grid.SetColumnSpan(_networkCard, 1);
            Grid.SetRow(_networkCard, 1);
            _networkCard.MaxWidth = 620;
            _networkCard.HorizontalAlignment = HorizontalAlignment.Left;
            _networkCard.Margin = new Thickness(0, 0, 0, 10);

            Grid.SetColumn(_guardCard, 0);
            Grid.SetColumnSpan(_guardCard, 1);
            Grid.SetRow(_guardCard, 2);
            _guardCard.MaxWidth = 620;
            _guardCard.HorizontalAlignment = HorizontalAlignment.Left;
            _guardCard.Margin = new Thickness(0);
        }
    }

    private static TextBlock Paragraph(string text) => new()
    {
        Text = text,
        TextWrapping = TextWrapping.Wrap,
        Margin = new Thickness(0, 8, 0, 0)
    };

    private static Brush FreezeBrush(byte r, byte g, byte b)
    {
        SolidColorBrush brush = new(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }
}
