using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using Microsoft.Win32;
using SteamSentinel.App;
using SteamSentinel.App.Dialogs;
using SteamSentinel.App.Guard;
using SteamSentinel.App.Localization;
using SteamSentinel.App.Services;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Rules;
using SteamSentinel.Core.Scanning;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    /// <summary>
    /// Phase 4 托盘宿主、右下角无抢焦点预警卡、CLI 参数路由、设置页扩展与安装器契约综合自检。
    /// 全程使用独立临时目录、隔离注册表前缀与 enableSystemTray=false 无副作用宿主，严禁触碰宿主机或真实样本。
    /// </summary>
    private static async Task TestV050Phase4UiAndCliAsync(string root)
    {
        AppContext.SetSwitch("Switch.System.Windows.Media.ShouldRenderEvenWhenNoDisplayDevicesAreAvailable", true);
        string workDir = Path.Combine(root, "v050-p4-ui-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(workDir);

        string testRegistryPrefix = $@"Software\SteamSentinelTests\P4Ui-{Guid.NewGuid():N}";
        string junctionTarget = Path.Combine(workDir, "junction-target");
        string junctionLink = Path.Combine(workDir, "junction-link");
        Directory.CreateDirectory(junctionTarget);
        Directory.CreateDirectory(junctionLink);
        V020RecoverySetJunction(junctionLink, junctionTarget);

        try
        {
            await TestCliRoutingAndSingleInstanceForwardingAsync(workDir, junctionLink);
            TestInstallerRegistryAndUninstallContracts();

            await UiFixtureApplication.RunOnStaApplicationAsync(async app =>
            {
                RenderOptions.ProcessRenderMode = RenderMode.SoftwareOnly;
                using IDisposable clearCultureScope = DisplayText.UseApplicationCulture();
                CultureInfo originalCulture = DisplayText.ApplicationCulture;
                DpiScale? originalRequestedDpi = UiLayoutHarness.RequestedDpi;
                try
                {
                    Localizer.Instance.ApplyLanguage(DisplayText.Chinese);

                    TestTraySentinelHostAndNativeAlignment(workDir);
                    TestGuardAlertWindowContractsAndDpiLayouts();
                    TestLanguageSettingsViewGuardCard(workDir, testRegistryPrefix);
                    await TestMainWindowGuardIntegrationAsync(app, workDir, testRegistryPrefix, junctionLink);
                }
                finally
                {
                    UiLayoutHarness.RequestedDpi = originalRequestedDpi;
                    Localizer.Instance.ApplyLanguage(DisplayText.Chinese);
                    if (!Equals(DisplayText.ApplicationCulture, originalCulture))
                    {
                        Localizer.Instance.ApplyLanguage(originalCulture);
                    }
                }
            });
        }
        finally
        {
            try
            {
                using RegistryKey hkcu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
                hkcu.DeleteSubKeyTree(testRegistryPrefix, throwOnMissingSubKey: false);
            }
            catch
            {
            }

            try
            {
                if (Directory.Exists(junctionLink))
                {
                    Directory.Delete(junctionLink, recursive: false);
                }
            }
            catch
            {
            }
        }
    }

    private static async Task TestCliRoutingAndSingleInstanceForwardingAsync(string workDir, string junctionLink)
    {
        string langSettingsPath = Path.Combine(workDir, "cli-ui-lang.json");
        LanguageSettings.Save(langSettingsPath, LanguagePreference.SimplifiedChinese);

        string spacedFolder = Path.Combine(workDir, "Folder With Spaces");
        Directory.CreateDirectory(spacedFolder);
        string spacedTarget = Path.Combine(spacedFolder, "suspect mod.dll");
        await File.WriteAllBytesAsync(spacedTarget, "MZ_CLI_INSPECT_FIXTURE"u8.ToArray());

        // 1. 合法 CLI 参数组合：--tray、--inspect（含空格/引号/=号）、与 --administrator-window + --ui-language 组合
        LanguageStartupState trayOnly = LanguageSettings.ResolveStartup(["--tray"], langSettingsPath, DisplayText.English);
        LanguageStartupState inspectSpaced = LanguageSettings.ResolveStartup(["--inspect", spacedTarget], langSettingsPath, DisplayText.English);
        LanguageStartupState inspectQuoted = LanguageSettings.ResolveStartup(["--inspect", $"\"{spacedTarget}\""], langSettingsPath, DisplayText.English);
        LanguageStartupState inspectEquals = LanguageSettings.ResolveStartup([$"--inspect={spacedTarget}"], langSettingsPath, DisplayText.English);
        LanguageStartupState trayWithAdminLang = LanguageSettings.ResolveStartup(
            ["--tray", ElevationService.WindowArgument, LanguageSettings.LanguageArgument, "en"],
            langSettingsPath,
            DisplayText.Chinese);
        LanguageStartupState inspectWithAdminLang = LanguageSettings.ResolveStartup(
            [ElevationService.WindowArgument, LanguageSettings.LanguageArgument, "zh-Hans", "--inspect", spacedTarget],
            langSettingsPath,
            DisplayText.English);

        Check("V050 CLI 解析豁免 --tray 与含空格引号 --inspect 且兼容管理员语言继承组合",
            trayOnly is { TrayRequested: true, IgnoredArguments: false, InspectTargetPath: null } &&
            inspectSpaced is { TrayRequested: false, IgnoredArguments: false } &&
            string.Equals(inspectSpaced.InspectTargetPath, Path.GetFullPath(spacedTarget), StringComparison.OrdinalIgnoreCase) &&
            string.Equals(inspectQuoted.InspectTargetPath, Path.GetFullPath(spacedTarget), StringComparison.OrdinalIgnoreCase) &&
            string.Equals(inspectEquals.InspectTargetPath, Path.GetFullPath(spacedTarget), StringComparison.OrdinalIgnoreCase) &&
            trayWithAdminLang is { TrayRequested: true, AdministratorWindowRequested: true, InheritedLanguage: true, IgnoredArguments: false } &&
            trayWithAdminLang.Culture.Equals(DisplayText.English) &&
            inspectWithAdminLang is { AdministratorWindowRequested: true, InheritedLanguage: true, IgnoredArguments: false } &&
            inspectWithAdminLang.Culture.Equals(DisplayText.Chinese) &&
            string.Equals(inspectWithAdminLang.InspectTargetPath, Path.GetFullPath(spacedTarget), StringComparison.OrdinalIgnoreCase));

        // 2. 非法与安全拦截：缺失值、UNC 路径、相对路径、内嵌引号、重解析点、--tray/--inspect 冲突、未带管理员标记的 --ui-language
        string junctionTargetFile = Path.Combine(junctionLink, "hijack.dll");
        LanguageStartupState missingVal = LanguageSettings.ResolveStartup(["--inspect"], langSettingsPath, DisplayText.English);
        LanguageStartupState uncInspect = LanguageSettings.ResolveStartup(["--inspect", @"\\evil-server\share\mod.dll"], langSettingsPath, DisplayText.English);
        LanguageStartupState relInspect = LanguageSettings.ResolveStartup(["--inspect", @"relative\mod.dll"], langSettingsPath, DisplayText.English);
        LanguageStartupState quoteInject = LanguageSettings.ResolveStartup(["--inspect", "C:\\safe\" --extra"], langSettingsPath, DisplayText.English);
        LanguageStartupState junctionInspect = LanguageSettings.ResolveStartup(["--inspect", junctionTargetFile], langSettingsPath, DisplayText.English);
        LanguageStartupState conflictTrayInspect = LanguageSettings.ResolveStartup(["--tray", "--inspect", spacedTarget], langSettingsPath, DisplayText.English);
        LanguageStartupState orphanLangWithTray = LanguageSettings.ResolveStartup(["--tray", LanguageSettings.LanguageArgument, "en"], langSettingsPath, DisplayText.English);

        Check("V050 CLI 严格拒绝无效/UNC/相对/重解析点 --inspect 及冲突或未授权参数组合",
            missingVal is { InvalidInspectTarget: true, IgnoredArguments: true, InspectTargetPath: null } &&
            uncInspect is { InvalidInspectTarget: true, IgnoredArguments: true, InspectTargetPath: null } &&
            relInspect is { InvalidInspectTarget: true, IgnoredArguments: true, InspectTargetPath: null } &&
            quoteInject is { InvalidInspectTarget: true, IgnoredArguments: true, InspectTargetPath: null } &&
            junctionInspect is { InvalidInspectTarget: true, IgnoredArguments: true, InspectTargetPath: null } &&
            conflictTrayInspect is { IgnoredArguments: true, TrayRequested: false, InspectTargetPath: null } &&
            orphanLangWithTray is { IgnoredArguments: true, TrayRequested: false, InheritedLanguage: false });

        // 3. StartupProgram 单实例协调与 Show / Inspect IPC 转发
        string mutexName = $"Local\\SteamSentinel.P4CliTest.{Guid.NewGuid():N}";
        string pipeName = $"SteamSentinel.P4CliPipe.{Guid.NewGuid():N}";
        List<SingleInstanceCommand> received = [];
        TaskCompletionSource<bool> twoForwarded = new(TaskCreationOptions.RunContinuationsAsynchronously);

        LanguageStartupState normalLaunch = LanguageSettings.ResolveStartup([], langSettingsPath, DisplayText.English);
        bool primaryAcquired = StartupProgram.TryCoordinateSingleInstance(
            normalLaunch,
            out SingleInstanceIpc? primaryIpc,
            () => new SingleInstanceIpc(mutexName, pipeName));

        Check("V050 StartupProgram 主实例首次抢占单实例互斥体成功",
            primaryAcquired && primaryIpc is { IsPrimaryOwner: true });

        if (primaryIpc is not null)
        {
            await using (primaryIpc)
            {
                primaryIpc.StartServer(cmd =>
                {
                    lock (received)
                    {
                        received.Add(cmd);
                        if (received.Count >= 2)
                        {
                            twoForwarded.TrySetResult(true);
                        }
                    }
                });

                bool secondNormalContinues = StartupProgram.TryCoordinateSingleInstance(
                    normalLaunch,
                    out SingleInstanceIpc? secondIpc,
                    () => new SingleInstanceIpc(mutexName, pipeName),
                    TimeSpan.FromSeconds(2));

                bool secondInspectContinues = StartupProgram.TryCoordinateSingleInstance(
                    inspectSpaced,
                    out SingleInstanceIpc? inspectIpc,
                    () => new SingleInstanceIpc(mutexName, pipeName),
                    TimeSpan.FromSeconds(2));

                bool secondTrayContinues = StartupProgram.TryCoordinateSingleInstance(
                    trayOnly,
                    out SingleInstanceIpc? trayIpc,
                    () => new SingleInstanceIpc(mutexName, pipeName),
                    TimeSpan.FromSeconds(2));

                LanguageStartupState adminLaunch = LanguageSettings.ResolveStartup(
                    [ElevationService.WindowArgument, LanguageSettings.LanguageArgument, "en"],
                    langSettingsPath,
                    DisplayText.Chinese);
                bool adminWindowContinues = StartupProgram.TryCoordinateSingleInstance(
                    adminLaunch,
                    out SingleInstanceIpc? adminIpc,
                    () => new SingleInstanceIpc(mutexName, pipeName));

                bool allForwarded = false;
                try
                {
                    await twoForwarded.Task.WaitAsync(TimeSpan.FromSeconds(3));
                    allForwarded = true;
                }
                catch (TimeoutException)
                {
                    allForwarded = false;
                }

                SingleInstanceCommand[] snapshot;
                lock (received)
                {
                    snapshot = [.. received];
                }

                Check("V050 StartupProgram 检测到已有主实例时转发 Show/Inspect 并退出，且放行独立管理员窗口",
                    allForwarded &&
                    !secondNormalContinues && secondIpc is null &&
                    !secondInspectContinues && inspectIpc is null &&
                    !secondTrayContinues && trayIpc is null &&
                    adminWindowContinues && adminIpc is null &&
                    snapshot.Length == 2 &&
                    snapshot[0] == new SingleInstanceCommand(SingleInstanceCommandKind.Show, null) &&
                    snapshot[1] == new SingleInstanceCommand(SingleInstanceCommandKind.Inspect, Path.GetFullPath(spacedTarget)));
            }
        }
    }

    private static void TestTraySentinelHostAndNativeAlignment(string workDir)
    {
        // 1. NOTIFYICONDATAW 结构体跨位宽对齐与偏移校验
        int structSize = Marshal.SizeOf<TraySentinelHost.NOTIFYICONDATAW>();
        int expectedSize = IntPtr.Size == 8 ? 976 : 956;
        int cbSizeOffset = Marshal.OffsetOf<TraySentinelHost.NOTIFYICONDATAW>(nameof(TraySentinelHost.NOTIFYICONDATAW.cbSize)).ToInt32();
        int hWndOffset = Marshal.OffsetOf<TraySentinelHost.NOTIFYICONDATAW>(nameof(TraySentinelHost.NOTIFYICONDATAW.hWnd)).ToInt32();
        int hIconOffset = Marshal.OffsetOf<TraySentinelHost.NOTIFYICONDATAW>(nameof(TraySentinelHost.NOTIFYICONDATAW.hIcon)).ToInt32();
        int balloonIconOffset = Marshal.OffsetOf<TraySentinelHost.NOTIFYICONDATAW>(nameof(TraySentinelHost.NOTIFYICONDATAW.hBalloonIcon)).ToInt32();

        Check("V050 TraySentinelHost Win32 NOTIFYICONDATAW 结构体大小与字段偏移精确对齐",
            structSize == expectedSize &&
            cbSizeOffset == 0 &&
            hWndOffset == (IntPtr.Size == 8 ? 8 : 4) &&
            hIconOffset == (IntPtr.Size == 8 ? 32 : 20) &&
            balloonIconOffset == (IntPtr.Size == 8 ? 968 : 952));

        // 2. 应用内嵌图标提取与 DestroyIcon 严格配对释放
        IntPtr iconHandle = TraySentinelHost.LoadEmbeddedTrayIconHandle(16);
        bool releasedIcon = TraySentinelHost.ReleaseIconHandle(iconHandle);
        Check("V050 TraySentinelHost 可从内嵌资源提取应用 HICON 并通过 DestroyIcon 配对释放",
            iconHandle != IntPtr.Zero && releasedIcon);

        // 3. enableSystemTray=false 模式下验证菜单项、双击、TaskbarCreated 重注册与双语实时热切换
        Localizer.Instance.ApplyLanguage(DisplayText.Chinese);
        using TraySentinelHost host = new(enableSystemTray: false, guardEnabled: true, isPaused: false, autoStartEnabled: false);

        int openCount = 0;
        int quickScanCount = 0;
        int checkUpdatesCount = 0;
        List<bool> pauseRequests = [];
        List<bool> autoStartRequests = [];
        int exitCount = 0;

        host.OpenMainWindowRequested += (_, _) => openCount++;
        host.QuickScanRequested += (_, _) => quickScanCount++;
        host.CheckUpdatesRequested += (_, _) => checkUpdatesCount++;
        host.PauseToggledRequested += (_, p) => pauseRequests.Add(p);
        host.AutoStartToggledRequested += (_, a) => autoStartRequests.Add(a);
        host.ExitRequested += (_, _) => exitCount++;

        bool zhMenuOk =
            !host.IsSystemTrayActive &&
            host.MessageWindowHandle == IntPtr.Zero &&
            Equals(host.OpenMenuItem.Header, "打开主窗口") &&
            Equals(host.QuickScanMenuItem.Header, "立即快速体检") &&
            Equals(host.CheckUpdatesMenuItem.Header, "检查更新规则库") &&
            Equals(host.PauseToggleMenuItem.Header, "暂停守护 1 小时") &&
            Equals(host.AutoStartMenuItem.Header, "开机自动守护") &&
            Equals(host.ExitMenuItem.Header, "彻底退出") &&
            host.CurrentTooltip.Contains("主动守护运行中", StringComparison.Ordinal);

        Localizer.Instance.ApplyLanguage(DisplayText.English);
        bool enHotSwitchOk =
            Equals(host.OpenMenuItem.Header, "Open SteamSentinel") &&
            Equals(host.QuickScanMenuItem.Header, "Quick scan now") &&
            Equals(host.CheckUpdatesMenuItem.Header, "Check rule updates") &&
            Equals(host.PauseToggleMenuItem.Header, "Pause guard for 1 hour") &&
            Equals(host.AutoStartMenuItem.Header, "Start guard on Windows sign-in") &&
            Equals(host.ExitMenuItem.Header, "Exit completely") &&
            !ContainsChineseChars(host.CurrentTooltip);

        host.UpdateState(guardEnabled: true, isPaused: true, autoStartEnabled: true);
        bool pausedEnOk =
            Equals(host.PauseToggleMenuItem.Header, "Resume active guard") &&
            host.AutoStartMenuItem.IsChecked &&
            host.CurrentTooltip.Contains("Paused", StringComparison.Ordinal);

        Localizer.Instance.ApplyLanguage(DisplayText.Chinese);
        bool pausedZhOk =
            Equals(host.PauseToggleMenuItem.Header, "恢复守护") &&
            host.CurrentTooltip.Contains("暂停", StringComparison.Ordinal);

        host.SimulateDoubleClickForTesting();
        host.TriggerMenuActionForTesting(host.OpenMenuItem);
        host.TriggerMenuActionForTesting(host.QuickScanMenuItem);
        host.TriggerMenuActionForTesting(host.CheckUpdatesMenuItem);
        host.TriggerMenuActionForTesting(host.PauseToggleMenuItem);
        host.TriggerMenuActionForTesting(host.AutoStartMenuItem);
        host.TriggerMenuActionForTesting(host.ExitMenuItem);

        int beforeTaskbar = host.TrayRegistrationCount;
        host.SimulateTaskbarCreatedForTesting();
        bool taskbarReRegistered = host.TrayRegistrationCount == beforeTaskbar + 1;

        Check("V050 TraySentinelHost 无真托盘模式下菜单状态、双语热切换、回调与 TaskbarCreated 逻辑正确",
            zhMenuOk &&
            enHotSwitchOk &&
            pausedEnOk &&
            pausedZhOk &&
            openCount == 2 &&
            quickScanCount == 1 &&
            checkUpdatesCount == 1 &&
            pauseRequests.SequenceEqual([false]) &&
            autoStartRequests.SequenceEqual([false]) &&
            exitCount == 1 &&
            taskbarReRegistered &&
            File.Exists(Path.Combine(workDir, "cli-ui-lang.json")));

        host.Dispose();
        Check("V050 TraySentinelHost Dispose 安全释放无异常", host.IsDisposed);
    }

    private static void TestGuardAlertWindowContractsAndDpiLayouts()
    {
        // 1. 右下角坐标边界数学（100% / 150% / 200% / 非零工作区原点 / 超小屏）
        Rect[] workAreas =
        [
            new(0, 0, 1920, 1040),
            new(0, 0, 1280, 680),
            new(0, 0, 960, 500),
            new(60, 40, 800, 500),
            new(0, 0, 320, 240)
        ];

        bool allBoundsSafe = true;
        foreach (Rect area in workAreas)
        {
            (double w, double maxH) = GuardAlertWindow.ComputeCardBounds(area);
            double h = Math.Min(230, maxH);
            Point pos = GuardAlertWindow.CalculateBottomRightPosition(area, w, h);
            if (pos.X < area.Left - 0.1 ||
                pos.Y < area.Top - 0.1 ||
                pos.X + w > area.Right + 0.1 ||
                pos.Y + h > area.Bottom + 0.1)
            {
                allBoundsSafe = false;
            }
        }

        Check("V050 GuardAlertWindow 右下角定位逻辑在 100%~200% DPI 与超小屏下永不溢出 WorkArea",
            allBoundsSafe);

        // 2. 窗口属性与 100%/150%/200% DPI 中英双语零裁切验证
        GuardAlertEvent alert = new(
            AlertId: Guid.NewGuid(),
            Severity: FindingSeverity.Critical,
            TitleText: MessageText.Create("V050.Guard.Alert.UiTamperedTitle"),
            DetailText: MessageText.Create("V050.Guard.Alert.UiTamperedDetail", @"C:\Steam\steamui\sp.js", "BMustShowSupportAlertDialog", new string('A', 64)),
            TargetPath: @"C:\Steam\steamui\sp.js",
            Finding: null,
            PartialReport: null,
            DetectedAtUtc: DateTimeOffset.UtcNow);

        int reviewClicks = 0;
        int dismissClicks = 0;
        GuardAlertWindow window = new(alert, new Rect(0, 0, 1280, 680));
        window.ReviewRequested += (_, _) => reviewClicks++;
        window.Dismissed += (_, _) => dismissClicks++;

        try
        {
            bool propsOk =
                window.Topmost &&
                !window.ShowActivated &&
                window.WindowStyle == WindowStyle.None &&
                window.AllowsTransparency &&
                !window.ShowInTaskbar;

            using UiLayoutHarness layout = new(window, 400, 280);
            foreach (CultureInfo culture in new[] { DisplayText.Chinese, DisplayText.English })
            {
                Localizer.Instance.ApplyLanguage(culture);
                foreach (int percent in new[] { 100, 150, 200 })
                {
                    layout.SetDpi(new DpiScale(percent / 100d, percent / 100d));
                    layout.Refresh();

                    FrameworkElement[] items =
                    [
                        (FrameworkElement)window.FindName("GuardAlertHeaderBadgeText"),
                        (FrameworkElement)window.FindName("GuardAlertWarningText"),
                        (FrameworkElement)window.FindName("GuardAlertTitleText"),
                        (FrameworkElement)window.FindName("GuardAlertTargetText"),
                        (FrameworkElement)window.FindName("DismissAlertButton"),
                        (FrameworkElement)window.FindName("ReviewAlertButton")
                    ];

                    TextBlock warningText = (TextBlock)window.FindName("GuardAlertWarningText");
                    bool hasAntiFraudWarning = culture.TwoLetterISOLanguageName == "zh"
                        ? warningText.Text.Contains("请勿点击任何客服链接或扫码", StringComparison.Ordinal)
                        : warningText.Text.Contains("Do not click any support links", StringComparison.Ordinal);

                    Check($"V050 GuardAlertWindow ({culture.Name}/{percent}%) 无抢焦点属性与反诈卡片零裁切零重叠",
                        propsOk &&
                        hasAntiFraudWarning &&
                        layout.HasCorrectPixelSize() &&
                        items.All(el => layout.IsFullyVisible(el)) &&
                        layout.DoNotOverlap(items) &&
                        NoChineseIfEnglish(culture, layout.Root));
                }
            }

            window.TriggerReviewForTesting();
            window.TriggerDismissForTesting();
            Check("V050 GuardAlertWindow 查看与暂忽略按钮事件触发准确",
                reviewClicks == 1 && dismissClicks == 1);
        }
        finally
        {
            window.Dispose();
        }
    }

    private static void TestLanguageSettingsViewGuardCard(string workDir, string testRegistryPrefix)
    {
        string appDir = Path.Combine(workDir, "settings-dummy-app");
        Directory.CreateDirectory(appDir);
        string dummyLauncher = Path.Combine(appDir, "SteamSentinel.exe");
        File.WriteAllBytes(dummyLauncher, "MZ_SETTINGS_DUMMY"u8.ToArray());

        string langPath = Path.Combine(workDir, "guard-card-lang.json");
        string netPath = Path.Combine(workDir, "guard-card-net.json");
        string guardPath = Path.Combine(workDir, "guard-card-settings.json");

        ShellIntegrationService shellSvc = new($@"{testRegistryPrefix}\SettingsCard", () => dummyLauncher);
        List<GuardSettings> savedSnapshots = [];

        Localizer.Instance.ApplyLanguage(DisplayText.Chinese);
        LanguageSettingsView view = new(langPath);
        view.ConfigureNetworkAndRuleServices(networkSettingsPath: netPath);
        view.ConfigureGuardServices(
            guardSettingsPath: guardPath,
            shellIntegrationService: shellSvc,
            onGuardSettingsSaved: savedSnapshots.Add);

        Window host = new() { Content = view, FontFamily = new FontFamily("Microsoft YaHei UI, Segoe UI"), FontSize = 12 };
        try
        {
            using UiLayoutHarness layout = new(host, 784, 460);

            CheckBox guardEnabledBox = UiLayoutHarness.Descendants<CheckBox>(view).Single(x => x.Name == "GuardEnabledCheckBox");
            CheckBox autoStartBox = UiLayoutHarness.Descendants<CheckBox>(view).Single(x => x.Name == "AutoStartTrayCheckBox");
            CheckBox minimizeBox = UiLayoutHarness.Descendants<CheckBox>(view).Single(x => x.Name == "MinimizeToTrayCheckBox");
            CheckBox chokepointBox = UiLayoutHarness.Descendants<CheckBox>(view).Single(x => x.Name == "WatchSteamChokepointsCheckBox");
            CheckBox workshopBox = UiLayoutHarness.Descendants<CheckBox>(view).Single(x => x.Name == "WatchWorkshopDownloadsCheckBox");
            CheckBox contextMenuBox = UiLayoutHarness.Descendants<CheckBox>(view).Single(x => x.Name == "ContextMenuEnabledCheckBox");
            Button saveGuardBtn = UiLayoutHarness.Descendants<Button>(view).Single(x => x.Name == "SaveGuardSettingsButton");
            TextBlock guardStatus = UiLayoutHarness.Descendants<TextBlock>(view).Single(x => x.Name == "GuardSettingsStatusText");
            TextBlock zeroDriverNote = UiLayoutHarness.Descendants<TextBlock>(view).Single(x => x.Name == "GuardZeroDriverNoteText");
            ComboBox langCombo = UiLayoutHarness.Descendants<ComboBox>(view).Single(x => x.Name == "LanguagePreferenceComboBox");

            // 1. 保存开启全部守护与 Shell 开关 -> 写入 JSON 与隔离 HKCU 注册表
            guardEnabledBox.IsChecked = true;
            autoStartBox.IsChecked = true;
            minimizeBox.IsChecked = true;
            chokepointBox.IsChecked = true;
            workshopBox.IsChecked = false;
            contextMenuBox.IsChecked = true;

            bool savedOn = view.SaveGuardSettings();
            GuardSettings reloadedOn = GuardSettingsStore.Load(guardPath);
            ShellIntegrationState shellOn = shellSvc.ReadState();

            Check("V050 LanguageSettingsView 主动守护卡片保存联动 GuardSettingsStore 与隔离 ShellIntegrationService",
                savedOn &&
                savedSnapshots.Count == 1 &&
                reloadedOn.GuardEnabled &&
                reloadedOn.AutoStartTray &&
                reloadedOn.MinimizeToTrayOnClose &&
                reloadedOn.WatchSteamChokepoints &&
                !reloadedOn.WatchWorkshopDownloads &&
                reloadedOn.ContextMenuEnabled &&
                shellOn.AutoStartEnabled &&
                shellOn.ContextMenuEnabled &&
                shellOn.FileContextMenuLabel == "用 SteamSentinel 沙箱预检" &&
                guardStatus.Visibility == Visibility.Visible);

            // 2. 切换界面语言到英文并保存 -> 同步热刷新第三张卡片全部文本与隔离注册表右键菜单标签
            langCombo.SelectedValue = LanguagePreference.English;
            bool langSavedEn = view.SavePreference();
            layout.Refresh();
            ShellIntegrationState shellEn = shellSvc.ReadState();

            Check("V050 LanguageSettingsView 切换英文同步热刷新守护卡片文案及隔离右键菜单标签",
                langSavedEn &&
                !ContainsChineseChars(zeroDriverNote.Text) &&
                !ContainsChineseChars(saveGuardBtn.Content?.ToString()) &&
                !ContainsChineseChars(guardStatus.Text) &&
                shellEn.FileContextMenuLabel == "Inspect in SteamSentinel Sandbox");

            // 3. 100% / 150% / 200% DPI 中英双语下滚动可达且零重叠零裁切
            FrameworkElement[] guardControls =
            [
                guardEnabledBox, autoStartBox, minimizeBox, chokepointBox,
                workshopBox, contextMenuBox, saveGuardBtn, guardStatus
            ];

            foreach (CultureInfo culture in new[] { DisplayText.Chinese, DisplayText.English })
            {
                Localizer.Instance.ApplyLanguage(culture);
                foreach (int percent in new[] { 100, 150, 200 })
                {
                    layout.SetDpi(new DpiScale(percent / 100d, percent / 100d));
                    layout.Refresh();
                    foreach (FrameworkElement ctrl in guardControls)
                    {
                        ctrl.BringIntoView();
                        layout.Refresh();
                    }

                    // 将整个 GuardSettingsCard 滚入视口验证各控件无重叠无裁切
                    ScrollViewer scroller = UiLayoutHarness.Descendants<ScrollViewer>(view).First();
                    scroller.ScrollToBottom();
                    layout.Refresh();

                    Check($"V050 LanguageSettingsView 守护卡片 ({culture.Name}/{percent}%) 控件无重叠且英文零汉字",
                        layout.HasCorrectPixelSize() &&
                        guardControls.All(c => c.Visibility == Visibility.Visible && layout.IsFullyVisible(c)) &&
                        layout.DoNotOverlap(guardControls) &&
                        NoChineseIfEnglish(culture, layout.Root));
                }
            }

            // 4. 关闭并保存 -> 彻底清理隔离注册表键
            autoStartBox.IsChecked = false;
            contextMenuBox.IsChecked = false;
            guardEnabledBox.IsChecked = false;
            bool savedOff = view.SaveGuardSettings();
            ShellIntegrationState shellOff = shellSvc.ReadState();

            Check("V050 LanguageSettingsView 关闭守护与外壳选项后清理隔离 HKCU 注册表",
                savedOff && !shellOff.AutoStartEnabled && !shellOff.ContextMenuEnabled);
        }
        finally
        {
            view.DetachForTesting();
            shellSvc.CleanupTestRoot();
            host.Content = null;
            host.Close();
        }
    }

    private static async Task TestMainWindowGuardIntegrationAsync(
        SteamSentinel.App.App app,
        string workDir,
        string testRegistryPrefix,
        string junctionLink)
    {
        // 1. 直接构造 new MainWindow() 保持零副作用，不启动托盘/哨兵且不阻止关闭
        Localizer.Instance.ApplyLanguage(DisplayText.Chinese);
        MainWindow bare = new();
        try
        {
            Check("V050 MainWindow 测试直接构造零副作用：无托盘宿主、无哨兵且不拦截关闭",
                !app.IsInteractiveRuntime &&
                bare.TrayHostForTesting is null &&
                !bare.IsChokepointWatcherRunning &&
                !bare.IsWorkshopWatcherRunning &&
                !bare.ShouldMinimizeToTrayOnClosing());
        }
        finally
        {
            CloseSummaryFixture(bare);
        }

        // 2. 注入隔离配置测试托盘生命周期、关闭最小化隐藏、暂停恢复、开机自启联动、每日一次静默更新、预警加载与 --inspect 路由
        string appDir = Path.Combine(workDir, "main-dummy-app");
        Directory.CreateDirectory(appDir);
        string dummyExe = Path.Combine(appDir, "SteamSentinel.exe");
        await File.WriteAllBytesAsync(dummyExe, "MZ_MAIN_DUMMY"u8.ToArray());

        string guardPath = Path.Combine(workDir, "main-guard-settings.json");
        string netPath = Path.Combine(workDir, "main-net-settings.json");
        string rulesDir = Path.Combine(workDir, "main-rules");
        Directory.CreateDirectory(rulesDir);

        DateTimeOffset fakeNow = new(2026, 12, 17, 18, 0, 0, TimeSpan.Zero);
        ShellIntegrationService shellSvc = new($@"{testRegistryPrefix}\MainGuard", () => dummyExe);

        using RSA manifestRsa = RSA.Create(2048);
        using RSA manifestPub = RSA.Create();
        manifestPub.ImportParameters(manifestRsa.ExportParameters(false));
        int manifestRequests = 0;
        byte[] signedPkg = BuildSignedRulePackageBytes(manifestRsa, "2099.12.25.1", ["tray-daily.invalid"], fakeNow);
        byte[] signedManifest = BuildSignedManifestBytes(
            manifestRsa,
            fakeNow,
            "2099.12.25.1",
            "https://sentinel.yoxu.me/v1/updates/rules/2099.12.25.1.srules",
            Convert.ToHexString(SHA256.HashData(signedPkg)),
            ProductInfo.Version,
            ["https://sentinel.yoxu.me/v1/updates/app/SteamSentinel-Setup.exe"],
            new string('B', 64));

        Phase3MockHttpHandler mockHttp = new(req =>
        {
            if (req.RequestUri!.AbsoluteUri == "https://sentinel.yoxu.me/v1/updates/manifest.sjson")
            {
                Interlocked.Increment(ref manifestRequests);
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(signedManifest) };
            }
            if (req.RequestUri.AbsoluteUri.EndsWith(".srules", StringComparison.OrdinalIgnoreCase))
            {
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(signedPkg) };
            }
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using OnlineUpdateService updateService = new(
            mockHttp,
            rulesDir,
            new InMemoryRuleWatermarkStore(),
            manifestPub,
            () => fakeNow,
            currentAppVersionOverride: ProductInfo.Version);

        string inspectDir = Path.Combine(workDir, "Inspect With Spaces");
        Directory.CreateDirectory(inspectDir);
        string inspectTarget = Path.Combine(inspectDir, "workshop payload.dll");
        await File.WriteAllBytesAsync(inspectTarget, "MZ_INSPECT_PAYLOAD"u8.ToArray());

        List<string> inspectedPaths = [];
        MainWindow window = new();
        try
        {
            using UiLayoutHarness harness = new(window, 1148, 780);
            window.ConfigureCloudServicesForTesting(
                networkSettingsPath: netPath,
                onlineUpdateService: updateService,
                loadActiveRules: () => RulePackageManager.LoadActive(null, rulesDir, new InMemoryRuleWatermarkStore(), manifestPub, fakeNow),
                suppressInteractiveCloudStartup: true);

            window.ConfigureGuardServicesForTesting(
                guardSettingsPath: guardPath,
                shellIntegrationService: shellSvc,
                enableInteractiveGuardRuntime: true,
                enableSystemTray: false,
                customInspectRunner: (path, _) =>
                {
                    inspectedPaths.Add(path);
                    return Task.FromResult(new ScanReport
                    {
                        Mode = ScanMode.Custom,
                        Coverage = ScanCoverage.Complete,
                        StatusSchemaVersion = ScanExecution.SchemaVersion,
                        ExecutionState = ScanExecutionState.Completed,
                        CompletedAtUtc = fakeNow
                    });
                },
                utcNowProvider: () => fakeNow,
                suppressInteractiveGuardStartup: true);

            // A) GuardEnabled + MinimizeToTrayOnClose -> 激活无真托盘的 TrayHost，OnClosing 取消关闭并 Hide
            GuardSettingsStore.Save(new GuardSettings
            {
                GuardEnabled = true,
                MinimizeToTrayOnClose = true,
                AutoStartTray = false,
                WatchSteamChokepoints = true,
                WatchWorkshopDownloads = true
            }, guardPath);
            window.ConfigureGuardServicesForTesting(guardSettingsPath: guardPath);
            window.SynchronizeGuardRuntimeState();

            CancelEventArgs closeCancelArgs = new();
            MethodInfo onClosingMethod = typeof(Window).GetMethod("OnClosing", BindingFlags.Instance | BindingFlags.NonPublic)!;
            onClosingMethod.Invoke(window, [closeCancelArgs]);

            Check("V050 MainWindow 开启托盘最小化时 OnClosing 取消关闭并进入隐藏托盘态",
                window.TrayHostForTesting is not null &&
                window.ShouldMinimizeToTrayOnClosing() &&
                closeCancelArgs.Cancel);

            // B) 托盘暂停 1 小时 / 恢复 / 开机自启联动同步
            window.ToggleGuardPauseFromTray(true);
            GuardSettings pausedDisk = GuardSettingsStore.Load(guardPath);
            bool pauseSyncedOk = window.IsGuardPaused &&
                                 pausedDisk.PausedUntilUtc == fakeNow.AddHours(1) &&
                                 Equals(window.TrayHostForTesting!.PauseToggleMenuItem.Header, "恢复守护");

            window.ToggleGuardPauseFromTray(false);
            GuardSettings resumedDisk = GuardSettingsStore.Load(guardPath);
            bool resumeSyncedOk = !window.IsGuardPaused &&
                                  resumedDisk.PausedUntilUtc is null &&
                                  Equals(window.TrayHostForTesting!.PauseToggleMenuItem.Header, "暂停守护 1 小时");

            window.ToggleAutoStartFromTray(true);
            bool autoStartSyncedOk = GuardSettingsStore.Load(guardPath).AutoStartTray &&
                                     shellSvc.ReadState().AutoStartEnabled;

            Check("V050 MainWindow 托盘暂停/恢复与开机自启切换实时同步 JSON、菜单与注册表",
                pauseSyncedOk && resumeSyncedOk && autoStartSyncedOk);

            // C) 托盘期间规则自动更新每日至多一次节流
            NetworkSettingsStore.Save(new NetworkSettings
            {
                OnboardingCompleted = true,
                UpdateMode = NetworkUpdateMode.OfflineManualOnly
            }, netPath);
            UpdateCheckResult? offlineSkip = await window.TryRunDailyTrayRuleUpdateAsync(fakeNow);
            int requestsOffline = manifestRequests;

            NetworkSettingsStore.Save(new NetworkSettings
            {
                OnboardingCompleted = true,
                UpdateMode = NetworkUpdateMode.AutoRulesAndNotifyApp
            }, netPath);
            UpdateCheckResult? firstDaily = await window.TryRunDailyTrayRuleUpdateAsync(fakeNow);
            UpdateCheckResult? secondSameDay = await window.TryRunDailyTrayRuleUpdateAsync(fakeNow.AddHours(12));
            UpdateCheckResult? nextDay = await window.TryRunDailyTrayRuleUpdateAsync(fakeNow.AddHours(25));

            Check("V050 MainWindow 托盘期间仅在 AutoRulesAndNotifyApp 模式下每日至多一次静默检查规则",
                offlineSkip is null && requestsOffline == 0 &&
                firstDaily is { RulesUpdated: true } &&
                secondSameDay is null &&
                nextDay is not null &&
                manifestRequests == 2);

            // D) 点击预警卡“立即查看并处置” -> 载入报告、定位置顶对应项、仅自动条件项预设勾选
            string actionableFile = Path.Combine(workDir, "evil_guard_payload.exe");
            await File.WriteAllBytesAsync(actionableFile, "MZ_GUARD_EVIL"u8.ToArray());

            Finding otherHighFinding = new()
            {
                Id = "other-high-1",
                RuleId = "HEUR-OTHER-HIGH",
                Category = FindingCategory.File,
                Severity = FindingSeverity.High,
                Score = 85,
                Title = "Other high risk item",
                Target = actionableFile,
                Sha256 = new string('C', 64),
                IsKnownMalware = true,
                CanRemediate = true,
                SuggestedActions = [SuggestedActionKind.QuarantineFile]
            };
            Finding alertReviewFinding = new()
            {
                Id = "alert-review-target",
                RuleId = "STEAM-UI-SEMANTIC-TAMPERING",
                Category = FindingCategory.Steam,
                Severity = FindingSeverity.High,
                Score = 70,
                Title = "Alerted Steam UI tampering",
                Target = @"C:\InertSteam\steamui\sp.js",
                CanRemediate = false,
                SuggestedActions = [SuggestedActionKind.ReviewOnly]
            };
            GuardAlertEvent reviewAlert = new(
                AlertId: Guid.NewGuid(),
                Severity: FindingSeverity.High,
                TitleText: MessageText.Create("V050.Guard.Alert.UiTamperedTitle"),
                DetailText: MessageText.Create("V050.Guard.Alert.UiTamperedDetail", alertReviewFinding.Target, "BMustShowSupportAlertDialog", new string('D', 64)),
                TargetPath: alertReviewFinding.Target,
                Finding: alertReviewFinding,
                PartialReport: new ScanReport
                {
                    Mode = ScanMode.Quick,
                    Coverage = ScanCoverage.Complete,
                    StatusSchemaVersion = ScanExecution.SchemaVersion,
                    ExecutionState = ScanExecutionState.Completed,
                    CompletedAtUtc = fakeNow,
                    Findings = [otherHighFinding, alertReviewFinding]
                },
                DetectedAtUtc: fakeNow);

            window.LoadGuardAlertForReview(reviewAlert, activateWindow: false);
            harness.Refresh();

            DataGrid findingsGrid = (DataGrid)window.FindName("FindingsGrid");
            bool alertPinnedTopOk =
                window.PriorityFindings.Count == 2 &&
                window.PriorityFindings[0].Finding.Id == alertReviewFinding.Id &&
                findingsGrid.SelectedIndex == 0 &&
                !window.PriorityFindings[0].IsSelected &&
                window.PriorityFindings[1].IsSelected;

            Finding actionableAlertFinding = new()
            {
                Id = "alert-malware-target",
                RuleId = "STEAMALERT-MOD-LOADER-20261203",
                Category = FindingCategory.File,
                Severity = FindingSeverity.Critical,
                Score = 100,
                Title = "Confirmed workshop malware",
                Target = actionableFile,
                Sha256 = new string('E', 64),
                IsKnownMalware = true,
                CanRemediate = true,
                SuggestedActions = [SuggestedActionKind.QuarantineFile]
            };
            GuardAlertEvent malwareAlert = new(
                AlertId: Guid.NewGuid(),
                Severity: FindingSeverity.Critical,
                TitleText: MessageText.Create("V050.Guard.Alert.UnlistedBinaryMalwareTitle"),
                DetailText: MessageText.Create("V050.Guard.Alert.FindingDescription"),
                TargetPath: actionableFile,
                Finding: actionableAlertFinding,
                PartialReport: null,
                DetectedAtUtc: fakeNow);

            window.LoadGuardAlertForReview(malwareAlert, activateWindow: false);
            harness.Refresh();

            bool malwareAlertSelectedOk =
                window.PriorityFindings.Count == 1 &&
                window.PriorityFindings[0].Finding.Id == actionableAlertFinding.Id &&
                window.PriorityFindings[0].IsSelected &&
                findingsGrid.SelectedIndex == 0;

            Check("V050 MainWindow 预警卡查看处置精准定位置顶并严格按自动条件预设勾选（绝不自动删文件）",
                alertPinnedTopOk && malwareAlertSelectedOk && File.Exists(actionableFile));

            // E) IPC --inspect 安全校验与自定义扫描联动
            typeof(MainWindow).GetMethod("SetBusy", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(window, [false]);
            bool unsafeInspectRejected = await window.HandleSingleInstanceCommandAsync(
                new SingleInstanceCommand(SingleInstanceCommandKind.Inspect, Path.Combine(junctionLink, "hijack.dll")));
            bool missingInspectRejected = await window.HandleSingleInstanceCommandAsync(
                new SingleInstanceCommand(SingleInstanceCommandKind.Inspect, Path.Combine(workDir, "not-found.dll")));
            bool safeInspectAccepted = await window.HandleSingleInstanceCommandAsync(
                new SingleInstanceCommand(SingleInstanceCommandKind.Inspect, inspectTarget));

            Check("V050 MainWindow HandleSingleInstanceCommandAsync 拒绝重解析点/缺失路径并自动扫描合法 --inspect 目标",
                !unsafeInspectRejected &&
                !missingInspectRejected &&
                safeInspectAccepted &&
                inspectedPaths.Count == 1 &&
                string.Equals(inspectedPaths[0], Path.GetFullPath(inspectTarget), StringComparison.OrdinalIgnoreCase));

            // F) 显式彻底退出解除关闭拦截
            window.RequestExplicitTrayExit();
            Check("V050 MainWindow 彻底退出标记生效后不再拦截关闭",
                window.IsExplicitExitRequested && !window.ShouldMinimizeToTrayOnClosing());
        }
        finally
        {
            shellSvc.CleanupTestRoot();
            CloseSummaryFixture(window);
        }
    }

    private static void TestInstallerRegistryAndUninstallContracts()
    {
        DirectoryInfo? cursor = new(AppContext.BaseDirectory);
        while (cursor is not null &&
               (!File.Exists(Path.Combine(cursor.FullName, "Directory.Build.props")) ||
                !File.Exists(Path.Combine(cursor.FullName, "SteamSentinel.slnx"))))
        {
            cursor = cursor.Parent;
        }

        if (cursor is null)
        {
            Check("V050 安装器定位仓库根目录", false);
            return;
        }

        string installer = File.ReadAllText(Path.Combine(cursor.FullName, "installer", "SteamSentinel.iss"));
        int tasksIndex = installer.IndexOf("[Tasks]", StringComparison.Ordinal);
        int registryIndex = installer.IndexOf("[Registry]", StringComparison.Ordinal);
        int codeIndex = installer.IndexOf("[Code]", StringComparison.Ordinal);
        int runIndex = installer.IndexOf("[Run]", StringComparison.Ordinal);

        string tasksSection = tasksIndex >= 0 && registryIndex > tasksIndex ? installer[tasksIndex..registryIndex] : string.Empty;
        string registrySection = registryIndex >= 0 && codeIndex > registryIndex ? installer[registryIndex..codeIndex] : string.Empty;
        string codeSection = codeIndex >= 0 && runIndex > codeIndex ? installer[codeIndex..runIndex] : string.Empty;

        Check("V050 SteamSentinel.iss 新增默认未勾选托盘自启与右键菜单任务及双语文案",
            tasksSection.Contains("Name: \"autostarttray\"", StringComparison.Ordinal) &&
            tasksSection.Contains("Name: \"contextmenu\"", StringComparison.Ordinal) &&
            tasksSection.Contains("Flags: unchecked", StringComparison.Ordinal) &&
            installer.Contains("en.AutoStartTrayTask=", StringComparison.Ordinal) &&
            installer.Contains("zhHans.AutoStartTrayTask=", StringComparison.Ordinal) &&
            installer.Contains("en.ContextMenuTask=", StringComparison.Ordinal) &&
            installer.Contains("zhHans.ContextMenuTask=", StringComparison.Ordinal) &&
            installer.Contains("en.ContextMenuInspectLabel=Inspect in SteamSentinel Sandbox", StringComparison.Ordinal) &&
            installer.Contains("zhHans.ContextMenuInspectLabel=用 SteamSentinel 沙箱预检", StringComparison.Ordinal));

        Check("V050 SteamSentinel.iss [Registry] 精确绑定 HKCU Run 与 * / Directory 右键命令",
            registrySection.Contains("Root: HKCU; Subkey: \"Software\\Microsoft\\Windows\\CurrentVersion\\Run\"; ValueType: string; ValueName: \"SteamSentinelTray\"", StringComparison.Ordinal) &&
            registrySection.Contains("--tray", StringComparison.Ordinal) &&
            registrySection.Contains("Tasks: autostarttray", StringComparison.Ordinal) &&
            registrySection.Contains(@"Software\Classes\*\shell\SteamSentinelInspect", StringComparison.Ordinal) &&
            registrySection.Contains(@"Software\Classes\Directory\shell\SteamSentinelInspect", StringComparison.Ordinal) &&
            registrySection.Contains("--inspect", StringComparison.Ordinal) &&
            registrySection.Contains("Tasks: contextmenu", StringComparison.Ordinal));

        Check("V050 SteamSentinel.iss 卸载钩子无条件清理两项 HKCU 键且不引入禁用命令",
            codeSection.Contains("procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);", StringComparison.Ordinal) &&
            codeSection.Contains("if CurUninstallStep = usUninstall then", StringComparison.Ordinal) &&
            codeSection.Contains("RegDeleteValue(HKCU, 'Software\\Microsoft\\Windows\\CurrentVersion\\Run', 'SteamSentinelTray');", StringComparison.Ordinal) &&
            codeSection.Contains("RegDeleteKeyIncludingSubkeys(HKCU, 'Software\\Classes\\*\\shell\\SteamSentinelInspect');", StringComparison.Ordinal) &&
            codeSection.Contains("RegDeleteKeyIncludingSubkeys(HKCU, 'Software\\Classes\\Directory\\shell\\SteamSentinelInspect');", StringComparison.Ordinal) &&
            !installer.Contains("[InstallDelete]", StringComparison.Ordinal) &&
            !installer.Contains("powershell.exe", StringComparison.OrdinalIgnoreCase) &&
            !codeSection.Contains("netsh.exe", StringComparison.OrdinalIgnoreCase));
    }
}
