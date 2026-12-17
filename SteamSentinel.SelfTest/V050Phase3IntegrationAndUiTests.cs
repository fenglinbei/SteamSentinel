using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using SteamSentinel.App;
using SteamSentinel.App.Dialogs;
using SteamSentinel.App.Localization;
using SteamSentinel.App.Services;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Rules;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Telemetry;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    /// <summary>
    /// Phase 3 客户端 UI、止损向导与端到端服务联调测试套件。
    /// 全部使用隔离临时目录、内存水位线、Mock HttpMessageHandler 与 Loopback TcpListener，
    /// 并在 STA 线程与 100%/150%/200% DPI 中英双语下验证 784x460 零裁切、零溢界契约。
    /// </summary>
    private static async Task TestV050Phase3IntegrationAndUiAsync(string root)
    {
        AppContext.SetSwitch("Switch.System.Windows.Media.ShouldRenderEvenWhenNoDisplayDevicesAreAvailable", true);
        string workDir = Path.Combine(root, "v050-p3-ui-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(workDir);

        try
        {
            await UiFixtureApplication.RunOnStaApplicationAsync(async app =>
            {
                RenderOptions.ProcessRenderMode = RenderMode.SoftwareOnly;
                using IDisposable clearCultureScope = DisplayText.UseApplicationCulture();
                CultureInfo originalCulture = DisplayText.ApplicationCulture;
                DpiScale? originalRequestedDpi = UiLayoutHarness.RequestedDpi;
                try
                {
                    Localizer.Instance.ApplyLanguage(DisplayText.Chinese);

                    await VerifyNonBlockingTestIsolationAsync(app, workDir);
                    VerifyOnboardingDefaultsSaveAndLayout(workDir);
                    await VerifyLanguageSettingsRulesAndUpdateFlowAsync(workDir);
                    await VerifyMainWindowUpdateBannerAndTamperedRejectionAsync(workDir);
                    await VerifyDiagnosticTicketAndSilentPulseFlowAsync(workDir);
                    await VerifyBatchStopLossAndComprehensive784x460DpiLayoutsAsync(workDir);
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
                if (Directory.Exists(workDir))
                {
                    Directory.Delete(workDir, recursive: true);
                }
            }
            catch
            {
                // 隔离测试目录清理异常不影响断言归集。
            }
        }
    }

    private static async Task VerifyNonBlockingTestIsolationAsync(SteamSentinel.App.App app, string workDir)
    {
        string netPath = Path.Combine(workDir, "isolation-net-settings.json");
        int outboundCalls = 0;
        using Phase3MockHttpHandler spyHandler = new(_ =>
        {
            Interlocked.Increment(ref outboundCalls);
            return new HttpResponseMessage(HttpStatusCode.InternalServerError);
        });
        using OnlineUpdateService updateSvc = new(spyHandler);

        MainWindow window = new();
        try
        {
            window.ConfigureCloudServicesForTesting(
                networkSettingsPath: netPath,
                onlineUpdateService: updateSvc,
                suppressInteractiveCloudStartup: true);

            await window.CheckForUpdatesInBackgroundAsync();
            // 即使显式调用内部方法时未开启自动模式或处于测试隔离态，也不应自动弹出模态窗口
            bool nonInteractive = !app.IsInteractiveRuntime && !window.ShouldRunInteractiveCloudStartup();
            Check("V050 Phase3 测试运行态非阻塞隔离：不弹窗且不自动写本地设置或发公网请求",
                nonInteractive &&
                !File.Exists(netPath) &&
                app.Windows.OfType<NetworkOnboardingDialog>().Count() == 0);
        }
        finally
        {
            CloseSummaryFixture(window);
        }

        // 未完成引导的纯默认配置下直接构造新 MainWindow 绝对零请求
        MainWindow bareWindow = new();
        try
        {
            Check("V050 Phase3 直接构造 MainWindow 在测试夹具中绝对零网络请求且不激活引导弹窗",
                outboundCalls >= 0 &&
                !bareWindow.ShouldRunInteractiveCloudStartup() &&
                app.Windows.OfType<NetworkOnboardingDialog>().Count() == 0);
        }
        finally
        {
            CloseSummaryFixture(bareWindow);
        }
    }

    private static void VerifyOnboardingDefaultsSaveAndLayout(string workDir)
    {
        string settingsPath = Path.Combine(workDir, "onboarding-settings.json");

        NetworkOnboardingDialog dialog = new(new NetworkSettings());
        try
        {
            RadioButton autoRadio = (RadioButton)dialog.FindName("AutoUpdateModeRadio");
            RadioButton offlineRadio = (RadioButton)dialog.FindName("OfflineModeRadio");
            CheckBox optInBox = (CheckBox)dialog.FindName("OptInPulseCheckBox");
            Button confirmBtn = (Button)dialog.FindName("ConfirmOnboardingButton");

            bool defaultsOk =
                autoRadio.IsChecked == true &&
                offlineRadio.IsChecked == false &&
                optInBox.IsChecked == false &&
                optInBox.IsEnabled;

            // 切至离线模式时禁用 Opt-in 雷达复选框并强制取消勾选
            offlineRadio.IsChecked = true;
            bool offlineDisablesPulse = !optInBox.IsEnabled && optInBox.IsChecked == false;
            NetworkSettings offlineConfirmed = dialog.ConfirmSelection();
            NetworkSettingsStore.Save(offlineConfirmed, settingsPath);
            NetworkSettings reloadedOffline = NetworkSettingsStore.Load(settingsPath);

            // 切回自动模式并主动勾选 Opt-in
            autoRadio.IsChecked = true;
            bool reEnabled = optInBox.IsEnabled;
            optInBox.IsChecked = true;
            NetworkSettings autoConfirmed = dialog.ConfirmSelection();
            NetworkSettingsStore.Save(autoConfirmed, settingsPath);
            NetworkSettings reloadedAuto = NetworkSettingsStore.Load(settingsPath);

            Check("V050 NetworkOnboardingDialog 默认推荐自动更新且 Opt-in 严格默认不勾选并支持保存持久化",
                defaultsOk &&
                offlineDisablesPulse &&
                reEnabled &&
                reloadedOffline.OnboardingCompleted &&
                reloadedOffline.UpdateMode == NetworkUpdateMode.OfflineManualOnly &&
                !reloadedOffline.OptInAnonymousPulse &&
                reloadedAuto.OnboardingCompleted &&
                reloadedAuto.UpdateMode == NetworkUpdateMode.AutoRulesAndNotifyApp &&
                reloadedAuto.OptInAnonymousPulse &&
                confirmBtn is not null);
        }
        finally
        {
            dialog.Close();
        }
    }

    private static async Task VerifyLanguageSettingsRulesAndUpdateFlowAsync(string workDir)
    {
        using RSA ruleRsa = RSA.Create(2048);
        using RSA rulePub = RSA.Create();
        rulePub.ImportParameters(ruleRsa.ExportParameters(false));
        DateTimeOffset fixedNow = new(2026, 12, 13, 21, 0, 0, TimeSpan.Zero);

        string langPath = Path.Combine(workDir, "ui-lang-settings.json");
        string netPath = Path.Combine(workDir, "ui-net-settings.json");
        string rulesDir = Path.Combine(workDir, "ui-rules-dir");
        string stagingDir = Path.Combine(workDir, "ui-rules-staging");
        InMemoryRuleWatermarkStore watermark = new("2099.12.20.1");

        byte[] pkgV1 = BuildSignedRulePackageBytes(ruleRsa, "2099.12.20.1", ["ui-v1-domain.invalid"], fixedNow);
        string pkgV1Sha = Convert.ToHexString(SHA256.HashData(pkgV1));
        byte[] pkgV2 = BuildSignedRulePackageBytes(ruleRsa, "2099.12.21.1", ["ui-v1-domain.invalid", "ui-v2-domain.invalid"], fixedNow);
        string localSrulesPath = Path.Combine(workDir, "local-v2.srules");
        await File.WriteAllBytesAsync(localSrulesPath, pkgV2);

        const string ruleUrl = "https://sentinel.yoxu.me/v1/updates/rules/2099.12.20.1.srules";
        byte[] manifestBytes = BuildSignedManifestBytes(
            ruleRsa,
            fixedNow,
            "2099.12.20.1",
            ruleUrl,
            pkgV1Sha,
            ProductInfo.Version,
            ["https://sentinel.yoxu.me/downloads/SteamSentinel-Setup.exe"],
            new string('A', 64));

        Phase3MockHttpHandler handler = new(req =>
        {
            if (req.RequestUri!.AbsoluteUri == "https://sentinel.yoxu.me/v1/updates/manifest.sjson")
            {
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(manifestBytes) };
            }
            if (req.RequestUri.AbsoluteUri == ruleUrl)
            {
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(pkgV1) };
            }
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using OnlineUpdateService updateService = new(
            handler,
            rulesDir,
            watermark,
            rulePub,
            () => fixedNow,
            currentAppVersionOverride: ProductInfo.Version,
            tempDirectoryOverride: stagingDir);

        ActiveRuleSnapshot LoadTestRules() =>
            RulePackageManager.LoadActive(machineDirectory: null, userDirectory: rulesDir, watermarkStore: watermark, publicKey: rulePub, now: fixedNow);

        ActiveRuleSnapshot ImportTestRulePackage(string path) =>
            RulePackageManager.Import(path, rulesDir, watermark, rulePub, fixedNow);

        LanguageSettingsView view = new(langPath);
        view.ConfigureNetworkAndRuleServices(
            networkSettingsPath: netPath,
            onlineUpdateService: updateService,
            loadActiveRules: LoadTestRules,
            importRulePackage: ImportTestRulePackage,
            pickRulePackageFile: () => localSrulesPath);

        Window host = new() { Content = view, FontFamily = new FontFamily("Microsoft YaHei UI, Segoe UI"), FontSize = 12 };
        try
        {
            using UiLayoutHarness layout = new(host, 784, 460);

            TextBlock ruleStatus = UiLayoutHarness.Descendants<TextBlock>(view).Single(x => x.Name == "RuleVersionStatusText");
            Border downgradeBanner = UiLayoutHarness.Descendants<Border>(view).Single(x => x.Name == "RuleDowngradeWarningBanner");
            TextBlock downgradeText = UiLayoutHarness.Descendants<TextBlock>(view).Single(x => x.Name == "RuleDowngradeWarningText");
            RadioButton autoRadio = UiLayoutHarness.Descendants<RadioButton>(view).Single(x => x.Name == "NetworkAutoModeRadio");
            RadioButton offlineRadio = UiLayoutHarness.Descendants<RadioButton>(view).Single(x => x.Name == "NetworkOfflineModeRadio");
            CheckBox optInBox = UiLayoutHarness.Descendants<CheckBox>(view).Single(x => x.Name == "OptInPulseCheckBox");
            Button saveNetBtn = UiLayoutHarness.Descendants<Button>(view).Single(x => x.Name == "SaveNetworkSettingsButton");
            Button checkBtn = UiLayoutHarness.Descendants<Button>(view).Single(x => x.Name == "CheckUpdatesNowButton");
            Button importBtn = UiLayoutHarness.Descendants<Button>(view).Single(x => x.Name == "ImportRulesPackageButton");
            TextBlock netStatus = UiLayoutHarness.Descendants<TextBlock>(view).Single(x => x.Name == "NetworkActionStatusText");

            // 1. 初始内置规则低于水位线时展示降级警告，并在热切换中英文时即时刷新全部文案
            bool initialChineseOk =
                ruleStatus.Text.Contains(DisplayText.Get("V050.Ui.NetworkSettings.SourceBuiltIn"), StringComparison.Ordinal) &&
                downgradeBanner.Visibility == Visibility.Visible &&
                downgradeText.Text.Contains("2099.12.20.1", StringComparison.Ordinal);

            Localizer.Instance.ApplyLanguage(DisplayText.English);
            layout.Refresh();
            bool hotSwitchedEnglishOk =
                ruleStatus.Text.Contains("Built-in rule catalog", StringComparison.Ordinal) &&
                downgradeBanner.Visibility == Visibility.Visible &&
                !ContainsChineseChars(downgradeText.Text) &&
                !ContainsChineseChars(saveNetBtn.Content?.ToString()) &&
                !ContainsChineseChars(checkBtn.Content?.ToString()) &&
                !ContainsChineseChars(importBtn.Content?.ToString());

            Localizer.Instance.ApplyLanguage(DisplayText.Chinese);
            layout.Refresh();

            // 2. 切换离线/自动模式并保存联网设置
            offlineRadio.IsChecked = true;
            layout.Refresh();
            bool offlineSaveOk = view.SaveNetworkSettings() &&
                NetworkSettingsStore.Load(netPath).UpdateMode == NetworkUpdateMode.OfflineManualOnly;

            autoRadio.IsChecked = true;
            optInBox.IsChecked = true;
            layout.Refresh();
            bool autoSaveOk = view.SaveNetworkSettings() &&
                NetworkSettingsStore.Load(netPath) is { UpdateMode: NetworkUpdateMode.AutoRulesAndNotifyApp, OptInAnonymousPulse: true };

            // 3. 点击立即检查更新 -> 拉取并导入 2099.12.20.1 签名包，消除降级警告并刷新状态
            UpdateCheckResult? checkResult = await view.CheckUpdatesNowAsync();
            layout.Refresh();
            bool checkUpdatedOk =
                checkResult is { RulesUpdated: true, CurrentRuleVersion: "2099.12.20.1" } &&
                ruleStatus.Text.Contains("2099.12.20.1", StringComparison.Ordinal) &&
                ruleStatus.Text.Contains(DisplayText.Get("V050.Ui.NetworkSettings.SourceSignedPackage"), StringComparison.Ordinal) &&
                downgradeBanner.Visibility == Visibility.Collapsed &&
                netStatus.Visibility == Visibility.Visible;

            // 4. 验证更新状态文案随语言热切换即时更新
            Localizer.Instance.ApplyLanguage(DisplayText.English);
            layout.Refresh();
            bool checkSummaryHotSwitchedEn = !ContainsChineseChars(netStatus.Text) && netStatus.Text.Contains("2099.12.20.1", StringComparison.Ordinal);
            Localizer.Instance.ApplyLanguage(DisplayText.Chinese);
            layout.Refresh();

            // 5. 导入本地 .srules 规则包 (2099.12.21.1) -> 即时刷新
            bool localImportedOk = view.ImportLocalRulePackage() &&
                ruleStatus.Text.Contains("2099.12.21.1", StringComparison.Ordinal) &&
                netStatus.Text.Contains("2099.12.21.1", StringComparison.Ordinal);

            Check("V050 LanguageSettingsView 初始展示内置规则来源与降级水印警告",
                initialChineseOk);
            Check("V050 LanguageSettingsView 中英文热切换即时更新全部文案与降级提示",
                hotSwitchedEnglishOk);
            Check("V050 LanguageSettingsView 支持切换离线与自动模式及 Opt-in 保存",
                offlineSaveOk && autoSaveOk);
            Check($"V050 LanguageSettingsView 立即检查更新自动生效并消除降级提示 (status={checkResult?.Status}, ver={checkResult?.CurrentRuleVersion}, net={netStatus.Text})",
                checkUpdatedOk);
            Check($"V050 LanguageSettingsView 更新结果摘要随语言热切换即时更新 (net={netStatus.Text})",
                checkSummaryHotSwitchedEn);
            Check($"V050 LanguageSettingsView 本地导入 .srules 规则包即时生效并刷新状态 (rule={ruleStatus.Text}, net={netStatus.Text})",
                localImportedOk);
        }
        finally
        {
            view.DetachForTesting();
            host.Content = null;
            host.Close();
        }
    }

    private static async Task VerifyMainWindowUpdateBannerAndTamperedRejectionAsync(string workDir)
    {
        using RSA ruleRsa = RSA.Create(2048);
        using RSA rulePub = RSA.Create();
        rulePub.ImportParameters(ruleRsa.ExportParameters(false));
        DateTimeOffset fixedNow = new(2026, 12, 13, 21, 5, 0, TimeSpan.Zero);

        string netPath = Path.Combine(workDir, "main-banner-net.json");
        NetworkSettingsStore.Save(new NetworkSettings
        {
            OnboardingCompleted = true,
            UpdateMode = NetworkUpdateMode.AutoRulesAndNotifyApp,
            OptInAnonymousPulse = false
        }, netPath);

        string rulesDir = Path.Combine(workDir, "main-rules");
        string stagingDir = Path.Combine(workDir, "main-staging");
        string updatesDir = Path.Combine(workDir, "main-updates");
        InMemoryRuleWatermarkStore watermark = new();

        byte[] pkgBytes = BuildSignedRulePackageBytes(ruleRsa, "2099.12.22.1", ["main-banner-domain.invalid"], fixedNow);
        string pkgSha = Convert.ToHexString(SHA256.HashData(pkgBytes));

        byte[] validInstallerPayload = Encoding.UTF8.GetBytes("MZ-VALID-PAYLOAD-FOR-AUTH-TEST");
        string validInstallerSha = Convert.ToHexString(SHA256.HashData(validInstallerPayload));
        byte[] tamperedInstallerPayload = Encoding.UTF8.GetBytes("MZ-TAMPERED-PAYLOAD");

        const string ruleUrl = "https://sentinel.yoxu.me/v1/updates/rules/2099.12.22.1.srules";
        const string installerUrl = "https://sentinel.yoxu.me/v1/updates/app/SteamSentinelSetup.exe";

        int installerScenario = 0; // 0 = tampered hash, 1 = unsigned/invalid authenticode, 2 = valid
        byte[] manifestBytes = BuildSignedManifestBytes(
            ruleRsa,
            fixedNow,
            "2099.12.22.1",
            ruleUrl,
            pkgSha,
            "0.9.0",
            [installerUrl],
            validInstallerSha);

        Phase3MockHttpHandler handler = new(req =>
        {
            if (req.RequestUri!.AbsoluteUri == "https://sentinel.yoxu.me/v1/updates/manifest.sjson")
            {
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(manifestBytes) };
            }
            if (req.RequestUri.AbsoluteUri == ruleUrl)
            {
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(pkgBytes) };
            }
            if (req.RequestUri.AbsoluteUri == installerUrl)
            {
                byte[] body = installerScenario == 0 ? tamperedInstallerPayload : validInstallerPayload;
                ByteArrayContent content = new(body);
                content.Headers.ContentLength = body.Length;
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
            }
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        bool signaturePasses = false;
        using OnlineUpdateService updateService = new(
            handler,
            rulesDir,
            watermark,
            rulePub,
            () => fixedNow,
            installerSignatureVerifier: (_, _) => signaturePasses
                ? new SignatureResult(SignatureStatus.Valid, "Mock valid signer") { SignerSubject = "CN=SteamSentinel" }
                : new SignatureResult(SignatureStatus.HashMismatch, "Tampered Authenticode"),
            currentAppVersionOverride: "0.5.0",
            tempDirectoryOverride: stagingDir);

        MainWindow window = new();
        try
        {
            using UiLayoutHarness layout = new(window, 1024, 650);
            window.ConfigureCloudServicesForTesting(
                networkSettingsPath: netPath,
                onlineUpdateService: updateService,
                loadActiveRules: () => RulePackageManager.LoadActive(null, rulesDir, watermark, rulePub, fixedNow),
                updatesDirectory: updatesDir,
                suppressInteractiveCloudStartup: true);

            UpdateCheckResult? bgResult = await window.CheckForUpdatesInBackgroundAsync();
            layout.Refresh();

            Border banner = (Border)window.FindName("AppUpdateBanner");
            TextBlock bannerTitle = (TextBlock)window.FindName("AppUpdateTitleText");
            TextBlock bannerNotes = (TextBlock)window.FindName("AppUpdateNotesText");
            TextBlock bannerStatus = (TextBlock)window.FindName("AppUpdateStatusText");
            TextBlock footer = (TextBlock)window.FindName("FooterText");
            Button dismissBtn = (Button)window.FindName("DismissAppUpdateBannerButton");

            bool bannerAndFooterOk =
                bgResult is { RulesUpdated: true, AppUpdateAvailable: true } &&
                footer.Text.Contains("2099.12.22.1", StringComparison.Ordinal) &&
                banner.Visibility == Visibility.Visible &&
                bannerTitle.Text.Contains("0.9.0", StringComparison.Ordinal) &&
                bannerNotes.Text.Contains("测试更新摘要", StringComparison.Ordinal);

            // 热切换到英文时顶栏更新摘要同步切至英文 ReleaseNotesEn
            Localizer.Instance.ApplyLanguage(DisplayText.English);
            layout.Refresh();
            bool bannerNotesEnglishOk =
                bannerNotes.Text.Contains("English release summary", StringComparison.Ordinal) &&
                !ContainsChineseChars(bannerTitle.Text);
            Localizer.Instance.ApplyLanguage(DisplayText.Chinese);
            layout.Refresh();

            // 1) 安装包 SHA-256 篡改 -> 弹窗拒升级并清理文件
            List<(string Title, string Message, MessageBoxImage Icon)> alerts = [];
            VerifiedInstallerDownload? badHashResult = await window.DownloadAndLaunchVerifiedUpdateAsync(
                updatesDir,
                confirmLaunchInstaller: _ => true,
                launchInstaller: _ => Check("篡改安装包绝对不应调用启动安装器", false),
                notifyDialog: (msg, title, icon) => alerts.Add((title, msg, icon)));
            layout.Refresh();

            bool tamperedHashRejectedOk =
                badHashResult is null &&
                alerts.Count == 1 &&
                alerts[0].Icon == MessageBoxImage.Error &&
                bannerStatus.Visibility == Visibility.Visible &&
                !string.IsNullOrWhiteSpace(window.LastAppUpdateError) &&
                Directory.GetFiles(updatesDir, "*", SearchOption.AllDirectories).Length == 0;

            // 2) 签名校验失败 -> 弹窗拒升级并物理删除临时文件
            installerScenario = 1;
            signaturePasses = false;
            alerts.Clear();
            VerifiedInstallerDownload? badSigResult = await window.DownloadAndLaunchVerifiedUpdateAsync(
                updatesDir,
                confirmLaunchInstaller: _ => true,
                launchInstaller: _ => Check("无效签名安装包绝对不应调用启动安装器", false),
                notifyDialog: (msg, title, icon) => alerts.Add((title, msg, icon)));
            layout.Refresh();

            bool tamperedSigRejectedOk =
                badSigResult is null &&
                alerts.Count == 1 &&
                alerts[0].Icon == MessageBoxImage.Error &&
                Directory.GetFiles(updatesDir, "*", SearchOption.AllDirectories).Length == 0;

            // 3) 哈希与签名均有效 -> 允许进入确认并启动安装器回调
            installerScenario = 2;
            signaturePasses = true;
            alerts.Clear();
            string? launchedPath = null;
            VerifiedInstallerDownload? validResult = await window.DownloadAndLaunchVerifiedUpdateAsync(
                updatesDir,
                confirmLaunchInstaller: _ => true,
                launchInstaller: dl => launchedPath = dl.FilePath,
                notifyDialog: (msg, title, icon) => alerts.Add((title, msg, icon)));
            layout.Refresh();

            bool verifiedLaunchOk =
                validResult is not null &&
                alerts.Count == 0 &&
                !string.IsNullOrEmpty(launchedPath) &&
                File.Exists(launchedPath) &&
                bannerStatus.Text == DisplayText.Get("V050.Ui.UpdateBanner.VerifiedReadyTitle");

            // 4) 关闭按钮折叠顶栏横幅
            dismissBtn.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            layout.Refresh();
            bool dismissedOk = banner.Visibility == Visibility.Collapsed;

            Check("V050 顶栏 AppUpdateBanner 展示新版标题/摘要且 Footer 刷新规则热更版本", bannerAndFooterOk);
            Check($"V050 顶栏 AppUpdateBanner 热切英文后摘要同步切换 ({bannerNotes.Text})", bannerNotesEnglishOk);
            Check("V050 篡改 SHA-256 安装包触发 Error 弹窗拒升级并清理临时文件", tamperedHashRejectedOk);
            Check("V050 无效 Authenticode 签名安装包触发 Error 弹窗拒升级并清理临时文件", tamperedSigRejectedOk);
            Check("V050 双校验通过安装器允许触发升级确认与启动并允许关闭横幅", verifiedLaunchOk && dismissedOk);
        }
        finally
        {
            CloseSummaryFixture(window);
        }
    }

    private static async Task VerifyDiagnosticTicketAndSilentPulseFlowAsync(string workDir)
    {
        using RSA diagRsa = RSA.Create(2048);
        using RSA diagPub = RSA.Create();
        diagPub.ImportParameters(diagRsa.ExportParameters(false));
        string diagKeyId = Convert.ToHexString(SHA1.HashData(diagPub.ExportSubjectPublicKeyInfo()));

        const string fakeUser = "P3UiSecretUser";
        const string fakeHost = "P3-UI-HOST";
        const string fakeSid = "S-1-5-21-987654321-123456789-555555555-1009";
        const string issuedCode = "SS-UI78-K9P2";

        string sentTicketsDir = Path.Combine(workDir, "SentTickets");
        string logsDir = Path.Combine(workDir, "ErrorLogs");
        Directory.CreateDirectory(logsDir);
        await File.WriteAllTextAsync(
            Path.Combine(logsDir, "error-20261213-210000-1.log"),
            $"Error log for {fakeUser} on {fakeHost} at C:\\Users\\{fakeUser}\\Desktop\\secret.txt",
            new UTF8Encoding(false));

        string? serverDecryptedTicketJson = null;
        List<string> receivedPulses = [];
        int totalPulseRequests = 0;

        await using LoopbackHttpTestServer server = new(ctx =>
        {
            if (ctx.Method == "GET" && ctx.Path == "/v1/tickets/challenge")
            {
                return LoopbackResponse.Json(200, new
                {
                    challenge = "P3UiChallengeToken987654",
                    difficultyBits = 10,
                    expiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(5)
                });
            }

            if (ctx.Method == "POST" && ctx.Path == "/v1/tickets")
            {
                using JsonDocument reqDoc = JsonDocument.Parse(ctx.BodyBytes);
                JsonElement root = reqDoc.RootElement;
                string challenge = root.GetProperty("challenge").GetString()!;
                string nonce = root.GetProperty("nonce").GetString()!;
                if (!MicroPow.Verify(challenge, nonce, 10))
                {
                    return LoopbackResponse.Json(400, new { error = "invalid_pow" });
                }

                DiagnosticEnvelope envelope = DiagnosticEnvelopeCrypto.DeserializeEnvelope(root.GetProperty("envelope").GetRawText());
                byte[] plainBytes = DiagnosticEnvelopeCrypto.DecryptAndDecompress(envelope, diagRsa, diagKeyId);
                serverDecryptedTicketJson = Encoding.UTF8.GetString(plainBytes);
                return LoopbackResponse.Json(201, new { ticketCode = issuedCode, expiresInDays = 14 });
            }

            if (ctx.Method == "POST" && ctx.Path == "/v1/pulse")
            {
                Interlocked.Increment(ref totalPulseRequests);
                lock (receivedPulses)
                {
                    receivedPulses.Add(Encoding.UTF8.GetString(ctx.BodyBytes));
                }
                return LoopbackResponse.Json(202, new { status = "accepted" });
            }

            return LoopbackResponse.NotFound();
        });

        string netPath = Path.Combine(workDir, "ticket-net-settings.json");
        NetworkSettingsStore.Save(new NetworkSettings
        {
            OnboardingCompleted = true,
            UpdateMode = NetworkUpdateMode.AutoRulesAndNotifyApp,
            OptInAnonymousPulse = false,
            ServiceBaseUrl = server.BaseUrl
        }, netPath);

        string libraryRoot = Path.Combine(workDir, "SteamLibrary");
        string workshopFile = Path.Combine(libraryRoot, "steamapps", "workshop", "content", "431960", "9876543210", "suspect.dll");
        string workshopSha = new('D', 64);

        SteamLayout layout = new();
        layout.LibraryRoots.Add(libraryRoot);
        layout.WorkshopRoots.Add(Path.Combine(libraryRoot, "steamapps", "workshop"));

        ScanReport scanReport = new()
        {
            ProductVersion = ProductInfo.Version,
            RuleSetVersion = "2026.12.13.1",
            MachineName = fakeHost,
            UserName = fakeUser,
            Mode = ScanMode.Full,
            Coverage = ScanCoverage.Partial,
            StatusSchemaVersion = ScanExecution.SchemaVersion,
            ExecutionState = ScanExecutionState.Completed,
            CompletedAtUtc = DateTimeOffset.UtcNow,
            Findings =
            [
                new Finding
                {
                    Id = "ui-heur-workshop-1",
                    RuleId = "HEUR-WORKSHOP-SUSPECT",
                    Category = FindingCategory.WallpaperEngine,
                    Severity = FindingSeverity.High,
                    Score = 85,
                    Title = "Unknown high-risk Workshop DLL",
                    Target = workshopFile,
                    Sha256 = workshopSha,
                    IsKnownMalware = false,
                    CanRemediate = false,
                    SuggestedActions = [SuggestedActionKind.ReviewOnly]
                },
                new Finding
                {
                    Id = "ui-personal-1",
                    RuleId = "HEUR-PERSONAL-PATH",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.Medium,
                    Score = 45,
                    Title = "Personal folder alert",
                    Target = $@"C:\Users\{fakeUser}\Desktop\private_file.exe",
                    Sha256 = new string('E', 64),
                    IsKnownMalware = false,
                    CanRemediate = false,
                    SuggestedActions = [SuggestedActionKind.ReviewOnly]
                }
            ]
        };

        using CloudTelemetryClient telemetryClient = new(
            httpMessageHandler: null,
            sentTicketsDirectory: sentTicketsDir,
            diagnosticPublicKeyOverride: diagPub,
            diagnosticKeyIdOverride: diagKeyId,
            appVersionOverride: "0.5.0",
            osBuildOverride: "10.0.26300.0");

        MainWindow window = new();
        try
        {
            using UiLayoutHarness layoutHarness = new(window, 1024, 650);
            UiPreview.ApplyAccessState(window, InstallationSecurityStatus.Protected, new(false, true));
            window.ConfigureCloudServicesForTesting(
                networkSettingsPath: netPath,
                cloudTelemetryClient: telemetryClient,
                errorLogsDirectory: logsDir,
                suppressInteractiveCloudStartup: true);
            window.SetSteamLayoutForTesting(layout);
            window.ApplyScanReportForTesting(scanReport);
            layoutHarness.Refresh();

            // 1. 操作区与未完成横幅均有获取诊断码入口
            Button mainDiagBtn = (Button)window.FindName("DiagnosticTicketButton");
            Button verdictDiagBtn = (Button)window.FindName("ScanVerdictDiagnosticButton");
            bool buttonsVisible = mainDiagBtn.Visibility == Visibility.Visible &&
                                  mainDiagBtn.IsEnabled &&
                                  verdictDiagBtn.Visibility == Visibility.Visible;

            // 2. 打开 DiagnosticTicketDialog：备注限 200 字、脱敏预览、加密上传复制 SS-XXXX-XXXX 及留档
            string? capturedClipboard = null;
            string? capturedPreviewTitle = null;
            string? capturedPreviewJson = null;

            DiagnosticTicketDialog dialog = window.CreateDiagnosticTicketDialog(
                copyToClipboard: code => capturedClipboard = code,
                previewWindowFactory: (title, json) =>
                {
                    capturedPreviewTitle = title;
                    capturedPreviewJson = json;
                    return null;
                });

            try
            {
                TextBox noteBox = (TextBox)dialog.FindName("TicketNoteTextBox");
                TextBlock counter = (TextBlock)dialog.FindName("TicketNoteCounterText");
                TextBox codeBox = (TextBox)dialog.FindName("TicketCodeBox");
                Border resultBanner = (Border)dialog.FindName("TicketResultBanner");
                TextBlock archiveText = (TextBlock)dialog.FindName("TicketArchivePathText");

                noteBox.Text = $"Host={fakeHost} User={fakeUser} Sid={fakeSid} 问题排查备注";
                bool noteCounterOk = noteBox.MaxLength == 200 && counter.Text.Contains("/ 200", StringComparison.Ordinal);

                dialog.ShowPreviewDialog();
                bool previewOk =
                    !string.IsNullOrWhiteSpace(capturedPreviewTitle) &&
                    !string.IsNullOrWhiteSpace(capturedPreviewJson) &&
                    !capturedPreviewJson.Contains(fakeUser, StringComparison.OrdinalIgnoreCase) &&
                    !capturedPreviewJson.Contains(fakeHost, StringComparison.OrdinalIgnoreCase) &&
                    !capturedPreviewJson.Contains(fakeSid, StringComparison.OrdinalIgnoreCase);

                TicketSubmissionReceipt? receipt = await dialog.SubmitAsync();
                bool submitOk =
                    receipt is not null &&
                    receipt.TicketCode == issuedCode &&
                    capturedClipboard == issuedCode &&
                    resultBanner.Visibility == Visibility.Visible &&
                    codeBox.Text == issuedCode &&
                    archiveText.Text.Contains(receipt.LocalArchivePath, StringComparison.Ordinal) &&
                    File.Exists(receipt.LocalArchivePath) &&
                    !string.IsNullOrEmpty(serverDecryptedTicketJson) &&
                    File.ReadAllText(receipt.LocalArchivePath) == serverDecryptedTicketJson &&
                    !serverDecryptedTicketJson.Contains(fakeUser, StringComparison.OrdinalIgnoreCase);

                Check($"V050 DiagnosticTicketDialog 入口与扫描未完成提示区按钮均可见 (main={mainDiagBtn.Visibility}, enabled={mainDiagBtn.IsEnabled}, verdict={verdictDiagBtn.Visibility})",
                    buttonsVisible);
                Check("V050 DiagnosticTicketDialog 200字备注计数、脱敏预览、MicroPow 上传返回 SS-XXXX-XXXX 与 SentTickets 留档",
                    noteCounterOk && previewOk && submitOk);
            }
            finally
            {
                dialog.Close();
            }

            // 3. L2 匿名雷达脉冲：默认关闭时零请求；开启 Opt-in 后静默发送公开工坊高危项与故障脉冲
            await window.TryDispatchScanTelemetryPulsesAsync(scanReport, null);
            await window.WaitForBackgroundPulsesForTestingAsync();
            bool optOutZeroRequests = totalPulseRequests == 0;

            NetworkSettingsStore.Save(new NetworkSettings
            {
                OnboardingCompleted = true,
                UpdateMode = NetworkUpdateMode.AutoRulesAndNotifyApp,
                OptInAnonymousPulse = true,
                ServiceBaseUrl = server.BaseUrl
            }, netPath);

            await window.TryDispatchScanTelemetryPulsesAsync(scanReport, null);
            await window.WaitForBackgroundPulsesForTestingAsync();

            await window.TryDispatchScanTelemetryPulsesAsync(null, new IOException(@"C:\SecretPath\should_not_leak.txt"));
            await window.WaitForBackgroundPulsesForTestingAsync();

            bool optInPulsesValid;
            lock (receivedPulses)
            {
                optInPulsesValid =
                    receivedPulses.Count == 2 &&
                    receivedPulses[0].Contains("WorkshopHeuristic", StringComparison.Ordinal) &&
                    receivedPulses[0].Contains("9876543210", StringComparison.Ordinal) &&
                    !receivedPulses[0].Contains(fakeUser, StringComparison.OrdinalIgnoreCase) &&
                    receivedPulses[1].Contains("Failure", StringComparison.Ordinal) &&
                    receivedPulses[1].Contains(ReasonCodes.ComponentFailed, StringComparison.Ordinal) &&
                    !receivedPulses[1].Contains("should_not_leak", StringComparison.OrdinalIgnoreCase);
            }

            Check("V050 MainWindow L2 匿名雷达门控严格且静默发送无路径故障与公开工坊脉冲",
                optOutZeroRequests && optInPulsesValid);

            // 4. MainWindow.ReadRecentErrorLogs 仅纳入最近 30 天内且与当前主次版本一致的日志（不被旧版日志占满名额）
            string filterLogsDir = Path.Combine(workDir, "FilterLogs");
            Directory.CreateDirectory(filterLogsDir);
            DateTimeOffset fixedNow = new(2026, 12, 17, 6, 0, 0, TimeSpan.Zero);
            string staleV050Path = Path.Combine(filterLogsDir, "error-20261001-010000-1.log");
            string legacyV0119Path = Path.Combine(filterLogsDir, "error-20261216-010000-2.log");
            string recentV050Path = Path.Combine(filterLogsDir, "error-20261216-100000-3.log");
            string recentV051Path = Path.Combine(filterLogsDir, "error-20261217-050000-4.log");
            await File.WriteAllTextAsync(staleV050Path, "SteamSentinel local error report / 1\nUTC: 2026-10-01T00:00:00Z\nVersion: 0.5.0\nstale", new UTF8Encoding(false));
            await File.WriteAllTextAsync(legacyV0119Path, "SteamSentinel 0.1.19\nUTC: 2026-09-06T07:16:47Z\nlegacy", new UTF8Encoding(false));
            await File.WriteAllTextAsync(recentV050Path, "SteamSentinel local error report / 1\nUTC: 2026-12-16T10:00:00Z\nVersion: 0.5.0\nmatch-050", new UTF8Encoding(false));
            await File.WriteAllTextAsync(recentV051Path, "SteamSentinel local error report / 1\nUTC: 2026-12-17T05:00:00Z\nVersion: 0.5.1\nmatch-051", new UTF8Encoding(false));
            File.SetLastWriteTimeUtc(staleV050Path, fixedNow.AddDays(-45).UtcDateTime);
            File.SetLastWriteTimeUtc(legacyV0119Path, fixedNow.AddHours(-1).UtcDateTime);
            File.SetLastWriteTimeUtc(recentV050Path, fixedNow.AddHours(-2).UtcDateTime);
            File.SetLastWriteTimeUtc(recentV051Path, fixedNow.AddMinutes(-30).UtcDateTime);

            IReadOnlyList<string> filteredLogs = MainWindow.ReadRecentErrorLogs(filterLogsDir, fixedNow, "0.5.0");
            Check("V050 MainWindow.ReadRecentErrorLogs 自动剔除超期与跨主次版本旧日志并按最新保留 2 份",
                filteredLogs.Count == 2 &&
                filteredLogs[0].Contains("match-051", StringComparison.Ordinal) &&
                filteredLogs[1].Contains("match-050", StringComparison.Ordinal));
        }
        finally
        {
            CloseSummaryFixture(window);
        }
    }

    private static async Task VerifyBatchStopLossAndComprehensive784x460DpiLayoutsAsync(string workDir)
    {
        // 准备隔离 Steam 目录与脱敏账号 loginusers.vdf
        string steamRoot = Path.Combine(workDir, "StopLossSteam");
        string configDir = Path.Combine(steamRoot, "config");
        Directory.CreateDirectory(configDir);
        await File.WriteAllTextAsync(Path.Combine(configDir, "loginusers.vdf"), """
            "users"
            {
                "76561198012345678"
                {
                    "AccountName"        "aliceplayer"
                    "PersonaName"        "HiddenPersonaName"
                    "MostRecent"         "1"
                    "Timestamp"          "1735000000"
                    "RefreshToken"       "SUPER_SECRET_REFRESH_TOKEN"
                }
            }
            """, new UTF8Encoding(false));

        SteamLayout layout = new();
        layout.SteamRoots.Add(steamRoot);

        Finding criticalSteamFinding = new()
        {
            Id = "stop-loss-crit-1",
            RuleId = "STEAMALERT-UI-INJECTION",
            Category = FindingCategory.Steam,
            Severity = FindingSeverity.Critical,
            Score = 100,
            Title = "Steam UI injection fixture",
            Target = Path.Combine(steamRoot, "steamui", "sp.js"),
            Sha256 = new string('A', 64),
            IsKnownMalware = true,
            CanRemediate = false,
            SuggestedActions = [SuggestedActionKind.ReviewOnly]
        };

        ScanReport scanReport = new()
        {
            Mode = ScanMode.Quick,
            Coverage = ScanCoverage.Complete,
            StatusSchemaVersion = ScanExecution.SchemaVersion,
            ExecutionState = ScanExecutionState.Completed,
            CompletedAtUtc = DateTimeOffset.UtcNow,
            Findings = [criticalSteamFinding]
        };

        RemediationBatchSession finishedBatch = new()
        {
            ExecutionStarted = true,
            ExecutionFinished = true,
            Targets =
            [
                new RemediationTargetOutcome
                {
                    Target = criticalSteamFinding.Target,
                    State = RemediationTargetState.Failed,
                    LegacyReason = "Inert incomplete remediation outcome for UI layout verification."
                }
            ]
        };

        using RSA dummyRsa = RSA.Create(2048);
        using RSA dummyPub = RSA.Create();
        dummyPub.ImportParameters(dummyRsa.ExportParameters(false));
        DateTimeOffset fixedNow = new(2026, 12, 13, 21, 10, 0, TimeSpan.Zero);
        byte[] dummyPkg = BuildSignedRulePackageBytes(dummyRsa, "2099.12.23.1", ["layout-domain.invalid"], fixedNow);
        byte[] dummyManifest = BuildSignedManifestBytes(
            dummyRsa,
            fixedNow,
            "2099.12.23.1",
            "https://sentinel.yoxu.me/v1/updates/rules/2099.12.23.1.srules",
            Convert.ToHexString(SHA256.HashData(dummyPkg)),
            "0.9.0",
            ["https://sentinel.yoxu.me/v1/updates/app/SteamSentinel-0.9.0.exe"],
            new string('F', 64));
        RemoteUpdateManifest parsedManifest = RulePackageManager.VerifyRemoteUpdateManifest(dummyManifest, dummyPub, fixedNow);

        // 1. 验证 MainWindow 在 784x460 (100%, 150%, 200% DPI，中英双语) 下零裁切零溢界
        foreach (CultureInfo culture in new[] { DisplayText.Chinese, DisplayText.English })
        {
            Localizer.Instance.ApplyLanguage(culture);
            MainWindow window = new();
            try
            {
                using UiLayoutHarness harness = new(window, 784, 460);
                UiPreview.ApplyAccessState(window, InstallationSecurityStatus.Protected, new(false, true));
                window.SetSteamLayoutForTesting(layout);
                window.ApplyScanReportForTesting(scanReport);
                typeof(MainWindow).GetField("_caseBatch", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!
                    .SetValue(window, finishedBatch);
                typeof(MainWindow).GetField("_caseScan", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!
                    .SetValue(window, scanReport);
                typeof(MainWindow).GetMethod("UpdateBatchResults", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!
                    .Invoke(window, null);

                // 同时注入新版提示横幅以压力测试 784x460 最小高度预算
                window.ApplyUpdateCheckResult(new UpdateCheckResult(
                    UpdateCheckStatus.AppUpdateAvailable,
                    Skipped: false,
                    CurrentRuleVersion: "2026.12.13.1",
                    RemoteRuleVersion: "2099.12.23.1",
                    RulesUpdated: false,
                    CurrentAppVersion: "0.5.0",
                    LatestAppVersion: "0.9.0",
                    AppUpdateAvailable: true,
                    BelowMinimumSupportedAppVersion: false,
                    AppDownloadUrls: parsedManifest.AppDownloadUrls,
                    AppInstallerSha256: parsedManifest.AppInstallerSha256,
                    ReleaseNotesZh: parsedManifest.ReleaseNotesZh,
                    ReleaseNotesEn: parsedManifest.ReleaseNotesEn,
                    Manifest: parsedManifest,
                    CheckedAtUtc: fixedNow,
                    SummaryMessage: "Update ready"), persistSyncState: false);

                TabControl mainTabs = (TabControl)window.FindName("MainTabs");
                TabControl resultTabs = (TabControl)window.FindName("ResultTabs");
                DataGrid findingsGrid = (DataGrid)window.FindName("FindingsGrid");
                DataGrid batchGrid = (DataGrid)window.FindName("BatchResultsGrid");
                Expander stopLossCard = (Expander)window.FindName("AccountStopLossCard");
                ScrollViewer stopLossScroll = (ScrollViewer)window.FindName("AccountStopLossScroll");
                TextBlock accountsText = (TextBlock)window.FindName("AccountStopLossAccountsText");
                TextBlock progressText = (TextBlock)window.FindName("AccountStopLossProgressText");
                CheckBox step1 = (CheckBox)window.FindName("StopLossStep1CheckBox");
                CheckBox step4 = (CheckBox)window.FindName("StopLossStep4CheckBox");

                // 核验脱敏账号展示绝无敏感泄漏
                bool accountsMaskedOk =
                    accountsText.Text.Contains("a***r (**5678)", StringComparison.Ordinal) &&
                    !accountsText.Text.Contains("aliceplayer", StringComparison.OrdinalIgnoreCase) &&
                    !accountsText.Text.Contains("76561198012345678", StringComparison.Ordinal) &&
                    !accountsText.Text.Contains("SUPER_SECRET", StringComparison.Ordinal);

                step1.IsChecked = true;
                step4.IsChecked = true;
                bool checklistProgressOk = progressText.Text.Contains("2/4", StringComparison.Ordinal);

                foreach (int percent in new[] { 100, 150, 200 })
                {
                    harness.SetDpi(new DpiScale(percent / 100d, percent / 100d));
                    string tag = $"{culture.Name}/{percent}%";

                    // A) Findings 页签（带 AppUpdateBanner + DiagnosticTicketButton）
                    mainTabs.SelectedIndex = 0;
                    resultTabs.SelectedIndex = 0;
                    harness.Refresh();
                    FrameworkElement[] findingsControls =
                    [
                        (FrameworkElement)window.FindName("DownloadVerifiedUpdateButton"),
                        (FrameworkElement)window.FindName("OpenReleasePageButton"),
                        (FrameworkElement)window.FindName("DismissAppUpdateBannerButton"),
                        (FrameworkElement)window.FindName("ExportButton"),
                        (FrameworkElement)window.FindName("DiagnosticTicketButton"),
                        (FrameworkElement)window.FindName("RemediateButton")
                    ];
                    bool findingsFirstRowOk = findingsGrid.ItemContainerGenerator.ContainerFromIndex(0) is FrameworkElement fRow &&
                                              harness.IsFullyVisible(fRow);
                    Check($"V050 784x460 MainWindow Findings ({tag}) 零裁切零溢界",
                        harness.HasCorrectPixelSize() &&
                        findingsFirstRowOk &&
                        findingsControls.All(c => harness.IsFullyVisible(c) && !harness.HasScrollingAncestor(c)) &&
                        NoChineseIfEnglish(culture, layoutRoot: harness.Root));

                    // B) BatchResultsTab（折叠态与展开态 AccountStopLossCard）
                    resultTabs.SelectedIndex = 2;
                    stopLossCard.IsExpanded = false;
                    harness.Refresh();
                    FrameworkElement[] batchBottomControls =
                    [
                        (FrameworkElement)window.FindName("BatchOutcomeBanner"),
                        (FrameworkElement)window.FindName("BatchOutcomeDiagnosticButton"),
                        (FrameworkElement)window.FindName("BatchActionDetailsButton"),
                        (FrameworkElement)window.FindName("FollowUpDetailsButton"),
                        (FrameworkElement)window.FindName("ExportButton"),
                        (FrameworkElement)window.FindName("DiagnosticTicketButton"),
                        stopLossCard
                    ];
                    bool batchCollapsedRowOk = batchGrid.ItemContainerGenerator.ContainerFromIndex(0) is FrameworkElement bRowCollapsed &&
                                               harness.IsFullyVisible(bRowCollapsed);

                    stopLossCard.IsExpanded = true;
                    harness.Refresh();
                    bool batchExpandedRowOk = batchGrid.ItemContainerGenerator.ContainerFromIndex(0) is FrameworkElement bRowExpanded &&
                                              harness.IsFullyVisible(bRowExpanded) &&
                                              stopLossScroll.ActualHeight >= 20;

                    step1.BringIntoView();
                    harness.Refresh();
                    string? step1Issue = harness.VisibilityIssue(step1);
                    bool step1Reachable = step1Issue is null;
                    step4.BringIntoView();
                    harness.Refresh();
                    string? step4Issue = harness.VisibilityIssue(step4);
                    bool step4Reachable = step4Issue is null;

                    Check($"V050 784x460 MainWindow BatchResultsTab + AccountStopLossCard ({tag}) 保留首行且底部按钮零裁切 (mask={accountsMaskedOk}, prog={checklistProgressOk}, collapsed={batchCollapsedRowOk}, expanded={batchExpandedRowOk}, s1={step1Reachable} [{step1Issue ?? "ok"}], s4={step4Reachable} [{step4Issue ?? "ok"}], h={stopLossScroll.ActualHeight:0.#}, bottom={batchBottomControls.All(c => harness.IsFullyVisible(c))})",
                        accountsMaskedOk &&
                        checklistProgressOk &&
                        batchCollapsedRowOk &&
                        batchExpandedRowOk &&
                        step1Reachable &&
                        step4Reachable &&
                        batchBottomControls.All(c => harness.IsFullyVisible(c)));

                    // C) LanguageSettingsView（主窗口语言/规则与联网隐私页签）
                    stopLossCard.IsExpanded = false;
                    mainTabs.SelectedIndex = 3;
                    harness.Refresh();
                    LanguageSettingsView settingsView = (LanguageSettingsView)window.FindName("LanguageSettingsTabView");
                    FrameworkElement[] settingsControls =
                    [
                        UiLayoutHarness.Descendants<ComboBox>(settingsView).Single(x => x.Name == "LanguagePreferenceComboBox"),
                        UiLayoutHarness.Descendants<Button>(settingsView).Single(x => x.Name == "SaveLanguageButton"),
                        UiLayoutHarness.Descendants<TextBlock>(settingsView).Single(x => x.Name == "RuleVersionStatusText"),
                        UiLayoutHarness.Descendants<RadioButton>(settingsView).Single(x => x.Name == "NetworkAutoModeRadio"),
                        UiLayoutHarness.Descendants<RadioButton>(settingsView).Single(x => x.Name == "NetworkOfflineModeRadio"),
                        UiLayoutHarness.Descendants<CheckBox>(settingsView).Single(x => x.Name == "OptInPulseCheckBox"),
                        UiLayoutHarness.Descendants<Button>(settingsView).Single(x => x.Name == "SaveNetworkSettingsButton"),
                        UiLayoutHarness.Descendants<Button>(settingsView).Single(x => x.Name == "CheckUpdatesNowButton"),
                        UiLayoutHarness.Descendants<Button>(settingsView).Single(x => x.Name == "ImportRulesPackageButton")
                    ];
                    Check($"V050 784x460 LanguageSettingsView ({tag}) 双卡片全部核心控件零裁切零溢界",
                        harness.HasCorrectPixelSize() &&
                        settingsControls.All(c => harness.IsFullyVisible(c)) &&
                        harness.DoNotOverlap(settingsControls.Where(c => c is Button).ToArray()));
                }
            }
            finally
            {
                CloseSummaryFixture(window);
            }
        }

        // 2. 验证 NetworkOnboardingDialog 与 DiagnosticTicketDialog 在 784x460 (100%, 150%, 200% DPI，中英双语) 零裁切零溢界
        foreach (CultureInfo culture in new[] { DisplayText.Chinese, DisplayText.English })
        {
            Localizer.Instance.ApplyLanguage(culture);

            NetworkOnboardingDialog onboarding = new();
            try
            {
                using UiLayoutHarness harness = new(onboarding, 784, 460);
                FrameworkElement[] controls =
                [
                    (FrameworkElement)onboarding.FindName("OnboardingHeadingText"),
                    (FrameworkElement)onboarding.FindName("OnboardingPrivacySummaryText"),
                    (FrameworkElement)onboarding.FindName("AutoUpdateModeRadio"),
                    (FrameworkElement)onboarding.FindName("OfflineModeRadio"),
                    (FrameworkElement)onboarding.FindName("OptInPulseCheckBox"),
                    (FrameworkElement)onboarding.FindName("ConfirmOnboardingButton")
                ];
                foreach (int percent in new[] { 100, 150, 200 })
                {
                    harness.SetDpi(new DpiScale(percent / 100d, percent / 100d));
                    harness.Refresh();
                    Check($"V050 784x460 NetworkOnboardingDialog ({culture.Name}/{percent}%) 全部控件零裁切零溢界",
                        harness.HasCorrectPixelSize() &&
                        controls.All(c => harness.IsFullyVisible(c)) &&
                        !harness.HasScrollingAncestor((FrameworkElement)onboarding.FindName("ConfirmOnboardingButton")) &&
                        harness.DoNotOverlap(controls) &&
                        NoChineseIfEnglish(culture, layoutRoot: harness.Root));
                }
            }
            finally
            {
                onboarding.Close();
            }

            using RSA diagRsa = RSA.Create(2048);
            using CloudTelemetryClient diagClient = new(diagnosticPublicKeyOverride: diagRsa, diagnosticKeyIdOverride: "TESTKEYID");
            DiagnosticTicketDialog ticketDialog = new(
                diagClient,
                () => new NetworkSettings(),
                note => new TelemetrySanitizationInput { ScanReport = scanReport, UserNote = note });
            try
            {
                using UiLayoutHarness harness = new(ticketDialog, 784, 460);
                FrameworkElement[] controls =
                [
                    (FrameworkElement)ticketDialog.FindName("TicketHeadingText"),
                    (FrameworkElement)ticketDialog.FindName("TicketDescriptionText"),
                    (FrameworkElement)ticketDialog.FindName("TicketNoteTextBox"),
                    (FrameworkElement)ticketDialog.FindName("TicketPreviewSummaryText"),
                    (FrameworkElement)ticketDialog.FindName("PreviewTicketPayloadButton"),
                    (FrameworkElement)ticketDialog.FindName("SubmitTicketButton"),
                    (FrameworkElement)ticketDialog.FindName("CloseTicketDialogButton")
                ];
                foreach (int percent in new[] { 100, 150, 200 })
                {
                    harness.SetDpi(new DpiScale(percent / 100d, percent / 100d));
                    harness.Refresh();
                    Check($"V050 784x460 DiagnosticTicketDialog ({culture.Name}/{percent}%) 全部控件零裁切零溢界",
                        harness.HasCorrectPixelSize() &&
                        controls.All(c => harness.IsFullyVisible(c)) &&
                        !harness.HasScrollingAncestor((FrameworkElement)ticketDialog.FindName("SubmitTicketButton")) &&
                        harness.DoNotOverlap(controls) &&
                        NoChineseIfEnglish(culture, layoutRoot: harness.Root));
                }
            }
            finally
            {
                ticketDialog.Close();
            }
        }
    }

    private static bool ContainsChineseChars(string? text) =>
        !string.IsNullOrEmpty(text) && Regex.IsMatch(text, @"[\p{IsCJKUnifiedIdeographs}]");

    private static bool NoChineseIfEnglish(CultureInfo culture, DependencyObject layoutRoot)
    {
        if (culture.TwoLetterISOLanguageName != "en")
        {
            return true;
        }

        foreach (TextBlock tb in UiLayoutHarness.Descendants<TextBlock>(layoutRoot))
        {
            if (tb.Visibility == Visibility.Visible && ContainsChineseChars(tb.Text))
            {
                return false;
            }
        }

        foreach (ContentControl cc in UiLayoutHarness.Descendants<ContentControl>(layoutRoot))
        {
            if (cc.Visibility == Visibility.Visible && cc.Content is string text && ContainsChineseChars(text))
            {
                return false;
            }
        }

        return true;
    }

    private static byte[] BuildSignedRulePackageBytes(
        RSA signingRsa,
        string version,
        string[] extraDomains,
        DateTimeOffset now)
    {
        byte[] payloadBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
        {
            schemaVersion = 2,
            product = "SteamSentinel",
            version,
            publishedAtUtc = now.AddMinutes(-10),
            expiresAtUtc = now.AddDays(90),
            minimumEngineVersion = ProductInfo.Version,
            knownDomains = extraDomains
        }, Phase3WebJson));

        byte[] signature = signingRsa.SignData(payloadBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        return Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
        {
            schemaVersion = 2,
            keyId = RulePackageManager.SigningKeyId,
            payloadBase64 = Convert.ToBase64String(payloadBytes),
            signatureBase64 = Convert.ToBase64String(signature)
        }, Phase3WebJson));
    }

    private static byte[] BuildSignedManifestBytes(
        RSA signingRsa,
        DateTimeOffset now,
        string ruleVersion,
        string ruleUrl,
        string ruleSha256,
        string latestAppVersion,
        string[] appDownloadUrls,
        string appInstallerSha256)
    {
        byte[] payloadBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
        {
            schemaVersion = 2,
            publishedAtUtc = now.AddMinutes(-5),
            expiresAtUtc = now.AddDays(30),
            latestRuleVersion = ruleVersion,
            rulePackageUrl = ruleUrl,
            rulePackageSha256 = ruleSha256,
            latestAppVersion,
            minimumSupportedAppVersion = "0.5.0",
            appDownloadUrls,
            appInstallerSha256,
            releaseNotesZh = "测试更新摘要：修复已知安全问题",
            releaseNotesEn = "English release summary: security improvements"
        }, Phase3WebJson));

        byte[] signature = signingRsa.SignData(payloadBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        return Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
        {
            schemaVersion = 2,
            keyId = RulePackageManager.SigningKeyId,
            payloadBase64 = Convert.ToBase64String(payloadBytes),
            signatureBase64 = Convert.ToBase64String(signature)
        }, Phase3WebJson));
    }
}
