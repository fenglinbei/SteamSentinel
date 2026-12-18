using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Reflection.PortableExecutable;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Windows;
using SteamSentinel.App;
using SteamSentinel.App.Services;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Rules;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    /// <summary>
    /// Step 1 免打开发布页升级优化专项测试套件：
    /// 覆盖 AuthenticodeVerifier 句柄绑定与仅未受信根(0x800B0109)识别、
    /// OnlineUpdateService 指纹固定放行与防篡改隔离删除、MainWindow 静默参数与优雅退场、
    /// 以及 Nginx 限速直链与运维/测试脚本契约核验。
    /// </summary>
    private static async Task TestV050UpdaterPinningAsync(string root)
    {
        string workDir = Path.Combine(root, "v050-updater-pinning-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(workDir);

        try
        {
            (string signedExePath, string ephemeralThumbprint, string ephemeralSubject) =
                CreateEphemeralUntrustedSignedPe(workDir);

            TestAuthenticodeVerifierPinningAndTamper(workDir, signedExePath, ephemeralThumbprint, ephemeralSubject);
            await TestOnlineUpdateServicePinningAsync(workDir, signedExePath, ephemeralThumbprint);
            await TestMainWindowSilentLaunchAndShutdownAsync(workDir, signedExePath, ephemeralThumbprint);
            TestUpdaterDeploymentAndScriptContracts();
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
                // 隔离临时目录清理异常不影响自检结果归集。
            }
        }
    }

    private static void TestAuthenticodeVerifierPinningAndTamper(
        string workDir,
        string ephemeralSignedExe,
        string expectedThumbprint,
        string expectedSubject)
    {
        // 1. InterpretOfflineResult 仅对 0x800B0109 设置 IsUntrustedRootOnly = true，严禁放宽显式不信任或篡改错误码。
        SignatureResult resValid = AuthenticodeVerifier.InterpretOfflineResult(0);
        SignatureResult resUntrustedRoot = AuthenticodeVerifier.InterpretOfflineResult(unchecked((int)0x800B0109));
        SignatureResult resDistrusted = AuthenticodeVerifier.InterpretOfflineResult(unchecked((int)0x800B0111));
        SignatureResult resSubjectNotTrusted = AuthenticodeVerifier.InterpretOfflineResult(unchecked((int)0x800B0004));
        SignatureResult resBadDigest = AuthenticodeVerifier.InterpretOfflineResult(unchecked((int)0x80096010));
        SignatureResult resUnsigned = AuthenticodeVerifier.InterpretOfflineResult(unchecked((int)0x800B0100));

        Check("V050 Authenticode InterpretOfflineResult 仅将 0x800B0109 标记为 IsUntrustedRootOnly",
            resValid is { Status: SignatureStatus.Valid, IsUntrustedRootOnly: false } &&
            resUntrustedRoot is { Status: SignatureStatus.Untrusted, IsUntrustedRootOnly: true } &&
            resDistrusted is { Status: SignatureStatus.Untrusted, IsUntrustedRootOnly: false } &&
            resSubjectNotTrusted is { Status: SignatureStatus.Untrusted, IsUntrustedRootOnly: false } &&
            resBadDigest is { Status: SignatureStatus.HashMismatch, IsUntrustedRootOnly: false } &&
            resUnsigned is { Status: SignatureStatus.Unsigned, IsUntrustedRootOnly: false });

        // 2. 真实微软签名 PE 副本验证 Valid + SignerThumbprint / SignerSubject。
        string signedDotnetCopy = Path.Combine(workDir, "dotnet-valid-copy.exe");
        File.Copy(ResolveSignedDotnetHostPath(), signedDotnetCopy, overwrite: true);
        SignatureResult validSig;
        using (FileStream fs = new(signedDotnetCopy, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            validSig = AuthenticodeVerifier.VerifyOffline(signedDotnetCopy, fs.SafeFileHandle);
        }

        Check("V050 Authenticode VerifyOffline 对有效签名补充 40 位十六进制 SignerThumbprint 且非 IsUntrustedRootOnly",
            validSig.Status == SignatureStatus.Valid &&
            !validSig.IsUntrustedRootOnly &&
            !validSig.IsValveSigner &&
            !string.IsNullOrWhiteSpace(validSig.SignerSubject) &&
            !string.IsNullOrWhiteSpace(validSig.SignerThumbprint) &&
            validSig.SignerThumbprint.Length == 40 &&
            validSig.SignerThumbprint.All(char.IsAsciiHexDigit));

        // 3. 真实一次性自签未受信 PE（零宿主机证书库污染）：锁定句柄与路径调用均准确返回 0x800B0109 叶证书信息。
        SignatureResult handleBoundResult;
        using (FileStream fs = new(ephemeralSignedExe, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            handleBoundResult = AuthenticodeVerifier.VerifyOffline(ephemeralSignedExe, fs.SafeFileHandle);
        }
        SignatureResult pathOnlyResult = AuthenticodeVerifier.VerifyOffline(ephemeralSignedExe);

        Check("V050 Authenticode VerifyOffline 从锁定 StateData 提取自签未受信叶证书指纹与主题",
            handleBoundResult.Status == SignatureStatus.Untrusted &&
            handleBoundResult.IsUntrustedRootOnly &&
            !handleBoundResult.IsValveSigner &&
            string.Equals(handleBoundResult.SignerThumbprint, expectedThumbprint, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(handleBoundResult.SignerSubject, expectedSubject, StringComparison.Ordinal) &&
            pathOnlyResult.Status == SignatureStatus.Untrusted &&
            pathOnlyResult.IsUntrustedRootOnly &&
            string.Equals(pathOnlyResult.SignerThumbprint, expectedThumbprint, StringComparison.OrdinalIgnoreCase));

        // 4. 篡改自签 PE 字节后必须返回 HashMismatch 且绝不携带 IsUntrustedRootOnly 或签名指纹。
        string tamperedCopy = Path.Combine(workDir, "ephemeral-tampered.exe");
        File.Copy(ephemeralSignedExe, tamperedCopy, overwrite: true);
        FlipSinglePeSectionByte(tamperedCopy);

        SignatureResult tamperedResult;
        using (FileStream fs = new(tamperedCopy, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            tamperedResult = AuthenticodeVerifier.VerifyOffline(tamperedCopy, fs.SafeFileHandle);
        }

        Check("V050 Authenticode 篡改自签 PE 摘要返回 HashMismatch 且清除 IsUntrustedRootOnly 与指纹",
            tamperedResult.Status == SignatureStatus.HashMismatch &&
            !tamperedResult.IsUntrustedRootOnly &&
            tamperedResult.SignerThumbprint is null &&
            tamperedResult.SignerSubject is null &&
            !tamperedResult.IsValveSigner);
    }

    private static async Task TestOnlineUpdateServicePinningAsync(
        string workDir,
        string ephemeralSignedExe,
        string ephemeralThumbprint)
    {
        using RSA ruleRsa = RSA.Create(2048);
        using RSA rulePub = RSA.Create();
        rulePub.ImportParameters(ruleRsa.ExportParameters(false));
        DateTimeOffset fixedNow = new(2026, 12, 17, 3, 0, 0, TimeSpan.Zero);

        byte[] signedExeBytes = await File.ReadAllBytesAsync(ephemeralSignedExe);
        string signedExeSha = Convert.ToHexString(SHA256.HashData(signedExeBytes));

        byte[] tamperedExeBytes = (byte[])signedExeBytes.Clone();
        string tamperedPath = Path.Combine(workDir, "ephemeral-tampered-dl.exe");
        await File.WriteAllBytesAsync(tamperedPath, tamperedExeBytes);
        FlipSinglePeSectionByte(tamperedPath);
        tamperedExeBytes = await File.ReadAllBytesAsync(tamperedPath);
        string tamperedExeSha = Convert.ToHexString(SHA256.HashData(tamperedExeBytes));

        byte[] unsignedPeBytes = CreateV0117PeHeader();
        string unsignedPeSha = Convert.ToHexString(SHA256.HashData(unsignedPeBytes));

        int scenario = 0; // 0=自签PE, 1=篡改PE, 2=无签名PE
        await using LoopbackHttpTestServer server = new(ctx =>
        {
            if (ctx.Path == "/v1/updates/installers/SteamSentinel-0.6.0-setup.exe")
            {
                byte[] body = scenario switch
                {
                    1 => tamperedExeBytes,
                    2 => unsignedPeBytes,
                    _ => signedExeBytes
                };
                return LoopbackResponse.Bytes(200, "application/octet-stream", body);
            }
            return LoopbackResponse.NotFound();
        });

        RemoteUpdateManifest BuildLoopbackManifest(string appSha256) =>
            new(
                SchemaVersion: 2,
                PublishedAtUtc: fixedNow.AddMinutes(-5),
                ExpiresAtUtc: fixedNow.AddDays(30),
                LatestRuleVersion: "2099.12.24.1",
                RulePackageUrl: "https://sentinel.yoxu.me/v1/updates/rules/2099.12.24.1.srules",
                RulePackageSha256: new string('1', 64),
                LatestAppVersion: "0.6.0",
                MinimumSupportedAppVersion: "0.5.0",
                AppDownloadUrls: [$"{server.BaseUrl}/v1/updates/installers/SteamSentinel-0.6.0-setup.exe"],
                AppInstallerSha256: appSha256,
                ReleaseNotesZh: "测试说明",
                ReleaseNotesEn: "Test notes");

        RemoteUpdateManifest signedManifest = BuildLoopbackManifest(signedExeSha);
        RemoteUpdateManifest tamperedManifest = BuildLoopbackManifest(tamperedExeSha);
        RemoteUpdateManifest unsignedManifest = BuildLoopbackManifest(unsignedPeSha);

        byte[] signedHttpsManifestBytes = BuildSignedManifestBytes(
            ruleRsa,
            fixedNow,
            "2099.12.24.1",
            "https://sentinel.yoxu.me/v1/updates/rules/2099.12.24.1.srules",
            new string('1', 64),
            "0.6.0",
            ["https://sentinel.yoxu.me/v1/updates/installers/SteamSentinel-0.6.0-setup.exe"],
            signedExeSha);
        RemoteUpdateManifest verifiedHttpsManifest = RulePackageManager.VerifyRemoteUpdateManifest(
            signedHttpsManifestBytes,
            rulePub,
            fixedNow);

        // 1. 真实 Loopback + 真实 AuthenticodeVerifier：SHA-256 与固定指纹匹配的自签 PE 放行落地。
        string pinnedPassDir = Path.Combine(workDir, "dl-pinned-pass");
        using OnlineUpdateService pinnedService = new(
            httpMessageHandler: null,
            pinnedInstallerThumbprint: ephemeralThumbprint.ToLowerInvariant());
        VerifiedInstallerDownload pinnedDownload = await pinnedService.DownloadVerifiedInstallerAsync(
            signedManifest,
            pinnedPassDir,
            progress: null,
            CancellationToken.None);

        Check("V050 OnlineUpdateService 真实自签未受信根 PE 在 SHA-256 与固定指纹双匹配时放行",
            File.Exists(pinnedDownload.FilePath) &&
            pinnedDownload.Sha256 == signedExeSha &&
            pinnedDownload.Signature.Status == SignatureStatus.Untrusted &&
            pinnedDownload.Signature.IsUntrustedRootOnly &&
            string.Equals(pinnedDownload.Signature.SignerThumbprint, ephemeralThumbprint, StringComparison.OrdinalIgnoreCase) &&
            Directory.GetFiles(pinnedPassDir, "*.tmp").Length == 0);

        // 2. 默认构造固定为 RulePackageManager.SigningKeyId，不匹配一次性自签指纹时必须抛 SecurityException 并删除临时文件。
        string defaultMismatchDir = Path.Combine(workDir, "dl-default-mismatch");
        using OnlineUpdateService defaultPinnedService = new();
        bool defaultMismatchRejected = await ThrowsSecurityAsync(() =>
            defaultPinnedService.DownloadVerifiedInstallerAsync(signedManifest, defaultMismatchDir, null, CancellationToken.None));

        Check("V050 OnlineUpdateService 默认固定项目 SigningKeyId 拒绝异源未受信自签包并清理文件",
            defaultMismatchRejected &&
            Directory.GetFiles(defaultMismatchDir, "*", SearchOption.AllDirectories).Length == 0);

        // 3. 即使清单 SHA-256 指向篡改 PE 或无签名 PE，真实 AuthenticodeVerifier 必须拒绝并删除临时文件。
        scenario = 1;
        string realTamperDir = Path.Combine(workDir, "dl-real-tampered");
        bool realTamperedRejected = await ThrowsSecurityAsync(() =>
            pinnedService.DownloadVerifiedInstallerAsync(tamperedManifest, realTamperDir, null, CancellationToken.None));

        scenario = 2;
        string realUnsignedDir = Path.Combine(workDir, "dl-real-unsigned");
        bool realUnsignedRejected = await ThrowsSecurityAsync(() =>
            pinnedService.DownloadVerifiedInstallerAsync(unsignedManifest, realUnsignedDir, null, CancellationToken.None));

        // 4. 下载字节与清单 SHA-256 不一致（HashMismatch）必须在验签前拒绝并删临时文件。
        scenario = 1;
        string manifestHashMismatchDir = Path.Combine(workDir, "dl-manifest-hash-mismatch");
        bool manifestHashMismatchRejected = false;
        try
        {
            _ = await pinnedService.DownloadVerifiedInstallerAsync(signedManifest, manifestHashMismatchDir, null, CancellationToken.None);
        }
        catch (InvalidDataException)
        {
            manifestHashMismatchRejected = true;
        }

        Check("V050 OnlineUpdateService 真实拦截篡改/无签名/清单哈希不符安装器且零临时残留",
            realTamperedRejected &&
            realUnsignedRejected &&
            manifestHashMismatchRejected &&
            Directory.GetFiles(realTamperDir, "*", SearchOption.AllDirectories).Length == 0 &&
            Directory.GetFiles(realUnsignedDir, "*", SearchOption.AllDirectories).Length == 0 &&
            Directory.GetFiles(manifestHashMismatchDir, "*", SearchOption.AllDirectories).Length == 0);

        // 5. 签名校验委托矩阵：Valid 与默认 SigningKeyId 的 IsUntrustedRootOnly 放行，其余全部拦截并清理。
        scenario = 0;
        byte[] dummyBytes = signedExeBytes;
        Phase3MockHttpHandler mockHandler = new(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(dummyBytes)
        });
        using OnlineUpdateService matrixSvc = new(mockHandler);

        string mockValidDir = Path.Combine(workDir, "mock-valid");
        VerifiedInstallerDownload validMockDl = await matrixSvc.DownloadVerifiedInstallerAsync(
            verifiedHttpsManifest,
            mockValidDir,
            null,
            (_, _) => new SignatureResult(SignatureStatus.Valid, "Mock valid signer"),
            CancellationToken.None);

        string mockPinnedDefaultDir = Path.Combine(workDir, "mock-pinned-default");
        VerifiedInstallerDownload pinnedDefaultMockDl = await matrixSvc.DownloadVerifiedInstallerAsync(
            verifiedHttpsManifest,
            mockPinnedDefaultDir,
            null,
            (_, _) => new SignatureResult(SignatureStatus.Untrusted, "Untrusted root only")
            {
                IsUntrustedRootOnly = true,
                SignerThumbprint = RulePackageManager.SigningKeyId.ToLowerInvariant()
            },
            CancellationToken.None);

        (string Name, SignatureResult Result)[] rejectedCases =
        [
            ("ExplicitDistrust-0x800B0111", new SignatureResult(SignatureStatus.Untrusted, "Distrusted")
            {
                IsUntrustedRootOnly = false,
                SignerThumbprint = RulePackageManager.SigningKeyId
            }),
            ("WrongThumbprint", new SignatureResult(SignatureStatus.Untrusted, "Wrong pin")
            {
                IsUntrustedRootOnly = true,
                SignerThumbprint = new string('B', 40)
            }),
            ("NullThumbprint", new SignatureResult(SignatureStatus.Untrusted, "Missing thumbprint")
            {
                IsUntrustedRootOnly = true,
                SignerThumbprint = null
            }),
            ("HashMismatch", new SignatureResult(SignatureStatus.HashMismatch, "Bad digest")),
            ("Unsigned", new SignatureResult(SignatureStatus.Unsigned, "Unsigned")),
            ("Invalid", new SignatureResult(SignatureStatus.Invalid, "Invalid")),
            ("Error", new SignatureResult(SignatureStatus.Error, "Error")),
            ("Unavailable", new SignatureResult(SignatureStatus.Unavailable, "Unavailable"))
        ];

        bool allRejectedCleanly = true;
        foreach ((string name, SignatureResult sigResult) in rejectedCases)
        {
            string caseDir = Path.Combine(workDir, "mock-reject-" + name);
            bool threwSecurity = await ThrowsSecurityAsync(() =>
                matrixSvc.DownloadVerifiedInstallerAsync(verifiedHttpsManifest, caseDir, null, (_, _) => sigResult, CancellationToken.None));
            if (!threwSecurity || Directory.GetFiles(caseDir, "*", SearchOption.AllDirectories).Length != 0)
            {
                allRejectedCleanly = false;
            }
        }

        Check("V050 OnlineUpdateService 签名策略矩阵精准放行 Valid 与默认固定指纹并严拒其余全部异常状态",
            File.Exists(validMockDl.FilePath) &&
            File.Exists(pinnedDefaultMockDl.FilePath) &&
            allRejectedCleanly);
    }

    private static async Task TestMainWindowSilentLaunchAndShutdownAsync(
        string workDir,
        string ephemeralSignedExe,
        string ephemeralThumbprint)
    {
        ProcessStartInfo staticPsi = MainWindow.BuildInstallerLaunchStartInfo(@"C:\Temp\SteamSentinel-0.5.0-setup.exe");
        Check("V050 MainWindow.BuildInstallerLaunchStartInfo 严格使用 UseShellExecute 与静默更新参数",
            staticPsi.UseShellExecute &&
            staticPsi.FileName == @"C:\Temp\SteamSentinel-0.5.0-setup.exe" &&
            staticPsi.Arguments == "/SP- /SILENT /CLOSEAPPLICATIONS /NORESTART");

        using RSA ruleRsa = RSA.Create(2048);
        using RSA rulePub = RSA.Create();
        rulePub.ImportParameters(ruleRsa.ExportParameters(false));
        DateTimeOffset fixedNow = new(2026, 12, 17, 3, 10, 0, TimeSpan.Zero);

        byte[] signedExeBytes = await File.ReadAllBytesAsync(ephemeralSignedExe);
        string signedExeSha = Convert.ToHexString(SHA256.HashData(signedExeBytes));
        byte[] pkgBytes = BuildSignedRulePackageBytes(ruleRsa, "2099.12.25.1", ["pinning-ui.invalid"], fixedNow);
        string pkgSha = Convert.ToHexString(SHA256.HashData(pkgBytes));

        const string ruleUrl = "https://sentinel.yoxu.me/v1/updates/rules/2099.12.25.1.srules";
        const string installerUrl = "https://sentinel.yoxu.me/v1/updates/installers/SteamSentinel-0.6.0-setup.exe";
        byte[] manifestBytes = BuildSignedManifestBytes(
            ruleRsa,
            fixedNow,
            "2099.12.25.1",
            ruleUrl,
            pkgSha,
            "0.6.0",
            [installerUrl],
            signedExeSha);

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
                ByteArrayContent content = new(signedExeBytes);
                content.Headers.ContentLength = signedExeBytes.Length;
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
            }
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        string netPath = Path.Combine(workDir, "ui-pinning-net.json");
        NetworkSettingsStore.Save(new NetworkSettings
        {
            OnboardingCompleted = true,
            UpdateMode = NetworkUpdateMode.AutoRulesAndNotifyApp,
            OptInAnonymousPulse = false
        }, netPath);

        string rulesDir = Path.Combine(workDir, "ui-pinning-rules");
        string stagingDir = Path.Combine(workDir, "ui-pinning-staging");
        string updatesDir = Path.Combine(workDir, "ui-pinning-updates");
        InMemoryRuleWatermarkStore watermark = new();

        using OnlineUpdateService updateService = new(
            handler,
            rulesDir,
            watermark,
            rulePub,
            () => fixedNow,
            currentAppVersionOverride: "0.5.0",
            tempDirectoryOverride: stagingDir,
            pinnedInstallerThumbprint: ephemeralThumbprint);

        await UiFixtureApplication.RunOnStaApplicationAsync(async app =>
        {
            using IDisposable clearCultureScope = DisplayText.UseApplicationCulture();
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
                Check("V050 MainWindow 后台更新检查识别可用安装包且测试运行态非阻塞",
                    bgResult is { AppUpdateAvailable: true } && !app.IsInteractiveRuntime);

                // 1. 用户确认安装且默认启动路径成功 -> 传入静默参数并触发优雅退场回调。
                ProcessStartInfo? capturedStartInfo = null;
                int shutdownCalls = 0;
                List<MessageBoxImage> alertIcons = [];
                VerifiedInstallerDownload? launchedResult = await window.DownloadAndLaunchVerifiedUpdateAsync(
                    updatesDir,
                    confirmLaunchInstaller: _ => true,
                    launchInstaller: null,
                    notifyDialog: (_, _, icon) => alertIcons.Add(icon),
                    CancellationToken.None,
                    startInstallerProcess: psi =>
                    {
                        capturedStartInfo = psi;
                        return true;
                    },
                    onInstallerLaunchedShutdown: () => shutdownCalls++);

                Check("V050 MainWindow 确认更新后默认通道传递 Inno 静默参数并触发优雅退场回调",
                    launchedResult is not null &&
                    alertIcons.Count == 0 &&
                    capturedStartInfo is not null &&
                    capturedStartInfo.UseShellExecute &&
                    capturedStartInfo.FileName == launchedResult.FilePath &&
                    capturedStartInfo.Arguments == "/SP- /SILENT /CLOSEAPPLICATIONS /NORESTART" &&
                    shutdownCalls == 1);

                // 2. 用户取消确认 -> 不启动安装器也不退出主窗口。
                bool cancelledStarted = false;
                int cancelledShutdowns = 0;
                VerifiedInstallerDownload? cancelledLaunch = await window.DownloadAndLaunchVerifiedUpdateAsync(
                    updatesDir,
                    confirmLaunchInstaller: _ => false,
                    launchInstaller: null,
                    notifyDialog: (_, _, icon) => alertIcons.Add(icon),
                    CancellationToken.None,
                    startInstallerProcess: _ =>
                    {
                        cancelledStarted = true;
                        return true;
                    },
                    onInstallerLaunchedShutdown: () => cancelledShutdowns++);

                Check("V050 MainWindow 用户拒绝确认时不启动安装器也不触发退场回调",
                    cancelledLaunch is not null &&
                    !cancelledStarted &&
                    cancelledShutdowns == 0);

                // 3. 拉起安装器失败（如 UAC 取消抛出 Win32Exception）-> 不触发退场回调且记录错误弹窗。
                int failedShutdowns = 0;
                alertIcons.Clear();
                VerifiedInstallerDownload? failedLaunch = await window.DownloadAndLaunchVerifiedUpdateAsync(
                    updatesDir,
                    confirmLaunchInstaller: _ => true,
                    launchInstaller: null,
                    notifyDialog: (_, _, icon) => alertIcons.Add(icon),
                    CancellationToken.None,
                    startInstallerProcess: _ => throw new Win32Exception(1223, "Canceled by user"),
                    onInstallerLaunchedShutdown: () => failedShutdowns++);

                Check("V050 MainWindow 拉起安装器抛异常时不触发退场回调并提示错误",
                    failedLaunch is null &&
                    failedShutdowns == 0 &&
                    alertIcons.Count == 1 &&
                    alertIcons[0] == MessageBoxImage.Error);
            }
            finally
            {
                CloseSummaryFixture(window);
            }
        });
    }

    private static void TestUpdaterDeploymentAndScriptContracts()
    {
        DirectoryInfo? cursor = new(AppContext.BaseDirectory);
        while (cursor is not null &&
               (!File.Exists(Path.Combine(cursor.FullName, "Directory.Build.props")) ||
                !File.Exists(Path.Combine(cursor.FullName, "SteamSentinel.slnx"))))
        {
            cursor = cursor.Parent;
        }

        Check("V050 Step1 部署与脚本契约可从测试目录定位仓库根目录", cursor is not null);
        if (cursor is null) return;

        string repo = cursor.FullName;
        string rateLimitConf = File.ReadAllText(Path.Combine(repo, "cloud", "SteamSentinel.CloudHub", "deploy", "nginx-steamsentinel-rate-limit.conf"));
        string siteConf = File.ReadAllText(Path.Combine(repo, "cloud", "SteamSentinel.CloudHub", "deploy", "nginx-sentinel.yoxu.me.conf"));
        string publishScript = File.ReadAllText(Path.Combine(repo, "scripts", "publish-rules.ps1"));
        string testLocalScript = File.ReadAllText(Path.Combine(repo, "scripts", "Test-Local.ps1"));

        Check("V050 Nginx 限速配置独立位于 conf.d 模板且不混入 server 块",
            rateLimitConf.Contains("limit_conn_zone $binary_remote_addr zone=ss_installer_conn:10m;", StringComparison.Ordinal) &&
            !rateLimitConf.Contains("server {", StringComparison.Ordinal));

        Check("V050 Nginx 站点配置新增限速直链与文件名正则校验并保留 /admin/ 404",
            siteConf.Contains("location ^~ /v1/updates/installers/", StringComparison.Ordinal) &&
            siteConf.Contains("alias /var/lib/steamsentinel-cloudhub/installers/;", StringComparison.Ordinal) &&
            siteConf.Contains("autoindex off;", StringComparison.Ordinal) &&
            siteConf.Contains("limit_conn ss_installer_conn 2;", StringComparison.Ordinal) &&
            siteConf.Contains("limit_rate_after 5m;", StringComparison.Ordinal) &&
            siteConf.Contains("limit_rate 1500k;", StringComparison.Ordinal) &&
            siteConf.Contains("default_type application/octet-stream;", StringComparison.Ordinal) &&
            siteConf.Contains("add_header Content-Disposition \"attachment\";", StringComparison.Ordinal) &&
            siteConf.Contains(@"-setup\.exe$", StringComparison.Ordinal) &&
            siteConf.Contains("location ^~ /admin/", StringComparison.Ordinal));

        Check("V050 publish-rules.ps1 支持 UploadInstaller 直链上传、留存清理与优先下载地址注入",
            publishScript.Contains("[switch]$UploadInstaller", StringComparison.Ordinal) &&
            publishScript.Contains("[int]$KeepInstallers = 2", StringComparison.Ordinal) &&
            publishScript.Contains(@"-setup\.exe$", StringComparison.Ordinal) &&
            publishScript.Contains("/v1/updates/installers/", StringComparison.Ordinal));

        Check("V050 Test-Local.ps1 在 L2 门禁默认阻止非管理员运行并提供 AllowNonElevated 显式开关",
            testLocalScript.Contains("[switch]$AllowNonElevated", StringComparison.Ordinal) &&
            testLocalScript.Contains("IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)", StringComparison.Ordinal));
    }

    private static (string SignedExePath, string Thumbprint, string Subject) CreateEphemeralUntrustedSignedPe(string workDir)
    {
        using RSA rsa = RSA.Create(2048);
        CertificateRequest request = new(
            "CN=SteamSentinel Ephemeral Pinning Test",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));

        using X509Certificate2 cert = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(7));

        string pfxPassword = Guid.NewGuid().ToString("N");
        string pfxPath = Path.Combine(workDir, "ephemeral-fixture.pfx");
        File.WriteAllBytes(pfxPath, cert.Export(X509ContentType.Pfx, pfxPassword));

        string exePath = Path.Combine(workDir, "ephemeral-untrusted-setup.exe");
        File.Copy(ResolveSignedDotnetHostPath(), exePath, overwrite: true);

        string signScriptPath = Path.Combine(workDir, "sign-ephemeral.ps1");
        File.WriteAllText(signScriptPath, """
            $ErrorActionPreference = 'Stop'
            $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($env:SS_PFX_PATH, $env:SS_PFX_PASS)
            try {
                $sig = Set-AuthenticodeSignature -LiteralPath $env:SS_EXE_PATH -Certificate $cert -HashAlgorithm SHA256
                if ($null -eq $sig -or $sig.Status -eq 'HashMismatch') {
                    throw "Ephemeral signing failed: $($sig.Status)"
                }
            }
            finally {
                $cert.Dispose()
            }
            """, new UTF8Encoding(false));

        string powershellExe = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.System),
            @"WindowsPowerShell\v1.0\powershell.exe");

        ProcessStartInfo psi = new(powershellExe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        // 显式覆盖 PSModulePath，避免从 pwsh（如 GitHub Runner / PowerShell 7）拉起 powershell.exe 5.1 时无法加载 Microsoft.PowerShell.Security。
        string systemDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
        string programFilesDir = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        psi.Environment["PSModulePath"] = string.Join(Path.PathSeparator,
            Path.Combine(systemDir, "WindowsPowerShell", "v1.0", "Modules"),
            Path.Combine(programFilesDir, "WindowsPowerShell", "Modules"));
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-ExecutionPolicy");
        psi.ArgumentList.Add("Bypass");
        psi.ArgumentList.Add("-File");
        psi.ArgumentList.Add(signScriptPath);
        psi.Environment["SS_PFX_PATH"] = pfxPath;
        psi.Environment["SS_PFX_PASS"] = pfxPassword;
        psi.Environment["SS_EXE_PATH"] = exePath;

        using Process proc = Process.Start(psi)
            ?? throw new InvalidOperationException("无法启动 Windows PowerShell 执行临时夹具签名。");
        string stdout = proc.StandardOutput.ReadToEnd();
        string stderr = proc.StandardError.ReadToEnd();
        if (!proc.WaitForExit(30_000))
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            throw new TimeoutException("临时夹具签名脚本执行超时。");
        }
        if (proc.ExitCode != 0)
        {
            throw new InvalidOperationException($"临时夹具签名失败 ({proc.ExitCode}): {stderr}\n{stdout}");
        }

        return (exePath, cert.Thumbprint, cert.Subject);
    }

    private static string ResolveSignedDotnetHostPath()
    {
        string? dotnetRoot = Environment.GetEnvironmentVariable("DOTNET_ROOT");
        string? found = new[]
        {
            dotnetRoot is null ? null : Path.Combine(dotnetRoot, "dotnet.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe")
        }.FirstOrDefault(p => p is not null && File.Exists(p));

        return found ?? throw new FileNotFoundException("未在本机找到用于签名校验测试的 dotnet.exe 宿主文件。");
    }

    private static void FlipSinglePeSectionByte(string pePath)
    {
        long mutationOffset;
        using (FileStream input = File.OpenRead(pePath))
        using (PEReader pe = new(input))
        {
            var section = pe.PEHeaders.SectionHeaders.First(s => s.SizeOfRawData > 32 && s.PointerToRawData > 0);
            mutationOffset = section.PointerToRawData + 16;
        }

        using FileStream rw = new(pePath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        rw.Position = mutationOffset;
        int value = rw.ReadByte();
        if (value < 0)
        {
            throw new InvalidDataException("待篡改 PE 节偏移超出文件长度。");
        }
        rw.Position = mutationOffset;
        rw.WriteByte((byte)(value ^ 1));
        rw.Flush(flushToDisk: true);
    }

    private static async Task<bool> ThrowsSecurityAsync(Func<Task> action)
    {
        try
        {
            await action().ConfigureAwait(false);
            return false;
        }
        catch (SecurityException)
        {
            return true;
        }
    }
}
