using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using SteamSentinel.App.Services;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Rules;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Telemetry;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    private static readonly JsonSerializerOptions Phase3WebJson = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() }
    };

    /// <summary>
    /// Phase 3 客户端联网更新、配置持久化与云端诊断/匿名雷达服务测试套件。
    /// 全程采用隔离目录、内存水位线、Mock HttpMessageHandler 与原生 Loopback TcpListener，零宿主机污染。
    /// </summary>
    private static async Task TestV050Phase3ServicesAsync(string root)
    {
        string workDir = Path.Combine(root, "v050-p3-services-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(workDir);

        TestV050NetworkSettingsStore(workDir);
        await TestV050OnlineUpdateServiceAsync(workDir);
        await TestV050CloudTelemetryClientAsync(workDir);
        await TestV050Phase3LocalizationAndFailureSilenceAsync(workDir);
    }

    private static void TestV050NetworkSettingsStore(string workDir)
    {
        string settingsDir = Path.Combine(workDir, "settings");
        Directory.CreateDirectory(settingsDir);
        string settingsPath = Path.Combine(settingsDir, "network-settings.json");

        // 1. 缺省文件加载返回安全默认值：OptInAnonymousPulse 严格为 false，推荐模式 AutoRulesAndNotifyApp。
        NetworkSettings defaults = NetworkSettingsStore.Load(settingsPath);
        Check("V050 NetworkSettings 默认配置 OptInAnonymousPulse 严格关闭且默认推荐自动更新规则",
            !defaults.OnboardingCompleted &&
            defaults.UpdateMode == NetworkUpdateMode.AutoRulesAndNotifyApp &&
            !defaults.OptInAnonymousPulse &&
            defaults.ServiceBaseUrl == NetworkSettingsStore.DefaultServiceBaseUrl &&
            defaults.LastRuleSyncUtc is null &&
            defaults.LastKnownRemoteAppVersion is null);

        // 2. 原子写入与重新读取（含规范化尾部斜杠、可选状态字段及无残留 .tmp 文件）。
        DateTimeOffset syncTime = new(2026, 12, 13, 18, 0, 0, TimeSpan.Zero);
        NetworkSettings saved = new()
        {
            OnboardingCompleted = true,
            UpdateMode = NetworkUpdateMode.OfflineManualOnly,
            OptInAnonymousPulse = true,
            ServiceBaseUrl = "https://sentinel.yoxu.me/",
            LastRuleSyncUtc = syncTime,
            LastKnownRemoteAppVersion = "0.6.0"
        };
        NetworkSettingsStore.Save(saved, settingsPath);
        NetworkSettings reloaded = NetworkSettingsStore.Load(settingsPath);
        string[] leftoverTmp = Directory.GetFiles(settingsDir, "*.tmp");

        Check("V050 NetworkSettings 原子读写回环一致且无临时文件残留",
            reloaded.OnboardingCompleted &&
            reloaded.UpdateMode == NetworkUpdateMode.OfflineManualOnly &&
            reloaded.OptInAnonymousPulse &&
            reloaded.ServiceBaseUrl == "https://sentinel.yoxu.me" &&
            reloaded.LastRuleSyncUtc == syncTime &&
            reloaded.LastKnownRemoteAppVersion == "0.6.0" &&
            leftoverTmp.Length == 0);

        // 3. 允许测试用本机回环 HTTP，严厉拒绝非 HTTPS 非本地 URL 及带 UserInfo/Fragment/Query 地址。
        bool loopbackAccepted =
            NetworkSettingsStore.TryNormalizeServiceBaseUrl("http://127.0.0.1:19520/", out string loopbackNorm, out bool isLoopback1) &&
            isLoopback1 &&
            loopbackNorm == "http://127.0.0.1:19520" &&
            NetworkSettingsStore.TryNormalizeServiceBaseUrl("http://localhost:5000", out _, out bool isLoopback2) &&
            isLoopback2 &&
            NetworkSettingsStore.TryNormalizeServiceBaseUrl("http://[::1]:8080", out _, out bool isLoopback3) &&
            isLoopback3;

        string[] rejectedUrls =
        [
            "",
            "http://sentinel.yoxu.me",
            "http://example.com:8080",
            "http://192.168.1.10:8080",
            "http://127.0.0.1.evil.com",
            "ftp://sentinel.yoxu.me",
            "file:///C:/Windows/System32",
            "https://user:pass@sentinel.yoxu.me",
            "https://sentinel.yoxu.me#fragment",
            "https://sentinel.yoxu.me?token=1"
        ];

        bool unsafeUrlsRejected = rejectedUrls.All(badUrl =>
        {
            if (NetworkSettingsStore.TryNormalizeServiceBaseUrl(badUrl, out _, out _))
            {
                return false;
            }

            try
            {
                NetworkSettingsStore.Save(new NetworkSettings { ServiceBaseUrl = badUrl }, settingsPath);
                return false;
            }
            catch (InvalidDataException)
            {
                return true;
            }
        });

        Check("V050 NetworkSettings 仅放行 HTTPS 与本地回环 HTTP 并拒绝非安全 URL",
            loopbackAccepted && unsafeUrlsRejected);

        // 4. 拒绝超过 64 KiB 的畸形配置文件、重复键及未映射字段，Read() 安全回退关闭遥测。
        string oversizePath = Path.Combine(workDir, "oversize-network-settings.json");
        File.WriteAllText(oversizePath, new string(' ', NetworkSettingsStore.MaximumFileBytes + 32), Encoding.UTF8);
        bool oversizeRejected = false;
        try { _ = NetworkSettingsStore.Load(oversizePath); }
        catch (InvalidDataException) { oversizeRejected = true; }

        string badJsonPath = Path.Combine(workDir, "bad-network-settings.json");
        File.WriteAllText(badJsonPath, "{\"SchemaVersion\":1,\"OptInAnonymousPulse\":true,\"ExtraField\":1}", Encoding.UTF8);
        NetworkSettingsRead fallbackRead = NetworkSettingsStore.Read(badJsonPath);

        string dupKeyPath = Path.Combine(workDir, "dup-network-settings.json");
        File.WriteAllText(dupKeyPath, "{\"SchemaVersion\":1,\"OptInAnonymousPulse\":false,\"OptInAnonymousPulse\":true}", Encoding.UTF8);
        bool dupRejected = false;
        try { _ = NetworkSettingsStore.Load(dupKeyPath); }
        catch (InvalidDataException) { dupRejected = true; }

        Check("V050 NetworkSettings 拒绝超 64 KiB/重复键/未知字段并在损坏时安全回退关闭遥测",
            oversizeRejected &&
            dupRejected &&
            fallbackRead.Error == NetworkSettingsError.Invalid &&
            !fallbackRead.Settings.OptInAnonymousPulse);
    }

    private static async Task TestV050OnlineUpdateServiceAsync(string workDir)
    {
        using RSA ruleRsa = RSA.Create(2048);
        using RSA rulePub = RSA.Create();
        rulePub.ImportParameters(ruleRsa.ExportParameters(false));

        DateTimeOffset fixedNow = new(2026, 12, 13, 20, 0, 0, TimeSpan.Zero);

        byte[] SignEnvelope(byte[] payloadBytes, bool tamperSig = false)
        {
            byte[] signature = ruleRsa.SignData(payloadBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            if (tamperSig)
            {
                signature[0] ^= 0xFF;
            }

            var envelope = new
            {
                schemaVersion = 2,
                keyId = RulePackageManager.SigningKeyId,
                payloadBase64 = Convert.ToBase64String(payloadBytes),
                signatureBase64 = Convert.ToBase64String(signature)
            };
            return Encoding.UTF8.GetBytes(JsonSerializer.Serialize(envelope, Phase3WebJson));
        }

        byte[] BuildSignedRulePackage(string version, string extraDomain)
        {
            byte[] payloadBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
            {
                schemaVersion = 2,
                product = "SteamSentinel",
                version,
                publishedAtUtc = fixedNow.AddMinutes(-10),
                expiresAtUtc = fixedNow.AddDays(90),
                minimumEngineVersion = ProductInfo.Version,
                knownDomains = new[] { extraDomain }
            }, Phase3WebJson));
            return SignEnvelope(payloadBytes);
        }

        byte[] BuildSignedManifest(
            string ruleVersion,
            string ruleUrl,
            string ruleSha256,
            string latestAppVersion,
            string[] appUrls,
            string appSha256,
            bool tamperSig = false)
        {
            byte[] payloadBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
            {
                schemaVersion = 2,
                publishedAtUtc = fixedNow.AddMinutes(-5),
                expiresAtUtc = fixedNow.AddDays(30),
                latestRuleVersion = ruleVersion,
                rulePackageUrl = ruleUrl,
                rulePackageSha256 = ruleSha256,
                latestAppVersion,
                minimumSupportedAppVersion = "0.5.0",
                appDownloadUrls = appUrls,
                appInstallerSha256 = appSha256,
                releaseNotesZh = "发现新版规则与客户端安全更新",
                releaseNotesEn = "New rule definitions and application security update available"
            }, Phase3WebJson));
            return SignEnvelope(payloadBytes, tamperSig);
        }

        string rulesDir1 = Path.Combine(workDir, "rules-auto");
        string stagingDir = Path.Combine(workDir, "staging");
        InMemoryRuleWatermarkStore watermark = new();

        byte[] ruleV1Bytes = BuildSignedRulePackage("2099.12.14.1", "p3-test-domain-v1.invalid");
        string ruleV1Sha = Convert.ToHexString(SHA256.HashData(ruleV1Bytes));
        byte[] installerBytes = Encoding.UTF8.GetBytes("MZ-STEAM-SENTINEL-INSTALLER-FIXTURE-PAYLOAD");
        string installerSha = Convert.ToHexString(SHA256.HashData(installerBytes));

        const string ruleUrl1 = "https://sentinel.yoxu.me/v1/updates/rules/2099.12.14.1.srules";
        const string installerMirror1 = "https://mirror1.example.invalid/SteamSentinelSetup.exe";
        const string installerMirror2 = "https://mirror2.example.invalid/SteamSentinelSetup.exe";

        byte[] manifestBytes = BuildSignedManifest(
            "2099.12.14.1",
            ruleUrl1,
            ruleV1Sha,
            "0.6.0",
            [installerMirror1, installerMirror2],
            installerSha);

        // 1. 离线模式下非手动检查绝对零请求，手动检查可拉取清单并更新规则 + 识别应用更新。
        int requestCount = 0;
        bool sawCookieOrMachineHeader = false;
        Phase3MockHttpHandler autoHandler = new(req =>
        {
            Interlocked.Increment(ref requestCount);
            if (req.Headers.Contains("Cookie") ||
                req.Headers.Contains("User-Agent") ||
                req.Headers.ToString().Contains(Environment.MachineName, StringComparison.OrdinalIgnoreCase))
            {
                sawCookieOrMachineHeader = true;
            }

            if (req.RequestUri!.AbsoluteUri == "https://sentinel.yoxu.me/v1/updates/manifest.sjson")
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(manifestBytes)
                };
            }

            if (req.RequestUri.AbsoluteUri == ruleUrl1)
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(ruleV1Bytes)
                };
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using OnlineUpdateService updateService = new(
            autoHandler,
            rulesDir1,
            watermark,
            rulePub,
            () => fixedNow,
            currentAppVersionOverride: "0.5.0",
            tempDirectoryOverride: stagingDir);

        NetworkSettings offlineSettings = new()
        {
            UpdateMode = NetworkUpdateMode.OfflineManualOnly,
            OptInAnonymousPulse = false
        };
        UpdateCheckResult offlineResult = await updateService.CheckForUpdatesAsync(offlineSettings, CancellationToken.None);

        Check("V050 OnlineUpdateService 离线模式自动检查零请求直接跳过",
            offlineResult.Skipped &&
            offlineResult.Status == UpdateCheckStatus.SkippedOfflineMode &&
            requestCount == 0);

        NetworkSettings autoSettings = new()
        {
            UpdateMode = NetworkUpdateMode.AutoRulesAndNotifyApp,
            OptInAnonymousPulse = false
        };
        UpdateCheckResult autoResult = await updateService.CheckForUpdatesAsync(autoSettings, CancellationToken.None);
        ActiveRuleSnapshot activeAfterUpdate = RulePackageManager.LoadActive(
            machineDirectory: null,
            userDirectory: rulesDir1,
            watermarkStore: watermark,
            publicKey: rulePub,
            now: fixedNow);

        Check("V050 OnlineUpdateService 自动拉取验签 manifest 与 .srules 并热更新同时识别新版应用",
            autoResult.Status == UpdateCheckStatus.RulesUpdatedAndAppAvailable &&
            !autoResult.Skipped &&
            autoResult.RulesUpdated &&
            autoResult.CurrentRuleVersion == "2099.12.14.1" &&
            autoResult.AppUpdateAvailable &&
            autoResult.LatestAppVersion == "0.6.0" &&
            autoResult.AppDownloadUrls.SequenceEqual([installerMirror1, installerMirror2]) &&
            autoResult.AppInstallerSha256 == installerSha &&
            autoResult.ReleaseNotesZh!.Contains("规则", StringComparison.Ordinal) &&
            autoResult.ReleaseNotesEn!.Contains("security update", StringComparison.Ordinal) &&
            activeAfterUpdate.Metadata.Version == "2099.12.14.1" &&
            activeAfterUpdate.Rules.KnownDomains.Contains("p3-test-domain-v1.invalid") &&
            !sawCookieOrMachineHeader);

        // 2. 离线模式显式手动检查允许执行（且同版本规则不重复导入）。
        int beforeManualCount = requestCount;
        UpdateCheckResult manualOfflineResult = await updateService.CheckForUpdatesAsync(
            offlineSettings,
            isManualCheck: true,
            CancellationToken.None);

        Check("V050 OnlineUpdateService 离线模式显式手动检查可拉取清单并识别 AppUpdateAvailable",
            requestCount == beforeManualCount + 1 &&
            !manualOfflineResult.Skipped &&
            !manualOfflineResult.RulesUpdated &&
            manualOfflineResult.Status == UpdateCheckStatus.AppUpdateAvailable &&
            manualOfflineResult.AppUpdateAvailable);

        // 3. 篡改 .srules 内容导致 SHA-256 与清单不一致时必须拒绝导入并保持现有规则不变。
        string rulesDirTamper = Path.Combine(workDir, "rules-tamper");
        byte[] tamperedRuleBytes = (byte[])ruleV1Bytes.Clone();
        tamperedRuleBytes[^2] ^= 0xFF;
        byte[] manifestTamperRule = BuildSignedManifest(
            "2099.12.15.1",
            "https://sentinel.yoxu.me/v1/updates/rules/2099.12.15.1.srules",
            Convert.ToHexString(SHA256.HashData(ruleV1Bytes)),
            "0.5.0",
            [installerMirror1],
            installerSha);

        Phase3MockHttpHandler tamperRuleHandler = new(req =>
        {
            if (req.RequestUri!.AbsolutePath == "/v1/updates/manifest.sjson")
            {
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(manifestTamperRule) };
            }

            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(tamperedRuleBytes) };
        });

        using OnlineUpdateService tamperRuleSvc = new(
            tamperRuleHandler,
            rulesDirTamper,
            new InMemoryRuleWatermarkStore(),
            rulePub,
            () => fixedNow,
            currentAppVersionOverride: "0.5.0",
            tempDirectoryOverride: stagingDir);

        bool ruleHashMismatchRejected = false;
        try { _ = await tamperRuleSvc.CheckForUpdatesAsync(autoSettings, CancellationToken.None); }
        catch (InvalidDataException) { ruleHashMismatchRejected = true; }

        ActiveRuleSnapshot unchangedAfterTamper = RulePackageManager.LoadActive(
            machineDirectory: null,
            userDirectory: rulesDirTamper,
            watermarkStore: null,
            publicKey: rulePub,
            now: fixedNow);
        Check("V050 OnlineUpdateService 拒绝 SHA-256 被篡改的远程规则包且不污染规则目录",
            ruleHashMismatchRejected && unchangedAfterTamper.Metadata.Source == RulePackageManager.SourceBuiltIn);

        // 4. 篡改清单签名拒绝。
        byte[] badSigManifest = BuildSignedManifest("2099.12.16.1", ruleUrl1, ruleV1Sha, "0.6.0", [installerMirror1], installerSha, tamperSig: true);
        Phase3MockHttpHandler badSigHandler = new(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(badSigManifest) });
        using OnlineUpdateService badSigSvc = new(badSigHandler, rulesDirTamper, null, rulePub, () => fixedNow);
        bool badManifestRejected = false;
        try { _ = await badSigSvc.CheckForUpdatesAsync(autoSettings, CancellationToken.None); }
        catch (InvalidDataException) { badManifestRejected = true; }
        Check("V050 OnlineUpdateService 拒绝 RSA-PSS 签名被篡改的更新清单", badManifestRejected);

        // 5. DownloadVerifiedInstallerAsync：镜像回退 + 进度报告 + 强哈希与签名校验 + 失败必删临时文件。
        string installerDirOk = Path.Combine(workDir, "installer-ok");
        List<double> reportedProgress = [];
        IProgress<double> syncProgress = new SynchronousProgress<double>(v => reportedProgress.Add(v));

        Phase3MockHttpHandler installerHandler = new(req =>
        {
            if (req.RequestUri!.AbsoluteUri == installerMirror1)
            {
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            }

            if (req.RequestUri.AbsoluteUri == installerMirror2)
            {
                ByteArrayContent content = new(installerBytes);
                content.Headers.ContentLength = installerBytes.Length;
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using OnlineUpdateService dlService = new(installerHandler, rulesDir1, watermark, rulePub, () => fixedNow);
        VerifiedInstallerDownload okDownload = await dlService.DownloadVerifiedInstallerAsync(
            autoResult.Manifest!,
            installerDirOk,
            syncProgress,
            (_, _) => new SignatureResult(SignatureStatus.Valid, "Test valid signer") { SignerSubject = "CN=SteamSentinel Test" },
            CancellationToken.None);

        Check("V050 DownloadVerifiedInstallerAsync 镜像回退、进度回调与双校验通过并产出最终文件",
            File.Exists(okDownload.FilePath) &&
            okDownload.SourceUrl == installerMirror2 &&
            okDownload.Sha256 == installerSha &&
            okDownload.FileSizeBytes == installerBytes.Length &&
            okDownload.Signature.Status == SignatureStatus.Valid &&
            reportedProgress.Count >= 1 &&
            Math.Abs(reportedProgress[^1] - 1.0) < 0.0001 &&
            Directory.GetFiles(installerDirOk, "*.tmp").Length == 0);

        // 5a-2. 首位镜像返回 0 字节空响应时应清理临时文件并自动回退至后续可用镜像。
        string installerDirZeroByteFallback = Path.Combine(workDir, "installer-zero-byte-fallback");
        Phase3MockHttpHandler zeroByteMirrorHandler = new(req =>
        {
            if (req.RequestUri!.AbsoluteUri == installerMirror1)
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent([])
                };
            }

            if (req.RequestUri.AbsoluteUri == installerMirror2)
            {
                ByteArrayContent content = new(installerBytes);
                content.Headers.ContentLength = installerBytes.Length;
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });
        using OnlineUpdateService zeroByteFallbackSvc = new(zeroByteMirrorHandler, rulesDir1, watermark, rulePub, () => fixedNow);
        VerifiedInstallerDownload zeroFallbackDl = await zeroByteFallbackSvc.DownloadVerifiedInstallerAsync(
            autoResult.Manifest!,
            installerDirZeroByteFallback,
            progress: null,
            (_, _) => new SignatureResult(SignatureStatus.Valid, "Test valid signer") { SignerSubject = "CN=SteamSentinel Test" },
            CancellationToken.None);

        Check("V050 DownloadVerifiedInstallerAsync 首位镜像返回 0 字节时自动回退至后续镜像",
            File.Exists(zeroFallbackDl.FilePath) &&
            zeroFallbackDl.SourceUrl == installerMirror2 &&
            zeroFallbackDl.Sha256 == installerSha &&
            Directory.GetFiles(installerDirZeroByteFallback, "*.tmp").Length == 0);

        // 5b. SHA-256 篡改时物理删除临时文件且拒绝返回。
        string installerDirBadHash = Path.Combine(workDir, "installer-bad-hash");
        byte[] tamperedInstallerBytes = Encoding.UTF8.GetBytes("TAMPERED-INSTALLER-BINARY");
        Phase3MockHttpHandler badHashDlHandler = new(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(tamperedInstallerBytes)
        });
        using OnlineUpdateService badHashDlSvc = new(badHashDlHandler, rulesDir1, watermark, rulePub, () => fixedNow);
        bool dlHashMismatchRejected = false;
        try
        {
            _ = await badHashDlSvc.DownloadVerifiedInstallerAsync(
                autoResult.Manifest!,
                installerDirBadHash,
                progress: null,
                (_, _) => new SignatureResult(SignatureStatus.Valid, "Should not reach invalid hash"),
                CancellationToken.None);
        }
        catch (InvalidDataException)
        {
            dlHashMismatchRejected = true;
        }

        Check("V050 DownloadVerifiedInstallerAsync 安装包 SHA-256 不匹配立即物理删除临时文件",
            dlHashMismatchRejected && Directory.GetFiles(installerDirBadHash, "*", SearchOption.AllDirectories).Length == 0);

        // 5c. 使用真实 AuthenticodeVerifier.VerifyOffline 验证未签名载荷 -> 拒绝并立即物理删除临时文件（通过真实 Loopback TcpListener）。
        string installerDirBadSig = Path.Combine(workDir, "installer-real-authenticode-unsigned");
        await using LoopbackHttpTestServer loopbackServer = new(ctx =>
        {
            if (ctx.Path == "/v1/updates/app/SteamSentinel-0.6.0.exe")
            {
                return LoopbackResponse.Bytes(200, "application/octet-stream", installerBytes);
            }

            return LoopbackResponse.NotFound();
        });

        RemoteUpdateManifest loopbackManifest = new(
            SchemaVersion: 2,
            PublishedAtUtc: fixedNow.AddMinutes(-5),
            ExpiresAtUtc: fixedNow.AddDays(30),
            LatestRuleVersion: "2099.12.14.1",
            RulePackageUrl: ruleUrl1,
            RulePackageSha256: ruleV1Sha,
            LatestAppVersion: "0.6.0",
            MinimumSupportedAppVersion: "0.5.0",
            AppDownloadUrls: [$"{loopbackServer.BaseUrl}/v1/updates/app/SteamSentinel-0.6.0.exe"],
            AppInstallerSha256: installerSha,
            ReleaseNotesZh: "测试说明",
            ReleaseNotesEn: "Test notes");

        using OnlineUpdateService realAuthSvc = new(httpMessageHandler: null, rulesDir1, watermark, rulePub, () => fixedNow);
        bool realUnsignedRejected = false;
        try
        {
            _ = await realAuthSvc.DownloadVerifiedInstallerAsync(loopbackManifest, installerDirBadSig, null, CancellationToken.None);
        }
        catch (SecurityException)
        {
            realUnsignedRejected = true;
        }

        // 5d. 签名校验委托显式返回 HashMismatch / Untrusted 也必须删除临时文件并拒绝。
        string installerDirDelegateBadSig = Path.Combine(workDir, "installer-delegate-bad-sig");
        bool delegateSigRejected = false;
        try
        {
            _ = await realAuthSvc.DownloadVerifiedInstallerAsync(
                loopbackManifest,
                installerDirDelegateBadSig,
                null,
                (_, _) => new SignatureResult(SignatureStatus.Untrusted, "Untrusted test cert"),
                CancellationToken.None);
        }
        catch (SecurityException)
        {
            delegateSigRejected = true;
        }

        // 5e. 超限 256 MiB 声明直接拒绝且不落盘。
        string installerDirTooLarge = Path.Combine(workDir, "installer-too-large");
        Phase3MockHttpHandler tooLargeHandler = new(_ =>
        {
            HttpResponseMessage resp = new(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent([1, 2, 3])
            };
            resp.Content.Headers.ContentLength = OnlineUpdateService.MaximumInstallerBytes + 1;
            return resp;
        });
        using OnlineUpdateService tooLargeSvc = new(tooLargeHandler);
        bool tooLargeRejected = false;
        try
        {
            _ = await tooLargeSvc.DownloadVerifiedInstallerAsync(
                autoResult.Manifest!,
                installerDirTooLarge,
                null,
                (_, _) => new SignatureResult(SignatureStatus.Valid, "ok"),
                CancellationToken.None);
        }
        catch (InvalidDataException)
        {
            tooLargeRejected = true;
        }

        Check("V050 DownloadVerifiedInstallerAsync 真实 Authenticode 未签名/不信任签名与超 256 MiB 均拒绝且物理清理零残留",
            realUnsignedRejected &&
            delegateSigRejected &&
            tooLargeRejected &&
            Directory.GetFiles(installerDirBadSig, "*", SearchOption.AllDirectories).Length == 0 &&
            Directory.GetFiles(installerDirDelegateBadSig, "*", SearchOption.AllDirectories).Length == 0 &&
            Directory.GetFiles(installerDirTooLarge, "*", SearchOption.AllDirectories).Length == 0);
    }

    private static async Task TestV050CloudTelemetryClientAsync(string workDir)
    {
        using RSA diagRsa = RSA.Create(2048);
        using RSA diagPub = RSA.Create();
        diagPub.ImportParameters(diagRsa.ExportParameters(false));
        string diagKeyId = Convert.ToHexString(SHA1.HashData(diagPub.ExportSubjectPublicKeyInfo()));

        string sentTicketsDir = Path.Combine(workDir, "SentTickets");
        const string fakeUser = "P3SecretUser";
        const string fakeHost = "P3-SECRET-HOST";
        const string fakeSid = "S-1-5-21-111111111-222222222-333333333-1005";
        string libraryRoot = @"D:\SteamLibrary";
        string workshopFile = $@"{libraryRoot}\steamapps\workshop\content\431960\2987654321\suspicious.dll";
        string workshopSha = new('c', 64);

        SteamLayout layout = new();
        layout.LibraryRoots.Add(libraryRoot);
        layout.WorkshopRoots.Add(Path.Combine(libraryRoot, "steamapps", "workshop"));

        ScanReport report = new()
        {
            ProductVersion = "0.5.0",
            RuleSetVersion = "2026.12.13.1",
            MachineName = fakeHost,
            UserName = fakeUser,
            Mode = ScanMode.Full,
            Findings =
            [
                new Finding
                {
                    RuleId = "KNOWN-MAL-99",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.Critical,
                    Score = 100,
                    Target = $@"{libraryRoot}\steamapps\workshop\content\431960\111111\known_bad.exe",
                    Sha256 = new string('1', 64),
                    IsKnownMalware = true
                },
                new Finding
                {
                    RuleId = "HEUR-LOW-69",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.Medium,
                    Score = 69,
                    Target = $@"{libraryRoot}\steamapps\workshop\content\431960\222222\low_score.dll",
                    Sha256 = new string('2', 64),
                    IsKnownMalware = false
                },
                new Finding
                {
                    RuleId = "HEUR-PERSONAL-HIGH",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.High,
                    Score = 95,
                    Target = $@"C:\Users\{fakeUser}\Desktop\private_tool.exe",
                    Sha256 = new string('3', 64),
                    IsKnownMalware = false
                },
                new Finding
                {
                    RuleId = "HEUR-DECOY-WORKSHOP",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.High,
                    Score = 95,
                    Target = $@"C:\Users\{fakeUser}\Desktop\steamapps\workshop\content\431960\333333\decoy.dll",
                    Sha256 = new string('4', 64),
                    IsKnownMalware = false
                },
                new Finding
                {
                    RuleId = "HEUR-WORKSHOP-HIGH",
                    Category = FindingCategory.WallpaperEngine,
                    Severity = FindingSeverity.High,
                    Score = 88,
                    Target = workshopFile,
                    Sha256 = workshopSha,
                    IsKnownMalware = false,
                    Evidence = $"Suspect loader at {workshopFile}; user={fakeUser}"
                }
            ]
        };

        TelemetrySanitizationInput sanitizationInput = new()
        {
            ScanReport = report,
            SteamLayout = layout,
            UserNote = $"Host={fakeHost} User={fakeUser} Sid={fakeSid} token=tok-secret-999",
            RecentErrorLogs = [$"Error in C:\\Users\\{fakeUser}\\AppData\\Local\\Temp\\crash.log"]
        };

        // 1. L1 BuildTicketPreview 验证脱敏文本、大小指标与摘要。
        using CloudTelemetryClient previewClient = new(
            sentTicketsDirectory: sentTicketsDir,
            diagnosticPublicKeyOverride: diagPub,
            diagnosticKeyIdOverride: diagKeyId);
        DiagnosticTicketPreview preview = previewClient.BuildTicketPreview(sanitizationInput);

        bool previewClean =
            !preview.PreviewJson.Contains(fakeUser, StringComparison.OrdinalIgnoreCase) &&
            !preview.PreviewJson.Contains(fakeHost, StringComparison.OrdinalIgnoreCase) &&
            !preview.PreviewJson.Contains(fakeSid, StringComparison.OrdinalIgnoreCase) &&
            !preview.PreviewJson.Contains("tok-secret-999", StringComparison.Ordinal) &&
            preview.RawJsonBytes > 0 &&
            preview.CompressedBytes > 0 &&
            preview.CompressedBytes <= TelemetrySanitizer.MaximumCompressedBytes &&
            preview.FindingCount == 5 &&
            !string.IsNullOrWhiteSpace(preview.SummaryText);

        Check("V050 CloudTelemetryClient.BuildTicketPreview 正确脱敏并产出大小与摘要", previewClean);

        // 2. 使用真实原生 TcpListener Loopback 服务端验证 L1 全链路：
        // GET /v1/tickets/challenge -> MicroPow.Solve -> SSDIAG1 -> POST /v1/tickets -> SentTickets/<Code>.json 留档。
        const string expectedChallenge = "P3LoopbackChallengeToken123456";
        const int difficultyBits = 12;
        const string issuedCode = "SS-A2B3-C4D5";
        string? serverDecryptedJson = null;
        string? serverPowChallenge = null;
        string? serverPowNonce = null;
        string? receivedPulseBody = null;
        int totalRequestsObserved = 0;

        await using LoopbackHttpTestServer server = new(ctx =>
        {
            Interlocked.Increment(ref totalRequestsObserved);
            if (ctx.Method == "GET" && ctx.Path == "/v1/tickets/challenge")
            {
                return LoopbackResponse.Json(200, new
                {
                    challenge = expectedChallenge,
                    difficultyBits,
                    expiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(5)
                });
            }

            if (ctx.Method == "POST" && ctx.Path == "/v1/tickets")
            {
                using JsonDocument reqDoc = JsonDocument.Parse(ctx.BodyBytes);
                JsonElement root = reqDoc.RootElement;
                serverPowChallenge = root.GetProperty("challenge").GetString();
                serverPowNonce = root.GetProperty("nonce").GetString();

                if (serverPowChallenge != expectedChallenge ||
                    !MicroPow.Verify(serverPowChallenge!, serverPowNonce!, difficultyBits))
                {
                    return LoopbackResponse.Json(400, new { error = "invalid_pow" });
                }

                string envelopeJson = root.GetProperty("envelope").GetRawText();
                DiagnosticEnvelope envelope = DiagnosticEnvelopeCrypto.DeserializeEnvelope(envelopeJson);
                byte[] decryptedBytes = DiagnosticEnvelopeCrypto.DecryptAndDecompress(envelope, diagRsa, diagKeyId);
                serverDecryptedJson = Encoding.UTF8.GetString(decryptedBytes);

                return LoopbackResponse.Json(201, new
                {
                    ticketCode = issuedCode,
                    expiresInDays = 14
                });
            }

            if (ctx.Method == "POST" && ctx.Path == "/v1/pulse")
            {
                receivedPulseBody = Encoding.UTF8.GetString(ctx.BodyBytes);
                return LoopbackResponse.Json(202, new { status = "accepted" });
            }

            return LoopbackResponse.NotFound();
        });

        NetworkSettings loopbackTicketSettings = new()
        {
            UpdateMode = NetworkUpdateMode.OfflineManualOnly,
            OptInAnonymousPulse = false,
            ServiceBaseUrl = server.BaseUrl
        };

        using CloudTelemetryClient liveLoopbackClient = new(
            httpMessageHandler: null,
            sentTicketsDirectory: sentTicketsDir,
            diagnosticPublicKeyOverride: diagPub,
            diagnosticKeyIdOverride: diagKeyId,
            appVersionOverride: "0.5.0",
            osBuildOverride: "10.0.26300.0");

        TicketSubmissionReceipt receipt = await liveLoopbackClient.SubmitDiagnosticTicketAsync(
            loopbackTicketSettings,
            sanitizationInput,
            CancellationToken.None);

        string archivedJson = File.Exists(receipt.LocalArchivePath)
            ? await File.ReadAllTextAsync(receipt.LocalArchivePath, Encoding.UTF8)
            : string.Empty;

        string? firstServerDecrypted = serverDecryptedJson;
        serverDecryptedJson = null;

        TicketSubmissionReceipt previewReceipt = await liveLoopbackClient.SubmitDiagnosticTicketAsync(
            loopbackTicketSettings,
            preview,
            CancellationToken.None);

        string previewArchivedJson = File.Exists(previewReceipt.LocalArchivePath)
            ? await File.ReadAllTextAsync(previewReceipt.LocalArchivePath, Encoding.UTF8)
            : string.Empty;

        Check("V050 L1 诊断工单完整走通 Challenge -> MicroPow -> SSDIAG1 -> POST /v1/tickets 并精准留档 SentTickets",
            Regex.IsMatch(receipt.TicketCode, @"^SS-[A-Z0-9]{4}-[A-Z0-9]{4}$") &&
            receipt.TicketCode == issuedCode &&
            receipt.ExpiresInDays == 14 &&
            receipt.CompressedBytes > 0 &&
            receipt.CompressedBytes <= TelemetrySanitizer.MaximumCompressedBytes &&
            Path.GetFileName(receipt.LocalArchivePath) == $"{issuedCode}.json" &&
            !string.IsNullOrEmpty(firstServerDecrypted) &&
            archivedJson == firstServerDecrypted &&
            !archivedJson.Contains(fakeUser, StringComparison.OrdinalIgnoreCase) &&
            previewReceipt.CompressedBytes == preview.CompressedBytes &&
            previewArchivedJson == preview.PreviewJson &&
            previewArchivedJson == serverDecryptedJson &&
            Directory.GetFiles(sentTicketsDir, "*.tmp").Length == 0);

        // 2b. 服务端返回非法工单短码（含路径穿越）必须拒绝且绝不写入 SentTickets。
        Phase3MockHttpHandler badCodeHandler = new(req =>
        {
            if (req.RequestUri!.AbsolutePath == "/v1/tickets/challenge")
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(JsonSerializer.Serialize(new
                    {
                        challenge = expectedChallenge,
                        difficultyBits = 4,
                        expiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(5)
                    }), Encoding.UTF8, "application/json")
                };
            }

            return new HttpResponseMessage(HttpStatusCode.Created)
            {
                Content = new StringContent("{\"ticketCode\":\"../../evil\",\"expiresInDays\":14}", Encoding.UTF8, "application/json")
            };
        });

        using CloudTelemetryClient badCodeClient = new(badCodeHandler, sentTicketsDir, diagPub, diagKeyId);
        bool badCodeRejected = false;
        try
        {
            _ = await badCodeClient.SubmitDiagnosticTicketAsync(
                new NetworkSettings { ServiceBaseUrl = "https://sentinel.yoxu.me" },
                sanitizationInput,
                CancellationToken.None);
        }
        catch (InvalidDataException)
        {
            badCodeRejected = true;
        }
        Check("V050 L1 服务端返回非法或路径穿越工单短码时拒绝并不留档",
            badCodeRejected && Directory.GetFiles(sentTicketsDir).Length == 1);

        // 3. L2 构造辅助方法安全性与精度验证。
        PulseSubmissionPayload failurePulse = liveLoopbackClient.BuildFailurePulse("ARCHIVE_ENCRYPTED", "0x80070005");
        PulseSubmissionPayload failureIntPulse = liveLoopbackClient.BuildFailurePulse("WORKER_CRASH", unchecked((int)0x80004005));

        bool pathRejectedInPulse = false;
        try { _ = liveLoopbackClient.BuildFailurePulse(@"C:\Users\Secret\fail", null); }
        catch (ArgumentException) { pathRejectedInPulse = true; }

        bool hresultPathRejected = false;
        try { _ = liveLoopbackClient.BuildFailurePulse("ERR_IO", @"D:\Secret\a.dll"); }
        catch (ArgumentException) { hresultPathRejected = true; }

        PulseSubmissionPayload? workshopPulse = liveLoopbackClient.TryBuildWorkshopHeuristicPulse(report, layout);
        IReadOnlyList<PulseSubmissionPayload> workshopPulses = liveLoopbackClient.BuildWorkshopHeuristicPulses(report, layout);

        Check("V050 L2 BuildFailurePulse 拒绝路径且 TryBuildWorkshopHeuristicPulse 仅提取公开工坊高分未知启发式纯数字字段",
            failurePulse.EventKind == PulseEventKind.Failure &&
            failurePulse.ReasonCode == "ARCHIVE_ENCRYPTED" &&
            failurePulse.HResult == "0x80070005" &&
            failureIntPulse.HResult == "0x80004005" &&
            pathRejectedInPulse &&
            hresultPathRejected &&
            workshopPulses.Count == 1 &&
            workshopPulse is not null &&
            workshopPulse.EventKind == PulseEventKind.WorkshopHeuristic &&
            workshopPulse.WorkshopAppId == "431960" &&
            workshopPulse.WorkshopItemId == "2987654321" &&
            workshopPulse.FileSha256 == workshopSha.ToUpperInvariant() &&
            workshopPulse.RuleIds is ["HEUR-WORKSHOP-HIGH"]);

        // 4. L2 Opt-in 严格门控：OptInAnonymousPulse=false 或 OfflineManualOnly 时绝对零请求返回 false。
        int countBeforeGate = totalRequestsObserved;
        bool optOutResult = await liveLoopbackClient.TrySendAnonymousPulseAsync(
            new NetworkSettings
            {
                OptInAnonymousPulse = false,
                UpdateMode = NetworkUpdateMode.AutoRulesAndNotifyApp,
                ServiceBaseUrl = server.BaseUrl
            },
            workshopPulse!,
            CancellationToken.None);

        bool offlineGateResult = await liveLoopbackClient.TrySendAnonymousPulseAsync(
            new NetworkSettings
            {
                OptInAnonymousPulse = true,
                UpdateMode = NetworkUpdateMode.OfflineManualOnly,
                ServiceBaseUrl = server.BaseUrl
            },
            workshopPulse!,
            CancellationToken.None);

        Check("V050 L2 未开启 Opt-in 或处于离线模式时 TrySendAnonymousPulseAsync 绝对零 HTTP 请求并返回 false",
            !optOutResult && !offlineGateResult && totalRequestsObserved == countBeforeGate);

        // 5. 开启 Opt-in 且自动模式时正确上报匿名脉冲并匹配 CloudHub 严格契约。
        bool pulseSentOk = await liveLoopbackClient.TrySendAnonymousPulseAsync(
            new NetworkSettings
            {
                OptInAnonymousPulse = true,
                UpdateMode = NetworkUpdateMode.AutoRulesAndNotifyApp,
                ServiceBaseUrl = server.BaseUrl
            },
            workshopPulse!,
            CancellationToken.None);

        bool pulseContractValid = false;
        if (!string.IsNullOrEmpty(receivedPulseBody))
        {
            using JsonDocument pulseDoc = JsonDocument.Parse(receivedPulseBody);
            JsonElement pr = pulseDoc.RootElement;
            pulseContractValid =
                pr.GetProperty("schemaVersion").GetInt32() == 1 &&
                pr.GetProperty("eventKind").GetString() == "WorkshopHeuristic" &&
                pr.GetProperty("appVersion").GetString() == "0.5.0" &&
                pr.GetProperty("osBuild").GetString() == "10.0.26300.0" &&
                pr.GetProperty("workshopAppId").GetString() == "431960" &&
                pr.GetProperty("workshopItemId").GetString() == "2987654321" &&
                pr.GetProperty("fileSha256").GetString() == workshopSha.ToUpperInvariant() &&
                !receivedPulseBody.Contains(fakeUser, StringComparison.OrdinalIgnoreCase) &&
                !receivedPulseBody.Contains("suspicious.dll", StringComparison.OrdinalIgnoreCase);
        }

        Check("V050 L2 Opt-in 开启后成功发送纯数字匿名脉冲且严格匹配 CloudHub 契约",
            pulseSentOk && pulseContractValid);
    }

    private static async Task TestV050Phase3LocalizationAndFailureSilenceAsync(string workDir)
    {
        // 1. 服务宕机/端口拒绝连接/超时静默返回 false 绝不抛异常。
        int closedPort;
        using (TcpListener probe = new(IPAddress.Loopback, 0))
        {
            probe.Start();
            closedPort = ((IPEndPoint)probe.LocalEndpoint).Port;
        }

        NetworkSettings enabledDeadServer = new()
        {
            OptInAnonymousPulse = true,
            UpdateMode = NetworkUpdateMode.AutoRulesAndNotifyApp,
            ServiceBaseUrl = $"http://127.0.0.1:{closedPort}"
        };

        using CloudTelemetryClient deadServerClient = new(sentTicketsDirectory: Path.Combine(workDir, "dead-tickets"));
        PulseSubmissionPayload pulse = deadServerClient.BuildFailurePulse("SCAN_TIMEOUT", "0x800705B4");
        bool deadPortSilentFalse = await deadServerClient.TrySendAnonymousPulseAsync(enabledDeadServer, pulse, CancellationToken.None);

        Phase3MockHttpHandler slowHandler = new(_ => throw new HttpRequestException("Simulated upstream 502"));
        using CloudTelemetryClient failingClient = new(slowHandler);
        bool failingHandlerSilentFalse = await failingClient.TrySendAnonymousPulseAsync(
            new NetworkSettings
            {
                OptInAnonymousPulse = true,
                UpdateMode = NetworkUpdateMode.AutoRulesAndNotifyApp
            },
            pulse,
            CancellationToken.None);

        using CancellationTokenSource quickCancel = new(TimeSpan.FromMilliseconds(50));
        bool cancelledSilentFalse = await failingClient.TrySendAnonymousPulseAsync(
            new NetworkSettings
            {
                OptInAnonymousPulse = true,
                UpdateMode = NetworkUpdateMode.AutoRulesAndNotifyApp
            },
            pulse,
            quickCancel.Token);

        Check("V050 L2 服务不可达、HTTP 异常及超时取消均静默返回 false 绝不抛出异常",
            !deadPortSilentFalse && !failingHandlerSilentFalse && !cancelledSilentFalse);

        // 2. 双语展示文案在中英文环境下均能正确渲染（英文无汉字、中文含汉字）。
        bool bilingualModesOk;
        using (DisplayText.UseCulture(DisplayText.English))
        {
            string enAuto = NetworkSettingsStore.GetModeDisplayName(NetworkUpdateMode.AutoRulesAndNotifyApp);
            string enOff = NetworkSettingsStore.GetModeDisplayName(NetworkUpdateMode.OfflineManualOnly);
            bilingualModesOk = !Regex.IsMatch(enAuto + enOff, @"[\u4e00-\u9fff]") &&
                               enAuto.Contains("Recommended", StringComparison.OrdinalIgnoreCase);
        }
        using (DisplayText.UseCulture(DisplayText.Chinese))
        {
            string zhAuto = NetworkSettingsStore.GetModeDisplayName(NetworkUpdateMode.AutoRulesAndNotifyApp);
            string zhOff = NetworkSettingsStore.GetModeDisplayName(NetworkUpdateMode.OfflineManualOnly);
            bilingualModesOk &= zhAuto.Contains("推荐", StringComparison.Ordinal) &&
                                zhOff.Contains("离线", StringComparison.Ordinal);
        }

        Check("V050 Phase 3 双语模式文案中英文独立渲染正确", bilingualModesOk);
    }

    private sealed class SynchronousProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }

    private sealed class Phase3MockHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(handler(request));
        }
    }

    private sealed record LoopbackRequest(string Method, string Path, byte[] BodyBytes);

    private sealed record LoopbackResponse(int StatusCode, string ContentType, byte[] BodyBytes)
    {
        public static LoopbackResponse Json(int statusCode, object payload) =>
            new(statusCode, "application/json; charset=utf-8", JsonSerializer.SerializeToUtf8Bytes(payload, Phase3WebJson));

        public static LoopbackResponse Bytes(int statusCode, string contentType, byte[] bytes) =>
            new(statusCode, contentType, bytes);

        public static LoopbackResponse NotFound() =>
            new(404, "application/json; charset=utf-8", "{}"u8.ToArray());
    }

    /// <summary>基于原生 TcpListener 的极简 HTTP/1.1 Loopback 测试桩，无需管理员或 URLACL 权限。</summary>
    private sealed class LoopbackHttpTestServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly Func<LoopbackRequest, LoopbackResponse> _handler;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _acceptLoop;

        public string BaseUrl { get; }

        public LoopbackHttpTestServer(Func<LoopbackRequest, LoopbackResponse> handler)
        {
            _handler = handler;
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            int port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            BaseUrl = $"http://127.0.0.1:{port}";
            _acceptLoop = Task.Run(AcceptLoopAsync);
        }

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (SocketException)
                {
                    break;
                }

                _ = Task.Run(() => HandleClientAsync(client), _cts.Token);
            }
        }

        private async Task HandleClientAsync(TcpClient client)
        {
            using (client)
            await using (NetworkStream stream = client.GetStream())
            {
                try
                {
                    byte[] headerBuffer = new byte[64 * 1024];
                    int filled = 0;
                    int headerEnd = -1;

                    while (filled < headerBuffer.Length)
                    {
                        int read = await stream.ReadAsync(headerBuffer.AsMemory(filled, headerBuffer.Length - filled), _cts.Token)
                            .ConfigureAwait(false);
                        if (read == 0)
                        {
                            return;
                        }

                        filled += read;
                        headerEnd = IndexOfHeaderEnd(headerBuffer.AsSpan(0, filled));
                        if (headerEnd >= 0)
                        {
                            break;
                        }
                    }

                    if (headerEnd < 0)
                    {
                        return;
                    }

                    string headerText = Encoding.ASCII.GetString(headerBuffer, 0, headerEnd);
                    string[] lines = headerText.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
                    if (lines.Length == 0)
                    {
                        return;
                    }

                    string[] requestLine = lines[0].Split(' ');
                    if (requestLine.Length < 2)
                    {
                        return;
                    }

                    string method = requestLine[0];
                    string rawTarget = requestLine[1];
                    int qIdx = rawTarget.IndexOf('?');
                    string path = qIdx >= 0 ? rawTarget[..qIdx] : rawTarget;

                    int contentLength = 0;
                    foreach (string line in lines.Skip(1))
                    {
                        int colon = line.IndexOf(':');
                        if (colon > 0 &&
                            line[..colon].Trim().Equals("Content-Length", StringComparison.OrdinalIgnoreCase) &&
                            int.TryParse(line[(colon + 1)..].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int len))
                        {
                            contentLength = len;
                        }
                    }

                    int bodyStart = headerEnd + 4;
                    int alreadyReadBody = Math.Max(0, filled - bodyStart);
                    byte[] bodyBytes = new byte[contentLength];
                    if (contentLength > 0)
                    {
                        int initialCopy = Math.Min(alreadyReadBody, contentLength);
                        Buffer.BlockCopy(headerBuffer, bodyStart, bodyBytes, 0, initialCopy);
                        int offset = initialCopy;
                        while (offset < contentLength)
                        {
                            int read = await stream.ReadAsync(bodyBytes.AsMemory(offset, contentLength - offset), _cts.Token)
                                .ConfigureAwait(false);
                            if (read == 0)
                            {
                                break;
                            }
                            offset += read;
                        }
                    }

                    LoopbackResponse response = _handler(new LoopbackRequest(method, path, bodyBytes));
                    string reason = response.StatusCode switch
                    {
                        200 => "OK",
                        201 => "Created",
                        202 => "Accepted",
                        400 => "Bad Request",
                        404 => "Not Found",
                        _ => "Status"
                    };

                    string head = $"HTTP/1.1 {response.StatusCode} {reason}\r\n" +
                                  $"Content-Type: {response.ContentType}\r\n" +
                                  $"Content-Length: {response.BodyBytes.Length}\r\n" +
                                  "Connection: close\r\n\r\n";
                    byte[] headBytes = Encoding.ASCII.GetBytes(head);
                    await stream.WriteAsync(headBytes, _cts.Token).ConfigureAwait(false);
                    if (response.BodyBytes.Length > 0)
                    {
                        await stream.WriteAsync(response.BodyBytes, _cts.Token).ConfigureAwait(false);
                    }
                    await stream.FlushAsync(_cts.Token).ConfigureAwait(false);
                }
                catch
                {
                    // 测试桩连接异常直接关闭连接。
                }
            }
        }

        private static int IndexOfHeaderEnd(ReadOnlySpan<byte> span)
        {
            for (int i = 0; i <= span.Length - 4; i++)
            {
                if (span[i] == (byte)'\r' &&
                    span[i + 1] == (byte)'\n' &&
                    span[i + 2] == (byte)'\r' &&
                    span[i + 3] == (byte)'\n')
                {
                    return i;
                }
            }

            return -1;
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _listener.Stop();
            try
            {
                await _acceptLoop.ConfigureAwait(false);
            }
            catch
            {
                // 忽略测试服务端停止异常。
            }
            _cts.Dispose();
        }
    }
}
