using System.Collections.Concurrent;
using System.IO;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using SteamSentinel.App.Guard;
using SteamSentinel.App.ViewModels;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Rules;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    /// <summary>
    /// v0.5.1 Steam 扫描接入新契约验收：
    /// 规则包白名单与副 .installed 放行、.crypt 伴随 / 旧版 CEF 降级为可手动修复的 Medium、
    /// 签名 Unavailable/Untrusted/Unsigned 分流与零隐私 PE 元数据、sp.js 单信号标题、steam.cfg 只导出键名、
    /// 卡口哨兵静默放行伴随组件，以及 CERTIFICATE-UNKNOWN-ROOT-CA 只读提示（含本机真实 Root 存储区零误报）。
    /// 说明：V051.* 资源键由 ui-resx 并行补齐，本套件只断言 RuleId/等级/分数/MessageId，不断言译文。
    /// </summary>
    internal static async Task TestV051SteamScannerAsync(string root, RuleSet rules)
    {
        string work = Path.Combine(root, "v051-steam-scan-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(work);

        V051SteamFixture fixture = await BuildV051SteamFixtureAsync(work, rules);
        await TestV051UnlistedBinaryTriageAsync(fixture);
        await TestV051ChokepointWatcherAsync(fixture);
        TestV051UnknownRootCaCorrelation();
        TestV051UnknownRootCaRealMachine();
    }

    private sealed record V051SteamFixture(
        string SteamRoot,
        RuleSet Rules,
        Func<string, SafeFileHandle?, SignatureResult> Verify,
        Dictionary<string, string> Paths,
        Dictionary<string, string> Hashes);

    private static async Task<V051SteamFixture> BuildV051SteamFixtureAsync(string work, RuleSet baseRules)
    {
        string steamRoot = Path.Combine(work, "steam");
        string pkgDir = Path.Combine(steamRoot, "package");
        string binDir = Path.Combine(steamRoot, "bin");
        string activeCef = Path.Combine(binDir, "cef", "cef.win10x64");
        string legacyCef = Path.Combine(binDir, "cef", "cef.win7x64");
        string steamUi = Path.Combine(steamRoot, "steamui");
        foreach (string dir in new[] { pkgDir, binDir, activeCef, legacyCef, steamUi })
            Directory.CreateDirectory(dir);

        byte[] cryptBytes = "V051_CRYPT_COMPANION_BLOB"u8.ToArray();
        byte[] md5Bytes = "9e107d9d372bb6826bd81d3542a419d6"u8.ToArray();
        byte[] activeLibcef = "MZ_V051_ACTIVE_LIBCEF"u8.ToArray();
        byte[] legacyOldDll = "MZ_V051_LEGACY_OLD_SECONDARY_DLL"u8.ToArray();

        Dictionary<string, (string Path, byte[] Bytes)> files = new(StringComparer.Ordinal)
        {
            ["whitelisted"] = (Path.Combine(binDir, "whitelisted_helper.dll"), "MZ_V051_WHITELISTED_HELPER"u8.ToArray()),
            ["revoked"] = (Path.Combine(binDir, "revoked_helper.dll"), "MZ_V051_REVOKED_WHITELIST_HELPER"u8.ToArray()),
            ["wrongPath"] = (Path.Combine(binDir, "wrong_path_helper.dll"), "MZ_V051_WRONG_PATH_HELPER"u8.ToArray()),
            ["legacyOld"] = (Path.Combine(steamRoot, "legacy_old.dll"), legacyOldDll),
            ["companion"] = (Path.Combine(steamRoot, "companion_old.dll"), "MZ_V051_UNSIGNED_COMPANION_DLL"u8.ToArray()),
            ["companionBroken"] = (Path.Combine(steamRoot, "companion_broken.dll"), "MZ_V051_HASHMISMATCH_COMPANION"u8.ToArray()),
            ["companionMalware"] = (Path.Combine(steamRoot, "companion_malware.dll"), ("MZ_V051_KNOWN_BAD_" + Guid.NewGuid().ToString("N")).Select(c => (byte)c).ToArray()),
            ["legacyCef"] = (Path.Combine(legacyCef, "legacy_cef_helper.dll"), "MZ_V051_LEGACY_CEF_UNSIGNED"u8.ToArray()),
            ["unavailable"] = (Path.Combine(binDir, "unavailable_sig.dll"), "MZ_V051_UNAVAILABLE_SIGNATURE"u8.ToArray()),
            ["error"] = (Path.Combine(binDir, "error_sig.dll"), "MZ_V051_ERROR_SIGNATURE"u8.ToArray()),
            ["untrusted"] = (Path.Combine(binDir, "untrusted_sig.dll"), "MZ_V051_UNTRUSTED_SIGNATURE"u8.ToArray()),
            ["unsigned"] = (Path.Combine(binDir, "unsigned_plain.dll"), "MZ_V051_UNSIGNED_PLAIN_SIDELOAD"u8.ToArray()),
            ["activeLibcef"] = (Path.Combine(activeCef, "libcef.dll"), activeLibcef)
        };

        await File.WriteAllBytesAsync(Path.Combine(steamRoot, "steam.exe"), CreateMinimalPeHeader(0x8664));
        foreach ((string path, byte[] bytes) in files.Values)
            await File.WriteAllBytesAsync(path, bytes);
        foreach (string companionName in new[] { "companion_old.dll", "companion_broken.dll", "companion_malware.dll" })
        {
            await File.WriteAllBytesAsync(Path.Combine(steamRoot, companionName + ".crypt"), cryptBytes);
            await File.WriteAllBytesAsync(Path.Combine(steamRoot, companionName + ".md5"), md5Bytes);
        }

        // 单信号（仅常量返回 BMustShowSupportAlertDialog）与双信号 sp.js，且均与官方 .installed 尺寸不一致
        await File.WriteAllTextAsync(Path.Combine(steamUi, "sp.js"),
            "var a=1;function BMustShowSupportAlertDialog(){return !1;}var b=2;", new UTF8Encoding(false));
        await File.WriteAllTextAsync(Path.Combine(steamUi, "double.js"),
            "function BMustShowSupportAlertDialog(){return !1;}\nfunction BHasActiveSupportAlerts(){return false;}\n", new UTF8Encoding(false));

        // steam.cfg 仅含普通键：不得导出任何值（含敏感样例值）
        await File.WriteAllTextAsync(Path.Combine(steamRoot, "steam.cfg"),
            "SomeUserKey=secret-value-0001\r\nAnother.Key_2 = another-secret-0002\r\nbad key=space-secret-0003\r\n# Comment=hidden-0004\r\nsomeuserkey=dup-secret-0005\r\n",
            new UTF8Encoding(false));

        string manifest =
            """
            "win64"
            {
            	"version"		"1794536410"
            	"resources_all"
            	{
            		"file"		"resources_all.zip.1111111111111111111111111111111111111111"
            		"size"		"100"
            		"sha2"		"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
            	}
            }
            """;
        await File.WriteAllTextAsync(Path.Combine(pkgDir, "steam_client_win64.manifest"), manifest, new UTF8Encoding(false));
        await File.WriteAllTextAsync(Path.Combine(pkgDir, "steam_client_win32.manifest"), manifest.Replace("\"win64\"", "\"win32\""), new UTF8Encoding(false));

        uint cryptCrc = SteamPackageArchive.ComputeCrc32(cryptBytes);
        uint md5Crc = SteamPackageArchive.ComputeCrc32(md5Bytes);
        string primaryInstalled = BuildSignedInstalledContent(
            ("bin\\", -1, 0u),
            ("bin\\cef\\", -1, 0u),
            ("bin\\cef\\cef.win10x64\\", -1, 0u),
            ("bin\\cef\\cef.win10x64\\libcef.dll", activeLibcef.Length, SteamPackageArchive.ComputeCrc32(activeLibcef)),
            ("steamui\\", -1, 0u),
            ("steamui\\sp.js", 1, 0x01020304u),
            ("steamui\\double.js", 1, 0x01020304u),
            ("steam.exe", 4096, 0u),
            ("companion_old.dll.crypt", cryptBytes.Length, cryptCrc),
            ("companion_old.dll.md5", md5Bytes.Length, md5Crc),
            ("companion_broken.dll.crypt", cryptBytes.Length, cryptCrc),
            ("companion_broken.dll.md5", md5Bytes.Length, md5Crc),
            ("companion_malware.dll.crypt", cryptBytes.Length, cryptCrc),
            ("companion_malware.dll.md5", md5Bytes.Length, md5Crc));
        await File.WriteAllTextAsync(Path.Combine(pkgDir, "steam_client_win64.installed"), primaryInstalled, new UTF8Encoding(false));
        // 副 .installed：历史 win32 清单中的根目录旧组件（已通过 SHA-1 自校验）
        string secondaryInstalled = BuildSignedInstalledContent(
            ("legacy_old.dll", legacyOldDll.Length, SteamPackageArchive.ComputeCrc32(legacyOldDll)));
        await File.WriteAllTextAsync(Path.Combine(pkgDir, "steam_client_win32.installed"), secondaryInstalled, new UTF8Encoding(false));

        Dictionary<string, string> paths = files.ToDictionary(pair => pair.Key, pair => pair.Value.Path, StringComparer.Ordinal);
        Dictionary<string, string> hashes = files.ToDictionary(pair => pair.Key, pair => Hashing.Sha256Bytes(pair.Value.Bytes), StringComparer.Ordinal);

        RuleSet testRules = new()
        {
            SteamInjectionNames = [.. baseRules.SteamInjectionNames],
            KnownHashes =
            [
                new HashRule { Id = "TEST-V051-COMPANION-MALWARE", Label = "TestFamily", Sha256 = hashes["companionMalware"], Malware = true, Severity = FindingSeverity.Critical }
            ],
            VerifiedSteamBinaryHashes =
            [
                new VerifiedSteamBinaryRule { Id = "VSB-TEST-WHITELISTED", RelativePath = "bin\\whitelisted_helper.dll", Sha256 = hashes["whitelisted"].ToLowerInvariant(), Label = "test" },
                new VerifiedSteamBinaryRule { Id = "VSB-TEST-REVOKED", RelativePath = "bin/revoked_helper.dll", Sha256 = hashes["revoked"], Label = "test" },
                // 哈希正确但路径不符：不得放行
                new VerifiedSteamBinaryRule { Id = "VSB-TEST-WRONGPATH", RelativePath = "bin/some_other_name.dll", Sha256 = hashes["wrongPath"], Label = "test" }
            ],
            RevokedRuleIds = ["VSB-TEST-REVOKED"]
        };

        string steamExePath = Path.Combine(steamRoot, "steam.exe");
        SignatureResult Verify(string filePath, SafeFileHandle? _)
        {
            if (filePath.Equals(steamExePath, StringComparison.OrdinalIgnoreCase))
                return new SignatureResult(SignatureStatus.Valid, "Trusted Valve") { SignerSubject = "CN=Valve, O=Valve, C=US", IsValveSigner = true, RawWinTrustStatus = 0 };
            if (filePath.Equals(paths["unavailable"], StringComparison.OrdinalIgnoreCase))
                return new SignatureResult(SignatureStatus.Unavailable, "Offline chain unavailable") { RawWinTrustStatus = unchecked((int)0x800B010A) };
            if (filePath.Equals(paths["error"], StringComparison.OrdinalIgnoreCase))
                return new SignatureResult(SignatureStatus.Error, "Unexpected WinTrust error") { RawWinTrustStatus = unchecked((int)0x80004005) };
            if (filePath.Equals(paths["untrusted"], StringComparison.OrdinalIgnoreCase))
                return new SignatureResult(SignatureStatus.Untrusted, "Untrusted root") { RawWinTrustStatus = unchecked((int)0x800B0109), IsUntrustedRootOnly = true };
            if (filePath.Equals(paths["companionBroken"], StringComparison.OrdinalIgnoreCase))
                return new SignatureResult(SignatureStatus.HashMismatch, "Hash mismatch") { RawWinTrustStatus = unchecked((int)0x80096010) };
            return new SignatureResult(SignatureStatus.Unsigned, "Unsigned test binary") { RawWinTrustStatus = unchecked((int)0x800B0100) };
        }

        return new V051SteamFixture(steamRoot, testRules, Verify, paths, hashes);
    }

    private static async Task TestV051UnlistedBinaryTriageAsync(V051SteamFixture fixture)
    {
        Check("V051 夹具：主索引已校验、活跃 CEF 子目录与副索引就绪",
            SteamPackageCatalog.TryLoadForSteamRoot(fixture.SteamRoot, out SteamPackageCatalog? catalog) &&
            catalog.HasVerifiedInstalledIndex &&
            catalog.ActiveCefSubdirectories.Contains("cef.win10x64") &&
            catalog.TryGetAnyInstalledEntry("legacy_old.dll", out _, out bool isPrimary) && !isPrimary &&
            SteamPackageCatalog.IsVerifiedCryptCompanionBinary(fixture.SteamRoot, fixture.Paths["companion"], catalog) &&
            SteamPackageCatalog.IsLegacyCefUnlistedBinary(fixture.SteamRoot, fixture.Paths["legacyCef"], catalog));

        SteamSecurityScanner scanner = new(fixture.Rules, fixture.Verify);
        SteamLayout layout = new();
        layout.SteamRoots.Add(fixture.SteamRoot);
        ScanReport report = new();
        await scanner.ScanAsync(layout, report, CancellationToken.None);

        Finding[] unlisted = report.Findings.Where(f => f.RuleId == "STEAM-UNLISTED-UNSIGNED-BINARY").ToArray();
        Finding? For(string key) => unlisted.FirstOrDefault(f => f.Target.Equals(Path.GetFullPath(fixture.Paths[key]), StringComparison.OrdinalIgnoreCase));

        Check("V051 规则包白名单：路径 + SHA-256（忽略大小写/分隔符）同时匹配且未撤回时放行",
            For("whitelisted") is null &&
            SteamSecurityScanner.IsVerifiedSteamBinaryHash(fixture.Rules, fixture.SteamRoot, fixture.Paths["whitelisted"], fixture.Hashes["whitelisted"]));
        Check("V051 规则包白名单：撤回规则与路径不符的哈希均不得放行（保持 High/82）",
            For("revoked") is { Severity: FindingSeverity.High, Score: 82 } &&
            For("wrongPath") is { Severity: FindingSeverity.High, Score: 82 } &&
            !SteamSecurityScanner.IsVerifiedSteamBinaryHash(fixture.Rules, fixture.SteamRoot, fixture.Paths["revoked"], fixture.Hashes["revoked"]));
        Check("V051 历史副 .installed（SHA-1 自校验）命中的根目录旧组件放行",
            For("legacyOld") is null);
        Check("V051 活跃 CEF 目录内主索引匹配的 libcef.dll 放行",
            For("activeLibcef") is null);

        Finding? companion = For("companion");
        Check("V051 .crypt/.md5 伴随旧组件降级 Medium/45 并开放 CryptCompanionBinary 修复",
            companion is { Severity: FindingSeverity.Medium, Score: 45, CanRemediate: true, IsKnownMalware: false } &&
            companion.ConfigurationKind == SteamConfigurationRepair.CryptCompanionBinary &&
            companion.TargetSha256 == fixture.Hashes["companion"] &&
            companion.SuggestedActions.SequenceEqual([SuggestedActionKind.RepairSteamConfiguration]) &&
            companion.TitleMessage?.MessageId == "V051.Detect.UnlistedBinary.CryptCompanionTitle" &&
            companion.DescriptionMessage?.MessageId == "V051.Detect.UnlistedBinary.CryptCompanionDesc");

        Finding? legacyCef = For("legacyCef");
        Check("V051 旧版 CEF 目录未签名文件降级 Medium/45 并开放 LegacyCefBinary 修复",
            legacyCef is { Severity: FindingSeverity.Medium, Score: 45, CanRemediate: true } &&
            legacyCef.ConfigurationKind == SteamConfigurationRepair.LegacyCefBinary &&
            legacyCef.TargetSha256 == fixture.Hashes["legacyCef"] &&
            legacyCef.SuggestedActions.SequenceEqual([SuggestedActionKind.RepairSteamConfiguration]) &&
            legacyCef.TitleMessage?.MessageId == "V051.Detect.UnlistedBinary.LegacyCefTitle" &&
            legacyCef.DescriptionMessage?.MessageId == "V051.Detect.UnlistedBinary.LegacyCefDesc");

        Check("V051 CryptCompanion / LegacyCef 降级项默认不勾选（ShouldDefaultSelect == false）",
            companion is not null && legacyCef is not null &&
            !FindingItemViewModel.ShouldDefaultSelect(companion, false, false, true, null) &&
            !FindingItemViewModel.ShouldDefaultSelect(legacyCef, false, false, true, null));

        Finding? companionBroken = For("companionBroken");
        Check("V051 签名 HashMismatch 优先于伴随降级：High/85 UntrustedTitle 且不可修复",
            companionBroken is { Severity: FindingSeverity.High, Score: 85, CanRemediate: false } &&
            companionBroken.ConfigurationKind is null &&
            companionBroken.TitleMessage?.MessageId == "V051.Detect.UnlistedBinary.UntrustedTitle");

        Finding? companionMalware = For("companionMalware");
        Check("V051 已知恶意哈希即使有伴随文件也保持 Critical/100 + QuarantineFile",
            companionMalware is { Severity: FindingSeverity.Critical, Score: 100, CanRemediate: true, IsKnownMalware: true } &&
            companionMalware.ConfigurationKind is null &&
            companionMalware.TargetSha256 == fixture.Hashes["companionMalware"] &&
            companionMalware.SuggestedActions.SequenceEqual([SuggestedActionKind.QuarantineFile]) &&
            companionMalware.TitleMessage?.MessageId == "V050.Detect.UnlistedBinary.ConfirmedTitle");

        Finding? untrusted = For("untrusted");
        Check("V051 签名 Untrusted：High/85 UntrustedTitle、只读，并携带 WinTrust 0x800B0109",
            untrusted is { Severity: FindingSeverity.High, Score: 85, CanRemediate: false } &&
            untrusted.TitleMessage?.MessageId == "V051.Detect.UnlistedBinary.UntrustedTitle" &&
            untrusted.SignatureStatusName == "Untrusted" &&
            untrusted.WinTrustErrorHex == "0x800B0109" &&
            untrusted.SuggestedActions.SequenceEqual([SuggestedActionKind.ReviewOnly]));

        Finding? unavailable = For("unavailable");
        Finding? error = For("error");
        Check("V051 签名 Unavailable/Error：Medium/55 UnavailableTitle、只读",
            unavailable is { Severity: FindingSeverity.Medium, Score: 55, CanRemediate: false } &&
            unavailable.TitleMessage?.MessageId == "V051.Detect.UnlistedBinary.UnavailableTitle" &&
            unavailable.WinTrustErrorHex == "0x800B010A" && unavailable.SignatureStatusName == "Unavailable" &&
            error is { Severity: FindingSeverity.Medium, Score: 55, CanRemediate: false } &&
            error.TitleMessage?.MessageId == "V051.Detect.UnlistedBinary.UnavailableTitle" &&
            error.SignatureStatusName == "Error");

        Finding? unsigned = For("unsigned");
        Check("V051 活跃目录普通未签名且无伴随：保持 High/82 原 V050 标题、只读",
            unsigned is { Severity: FindingSeverity.High, Score: 82, CanRemediate: false } &&
            unsigned.TitleMessage?.MessageId == "V050.Detect.UnlistedBinary.Title" &&
            unsigned.ConfigurationKind is null &&
            unsigned.SuggestedActions.SequenceEqual([SuggestedActionKind.ReviewOnly]));

        Check("V051 零隐私 PE 元数据：FileSize / LastWriteTimeUtc(UTC) / SignatureStatusName / WinTrustErrorHex 均已采集",
            unsigned is not null &&
            unsigned.FileSize == new FileInfo(fixture.Paths["unsigned"]).Length &&
            unsigned.FileLastWriteTimeUtc is { Offset.Ticks: 0 } lastWrite &&
            Math.Abs((lastWrite.UtcDateTime - File.GetLastWriteTimeUtc(fixture.Paths["unsigned"])).TotalSeconds) < 2 &&
            unsigned.SignatureStatusName == "Unsigned" &&
            unsigned.WinTrustErrorHex == "0x800B0100" &&
            unsigned.PeFileVersion is null && unsigned.PeProductName is null && unsigned.PeCompanyName is null);

        // sp.js 单信号 / 双信号标题与处置说明
        string spPath = Path.Combine(fixture.SteamRoot, "steamui", "sp.js");
        string doublePath = Path.Combine(fixture.SteamRoot, "steamui", "double.js");
        Finding? single = report.Findings.FirstOrDefault(f => f.RuleId == "STEAM-UI-SEMANTIC-TAMPERING" &&
            f.Target.Equals(spPath, StringComparison.OrdinalIgnoreCase));
        Finding? dual = report.Findings.FirstOrDefault(f => f.RuleId == "STEAM-UI-SEMANTIC-TAMPERING" &&
            f.Target.Equals(doublePath, StringComparison.OrdinalIgnoreCase));
        Check("V051 sp.js 单信号：Medium/55 SingleSignalTitle，官方分包可还原时使用单信号处置说明",
            single is { Severity: FindingSeverity.Medium, Score: 55, CanRemediate: true } &&
            single.TitleMessage?.MessageId == "V051.Detect.SteamUi.SingleSignalTitle" &&
            single.ConfigurationKind == SteamConfigurationRepair.PackageRestore &&
            single.HandlingDetailsMessage?.MessageId == "V051.Handling.SteamUiSingleSignal.Reason");
        Check("V051 双信号高置信保持 High/90 原标题与 PackageRestore 处置说明",
            dual is { Severity: FindingSeverity.High, Score: 90 } &&
            dual.TitleMessage?.MessageId == "Backend.Core.SteamSecurityScanner.ScanSteamUiAsync.04" &&
            dual.HandlingDetailsMessage?.MessageId == "SteamConfig.PackageRestoreDescription");

        // steam.cfg 只导出键名
        Finding? cfg = report.Findings.FirstOrDefault(f => f.RuleId == "STEAM-CFG-PRESENT");
        string cfgJson = cfg is null ? string.Empty : JsonSerializer.Serialize(cfg);
        Check("V051 steam.cfg 仅导出安全键名（去重、过滤非法键与注释），绝不导出任何值",
            cfg is { ConfigKeyNames: not null } &&
            cfg.ConfigKeyNames.SequenceEqual(["SomeUserKey", "Another.Key_2"]) &&
            !cfgJson.Contains("secret", StringComparison.OrdinalIgnoreCase) &&
            !cfgJson.Contains("hidden-0004", StringComparison.OrdinalIgnoreCase));
        Check("V051 steam.cfg 键名提取边界：空内容 / 无合法键返回 null，最多 64 个",
            SteamSecurityScanner.ExtractSafeConfigKeyNames([]) is null &&
            SteamSecurityScanner.ExtractSafeConfigKeyNames(Encoding.UTF8.GetBytes("bad key=1\n#x=1\n")) is null &&
            SteamSecurityScanner.ExtractSafeConfigKeyNames(Encoding.UTF8.GetBytes(
                string.Join("\n", Enumerable.Range(0, 100).Select(i => $"Key{i}=v{i}")))) is { Count: 64 });
    }

    private static async Task TestV051ChokepointWatcherAsync(V051SteamFixture fixture)
    {
        ConcurrentQueue<GuardAlertEvent> alerts = new();
        using SteamChokepointWatcher watcher = new(new SteamChokepointWatcherOptions
        {
            SteamRoots = [fixture.SteamRoot],
            Rules = fixture.Rules,
            SignatureVerifier = fixture.Verify,
            RunRegistryTargets = [],
            IfeoRegistryTargets = []
        });
        watcher.AlertRaised += (_, evt) => alerts.Enqueue(evt);

        async Task<GuardAlertEvent[]> InspectAsync(string key)
        {
            alerts.Clear();
            await watcher.InspectFileOnceAsync(fixture.SteamRoot, fixture.Paths[key]);
            return [.. alerts];
        }

        GuardAlertEvent[] companion = await InspectAsync("companion");
        GuardAlertEvent[] legacyCef = await InspectAsync("legacyCef");
        GuardAlertEvent[] whitelisted = await InspectAsync("whitelisted");
        GuardAlertEvent[] legacyOld = await InspectAsync("legacyOld");
        Check("V051 卡口哨兵静默放行 CryptCompanion / LegacyCef / 规则包白名单 / 副 .installed 组件",
            companion.Length == 0 && legacyCef.Length == 0 && whitelisted.Length == 0 && legacyOld.Length == 0);

        GuardAlertEvent[] malware = await InspectAsync("companionMalware");
        GuardAlertEvent[] broken = await InspectAsync("companionBroken");
        GuardAlertEvent[] unsigned = await InspectAsync("unsigned");
        GuardAlertEvent[] revoked = await InspectAsync("revoked");
        Check("V051 卡口哨兵：确诊恶意伴随文件立即 Critical 告警，签名损坏伴随与普通未签名侧载仍告警",
            malware.Length == 1 && malware[0].Severity == FindingSeverity.Critical && malware[0].Finding?.IsKnownMalware == true &&
            broken.Length == 1 && broken[0].Severity == FindingSeverity.High &&
            unsigned.Length == 1 && unsigned[0].Finding?.RuleId == "STEAM-UNLISTED-UNSIGNED-BINARY" &&
            revoked.Length == 1);
    }

    private static TrustProxyDiagnosticReport BuildV051CertificateDiagnostic(out Dictionary<string, CertificateObservation> certificates)
    {
        CertificateStoreObservation lmRoot = new() { Id = "lm-root", Scope = "LocalMachine", StoreName = "Root", Status = DiagnosticReadStatus.Complete };
        CertificateStoreObservation cuRoot = new() { Id = "cu-root", Scope = "CurrentUser", StoreName = "Root", Status = DiagnosticReadStatus.Complete };
        CertificateStoreObservation lmCa = new() { Id = "lm-ca", Scope = "LocalMachine", StoreName = "CA", Status = DiagnosticReadStatus.Complete };

        CertificateObservation Cert(string id, string store, string subject, string? issuer = null, bool? isCa = true, string? der = null) => new()
        {
            Id = id,
            StoreObservationId = store,
            Subject = subject,
            Issuer = issuer ?? subject,
            SubjectEqualsIssuer = issuer is null || issuer == subject,
            IsCertificateAuthority = isCa,
            DerSha256 = der ?? Hashing.Sha256Bytes(Encoding.UTF8.GetBytes(id + subject)),
            Sha1Thumbprint = Convert.ToHexString(System.Security.Cryptography.SHA1.HashData(Encoding.UTF8.GetBytes(id))),
            ChainStatus = DiagnosticReadStatus.Complete
        };

        string ysnetDer = Hashing.Sha256Bytes("ysnet-der"u8.ToArray());
        certificates = new Dictionary<string, CertificateObservation>(StringComparer.Ordinal)
        {
            ["wmpvp"] = Cert("wmpvp", "lm-root", "CN=WMPVP Local CA, O=WMPVP"),
            ["ysnet"] = Cert("ysnet", "lm-root", "CN=Ysnet Trust Services LLC, O=Ysnet Trust Services LLC", der: ysnetDer),
            ["ysnetCu"] = Cert("ysnetCu", "cu-root", "CN=Ysnet Trust Services LLC, O=Ysnet Trust Services LLC", der: ysnetDer),
            ["microsoft"] = Cert("microsoft", "lm-root", "CN=Microsoft Root Certificate Authority 2011, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"),
            ["digicert"] = Cert("digicert", "lm-root", "CN=DigiCert Global Root G2, OU=www.digicert.com, O=DigiCert Inc, C=US"),
            ["entrust"] = Cert("entrust", "cu-root", "CN=Entrust Root Certification Authority, OU=\"(c) 2006 Entrust, Inc.\", O=\"Entrust, Inc.\", C=US"),
            ["xbl"] = Cert("xbl", "lm-root", "CN=XBL Client IPsec Issuing CA"),
            ["nonCa"] = Cert("nonCa", "lm-root", "CN=Some Self Signed Leaf", isCa: false),
            ["unknownCaFlag"] = Cert("unknownCaFlag", "lm-root", "CN=Legacy V1 Root Without Basic Constraints", isCa: null),
            ["notSelfSigned"] = Cert("notSelfSigned", "lm-root", "CN=Issued Workstation Root", issuer: "CN=Some Other Issuer"),
            ["intermediate"] = Cert("intermediate", "lm-ca", "CN=Unknown Intermediate Authority"),
            ["mitm"] = Cert("mitm", "lm-root", "CN=mitmproxy, O=mitmproxy"),
            ["contoso"] = Cert("contoso", "lm-root", "CN=Contoso Dev Gateway CA")
        };

        return new TrustProxyDiagnosticReport
        {
            TargetUserSid = "S-1-5-21-0-0-0-1001",
            CertificateStores = [lmRoot, cuRoot, lmCa],
            Certificates = [.. certificates.Values]
        };
    }

    private static void TestV051UnknownRootCaCorrelation()
    {
        // 1) 未传规则：回退内置 default-rules.json 的 KnownLocalCaHints
        ScanReport report = new();
        TrustProxyCorrelator.Apply(report, BuildV051CertificateDiagnostic(out Dictionary<string, CertificateObservation> certs));
        Finding[] unknown = report.Findings.Where(f => f.RuleId == TrustProxyCorrelator.UnknownRootCaRuleId).ToArray();
        Finding? ysnet = unknown.FirstOrDefault(f => f.Target.Contains("Ysnet", StringComparison.Ordinal));
        Check("V051 未知自签根 CA：保留 Ysnet Trust Services LLC 且按 DER 合并多个 Root 存储区",
            ysnet is { Severity: FindingSeverity.Information, Score: 5, CanRemediate: false, IsKnownMalware: false, Category: FindingCategory.Certificate } &&
            ysnet.SuggestedActions.SequenceEqual([SuggestedActionKind.ReviewOnly]) &&
            ysnet.TitleMessage?.MessageId == "V051.Detect.Cert.UnknownRootCaTitle" &&
            ysnet.DescriptionMessage?.MessageId == "V051.Detect.Cert.UnknownRootCaDesc" &&
            ysnet.EvidenceMessage?.MessageId == "V051.Detect.Cert.UnknownRootCaEvidence" &&
            ysnet.EvidenceMessage.Arguments.Count == 3 &&
            ysnet.EvidenceMessage.Arguments[0].OriginalText == certs["ysnet"].Subject &&
            ysnet.EvidenceMessage.Arguments[1].OriginalText == certs["ysnet"].Sha1Thumbprint &&
            ysnet.EvidenceMessage.Arguments[2].OriginalText.Contains("LocalMachine/Root", StringComparison.Ordinal) &&
            ysnet.EvidenceMessage.Arguments[2].OriginalText.Contains("CurrentUser/Root", StringComparison.Ordinal) &&
            ysnet.DiagnosticObservationIds.Count == 2 &&
            unknown.Count(f => f.Target.Contains("Ysnet", StringComparison.Ordinal)) == 1);
        Check("V051 未知自签根 CA：过滤 WMPVP Local CA 提示、公共根（Microsoft/DigiCert/Entrust/XBL）、非 CA、无基本约束、非自签、CA 中间存储区与 mitmproxy 复核项",
            unknown.Length == 2 &&
            unknown.Any(f => f.Target == certs["contoso"].Subject) &&
            !unknown.Any(f => f.Target.Contains("WMPVP", StringComparison.Ordinal)) &&
            report.Findings.Any(f => f.RuleId == "CERTIFICATE-NAME-REVIEW" && f.Target.Contains("mitmproxy", StringComparison.Ordinal)));
        Check("V051 未知自签根 CA：绝不提供删除动作",
            unknown.All(f => !f.CanRemediate && f.TargetSha256 is null &&
                             f.SuggestedActions.All(action => action == SuggestedActionKind.ReviewOnly)));

        // 2) 传入规则：自定义提示生效，撤回的提示失效
        RuleSet custom = new()
        {
            KnownLocalCaHints =
            [
                new KnownLocalCaHintRule { Id = "LOCALCA-TEST-WMPVP", SubjectContains = "WMPVP Local CA", DisplayName = "WMPVP", Category = "GamePlatform" },
                new KnownLocalCaHintRule { Id = "LOCALCA-TEST-CONTOSO", SubjectContains = "Contoso Dev Gateway", DisplayName = "Contoso", Category = "Developer" }
            ],
            RevokedRuleIds = ["LOCALCA-TEST-WMPVP"]
        };
        ScanReport customReport = new();
        TrustProxyCorrelator.Apply(customReport, BuildV051CertificateDiagnostic(out _), custom);
        Finding[] customUnknown = customReport.Findings.Where(f => f.RuleId == TrustProxyCorrelator.UnknownRootCaRuleId).ToArray();
        Check("V051 未知自签根 CA：规则包提示可抑制，RevokedRuleIds 撤回的提示不再抑制",
            customUnknown.Any(f => f.Target.Contains("WMPVP", StringComparison.Ordinal)) &&
            !customUnknown.Any(f => f.Target.Contains("Contoso", StringComparison.Ordinal)) &&
            customUnknown.Any(f => f.Target.Contains("Ysnet", StringComparison.Ordinal)));

        Check("V051 公共根组织白名单按单词边界匹配，绝不放行 Ysnet / mitmproxy / steampowered",
            TrustProxyCorrelator.IsCommonPublicRootCa("O=\"Entrust, Inc.\"") &&
            TrustProxyCorrelator.IsCommonPublicRootCa("CN=thawte Primary Root CA") &&
            TrustProxyCorrelator.IsCommonPublicRootCa("CN=Microsoft Root Authority") &&
            !TrustProxyCorrelator.IsCommonPublicRootCa("CN=Ysnet Trust Services LLC, O=Ysnet Trust Services LLC") &&
            !TrustProxyCorrelator.IsCommonPublicRootCa("CN=mitmproxy, O=mitmproxy") &&
            !TrustProxyCorrelator.IsCommonPublicRootCa("CN=store.steampowered.com") &&
            !TrustProxyCorrelator.IsCommonPublicRootCa("CN=MicrosoftX Fake Root") &&
            RuleLoader.LoadEmbedded().KnownLocalCaHints.All(hint =>
                !hint.SubjectContains.Contains("Ysnet", StringComparison.OrdinalIgnoreCase)));
    }

    /// <summary>干净 Windows 物理 Root 存储区常见的内置根（SHA-1 指纹），任何情况下都不得被提示为未知根 CA。</summary>
    private static readonly HashSet<string> CleanWindowsBuiltInRootThumbprints = new(StringComparer.OrdinalIgnoreCase)
    {
        "CDD4EEAE6000AC7F40C3802C171E30148030C072", // Microsoft Root Certificate Authority
        "3B1EFD3A66EA28B16697394703A72CA340A05BD5", // Microsoft Root Certificate Authority 2010
        "8F43288AD272F3103B6FB1428485EA3014C0BCFE", // Microsoft Root Certificate Authority 2011
        "A43489159A520F0D93D032CCAF37E7FE20A8B419", // Microsoft Root Authority
        "0119E81BE9A14CD8E22F40AC118C687ECBA3F4D8", // Microsoft Time Stamp Root Certificate Authority 2014
        "06F1AA330B927B753A40E68CDF22E34BCBEF3352", // Microsoft ECC Product Root Certificate Authority 2018
        "31F9FC8BA3805986B721EA7295C65B3A44534274", // Microsoft ECC TS Root Certificate Authority 2018
        "245C97DF7514E7CF2DF8BE72AE957B9E04741E85", // Microsoft Time Stamping Service Root (1997)
        "7F88CD7223F3C813818C994614A89C99FA3B5247", // Microsoft Authenticode(tm) Root Authority
        "18F7C1FCC3090203FD5BAA2F861A754976C8DD25", // VeriSign Time Stamping Service Root
        "BE36A4562FB2EE05DBB3D32323ADF445084ED656", // Thawte Timestamping CA
        "92B46C76E13054E104F230517E6E504D43AB10B5", // Symantec Enterprise Mobile Root for Microsoft
        "645984515AB9FB7AE8065B9DDB0E908F8E870ED5", // XBL Server IPsec Issuing CA
        "EBE112F56D5FE0BA23289319C89D7784A10CEB61"  // XBL Client IPsec Issuing CA
    };

    private static void TestV051UnknownRootCaRealMachine()
    {
        string sid;
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            sid = identity.User?.Value ?? string.Empty;
        TrustProxyDiagnosticReport diagnostic = new() { TargetUserSid = sid };
        using CancellationTokenSource deadline = new(TimeSpan.FromSeconds(30));
        new CertificateStoreScanner().Collect(diagnostic, new DiagnosticScanLimits(), deadline.Token);
        ScanReport report = new();
        TrustProxyCorrelator.Apply(report, diagnostic, RuleLoader.LoadEmbedded());

        Dictionary<string, CertificateObservation> byId = diagnostic.Certificates.ToDictionary(c => c.Id, StringComparer.Ordinal);
        Finding[] unknown = report.Findings.Where(f => f.RuleId == TrustProxyCorrelator.UnknownRootCaRuleId).ToArray();
        CertificateObservation[] flagged = unknown.SelectMany(f => f.DiagnosticObservationIds)
            .Where(byId.ContainsKey).Select(id => byId[id]).ToArray();
        HashSet<string> rootStoreIds = diagnostic.CertificateStores
            .Where(s => s.StoreName == "Root").Select(s => s.Id).ToHashSet(StringComparer.Ordinal);
        int builtInPresent = diagnostic.Certificates.Count(c => rootStoreIds.Contains(c.StoreObservationId) &&
                                                                CleanWindowsBuiltInRootThumbprints.Contains(c.Sha1Thumbprint));
        Console.WriteLine($"[V051SteamScanner] 本机物理 Root 证书 {diagnostic.Certificates.Count(c => rootStoreIds.Contains(c.StoreObservationId))} 张，" +
                          $"内置根 {builtInPresent} 张，未知自签根提示 {unknown.Length} 项：" +
                          string.Join(" | ", unknown.Select(f => f.Target).Take(20)));

        Check("V051 本机真实 Root 存储区：Windows 内置根与公共根零误报，提示项均为 Root 区自签 CA 且只读",
            flagged.All(c => !CleanWindowsBuiltInRootThumbprints.Contains(c.Sha1Thumbprint) &&
                             !TrustProxyCorrelator.IsCommonPublicRootCa(c.Subject) &&
                             rootStoreIds.Contains(c.StoreObservationId) &&
                             c.SubjectEqualsIssuer && c.IsCertificateAuthority == true) &&
            unknown.All(f => f.Severity == FindingSeverity.Information && !f.CanRemediate &&
                             f.SuggestedActions.SequenceEqual([SuggestedActionKind.ReviewOnly])));
    }
}
