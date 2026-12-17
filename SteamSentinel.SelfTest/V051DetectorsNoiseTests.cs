using System.IO;
using System.IO.Compression;
using System.Text.Json;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    /// <summary>
    /// 0.5.1 检测降噪专项：覆盖 WinTrust 原始错误码透传、PE 辅助/备份扩展名格式提示降级、
    /// 第三方杀软仅防火墙关闭降级以及空工坊目录元数据降级。
    /// 说明：V051.* 资源键由后续资源批次补齐，本套件只断言 RuleId/等级/分数/MessageId，不断言译文。
    /// </summary>
    private static async Task TestV051DetectorsNoiseAsync(string root)
    {
        string workDir = Path.Combine(root, "v051-detectors-noise-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(workDir);
        try
        {
            TestV051RawWinTrustStatus(workDir);
            TestV051PeExtensionHelpers();
            await TestV051ExtensionMismatchNoiseAsync(workDir);
            TestV051ThirdPartyFirewallOnly();
            await TestV051EmptyWorkshopMetadataAsync(workDir);
        }
        finally
        {
            try
            {
                if (Directory.Exists(workDir) && !Validation.ContainsReparsePoint(workDir))
                    Directory.Delete(workDir, recursive: true);
            }
            catch
            {
                // 临时目录清理失败不影响自检结果归集。
            }
        }
    }

    private static void TestV051RawWinTrustStatus(string workDir)
    {
        int[] codes =
        [
            0,
            unchecked((int)0x800B0100),
            unchecked((int)0x80096010),
            unchecked((int)0x800B0109),
            unchecked((int)0x800B0111),
            unchecked((int)0x800B0004),
            unchecked((int)0x800B010A),
            unchecked((int)0x80092013),
            unchecked((int)0x800B010E),
            unchecked((int)0x80004005)
        ];
        bool allCarried = codes.All(code => AuthenticodeVerifier.InterpretOfflineResult(code).RawWinTrustStatus == code);
        Check("V051 InterpretOfflineResult 每个分支都透传 WinTrust 原始返回码", allCarried);

        SignatureResult untrustedRoot = AuthenticodeVerifier.InterpretOfflineResult(unchecked((int)0x800B0109));
        SignatureResult unsigned = AuthenticodeVerifier.InterpretOfflineResult(unchecked((int)0x800B0100));
        SignatureResult other = AuthenticodeVerifier.InterpretOfflineResult(unchecked((int)0x80004005));
        Check("V051 原始返回码透传不改变既有状态语义与仅未受信根标记",
            untrustedRoot is { Status: SignatureStatus.Untrusted, IsUntrustedRootOnly: true } &&
            unsigned is { Status: SignatureStatus.Unsigned, IsUntrustedRootOnly: false } &&
            unsigned.RawWinTrustStatus == unchecked((int)0x800B0100) &&
            other is { Status: SignatureStatus.Error, IsUntrustedRootOnly: false });

        string withCode = JsonSerializer.Serialize(unsigned, JsonFile.Options);
        string withoutCode = JsonSerializer.Serialize(new SignatureResult(SignatureStatus.Valid, "legacy"), JsonFile.Options);
        SignatureResult? restored = JsonSerializer.Deserialize<SignatureResult>(withCode, JsonFile.Options);
        Check("V051 RawWinTrustStatus 为空时不写入 JSON 且非空时可往返",
            withCode.Contains("RawWinTrustStatus", StringComparison.OrdinalIgnoreCase) &&
            !withoutCode.Contains("RawWinTrustStatus", StringComparison.OrdinalIgnoreCase) &&
            restored?.RawWinTrustStatus == unchecked((int)0x800B0100));

        // 真实离线校验：无签名 PE 片段返回 Unsigned 时必须携带 0x800B0100；有效签名副本携带 0。
        string unsignedPe = Path.Combine(workDir, "raw-status-unsigned.exe");
        File.WriteAllBytes(unsignedPe, CreateV0117PeHeader());
        SignatureResult realUnsigned = AuthenticodeVerifier.VerifyOffline(unsignedPe);
        Check("V051 VerifyOffline 真实无签名 PE 透传原始返回码",
            realUnsigned.RawWinTrustStatus.HasValue && realUnsigned.Status != SignatureStatus.Valid &&
            (realUnsigned.Status != SignatureStatus.Unsigned || realUnsigned.RawWinTrustStatus == unchecked((int)0x800B0100)));

        string signedCopy = Path.Combine(workDir, "raw-status-signed.exe");
        File.Copy(ResolveSignedDotnetHostPath(), signedCopy, overwrite: true);
        SignatureResult realSigned = AuthenticodeVerifier.VerifyOffline(signedCopy);
        if (realSigned.Status == SignatureStatus.Valid)
            Check("V051 VerifyOffline 有效签名保留签名者信息并透传返回码 0",
                realSigned.RawWinTrustStatus == 0 && !string.IsNullOrWhiteSpace(realSigned.SignerThumbprint));
        else
            Skip("V051 VerifyOffline 有效签名返回码（本机离线信任缓存无法验证 dotnet.exe 签名）");
    }

    private static void TestV051PeExtensionHelpers()
    {
        Check("V051 常见 PE 辅助扩展名识别忽略大小写",
            new[] { ".asi", ".OCX", ".ax", ".Drv", ".flt", ".M3D" }.All(FileTypeDetector.IsCommonAuxiliaryPeExtension) &&
            !new[] { null, "", ".dll", ".exe", ".jpg", ".bak", "asi" }.Any(FileTypeDetector.IsCommonAuxiliaryPeExtension));
        Check("V051 PE 备份扩展名识别忽略大小写",
            new[] { ".bak", ".OLD", ".Bak" }.All(FileTypeDetector.IsBackupPeExtension) &&
            !new[] { null, "", ".asi", ".exe", ".backup", "bak" }.Any(FileTypeDetector.IsBackupPeExtension));
    }

    private static async Task TestV051ExtensionMismatchNoiseAsync(string workDir)
    {
        string directory = Path.Combine(workDir, "mismatch");
        Directory.CreateDirectory(directory);
        // 惰性 PE 识别头，从不加载或执行。
        byte[] inertPe = [.. CreateV0117PeHeader(), .. "inert v051 extension noise fixture"u8];

        async Task<Finding?> MismatchFor(string name, byte[] bytes, ContentScanner? scanner = null)
        {
            string path = Path.Combine(directory, name);
            await File.WriteAllBytesAsync(path, bytes);
            ScanReport report = await ScanV051FixtureAsync(path, scanner, inspectArchives: false);
            return report.Findings.SingleOrDefault(f => f.RuleId == "CONTENT-EXTENSION-MISMATCH");
        }

        Finding? asi = await MismatchFor("overlay-plugin.asi", inertPe);
        Finding? ocx = await MismatchFor("legacy-control.OCX", inertPe);
        Check("V051 .asi/.ocx 合法辅助 PE 格式提示降为 Low(15) 且仍完成哈希",
            asi is { Severity: FindingSeverity.Low, Score: 15, CanRemediate: false } && asi.Sha256 is not null &&
            ocx is { Severity: FindingSeverity.Low, Score: 15, CanRemediate: false } && ocx.Sha256 is not null);

        Finding? jpg = await MismatchFor("wallpaper-preview.jpg", inertPe);
        Finding? txt = await MismatchFor("readme.txt", inertPe);
        Check("V051 伪装为 .jpg/.txt 的 PE 仍保持 High(65)",
            jpg is { Severity: FindingSeverity.High, Score: 65 } &&
            txt is { Severity: FindingSeverity.High, Score: 65 });

        Finding? unsignedBak = await MismatchFor("steamclient.dll.bak", inertPe);
        Check("V051 未签名 .bak PE 保持 High(65)", unsignedBak is { Severity: FindingSeverity.High, Score: 65 });

        Finding? nonPe = await MismatchFor("document.png", "%PDF-1.4\n% inert v051 fixture\n"u8.ToArray());
        Check("V051 非 PE 格式不符保持 Medium(40)", nonPe is { Severity: FindingSeverity.Medium, Score: 40 });

        // 使用桩签名器隔离签名判定：顶层物理 .old 备份在“有效签名”时降级，嵌套成员即使桩返回有效也不降级。
        using (ContentScanner stubValid = new(new RuleSet()) { PeSignatureVerifier = static (_, _) => SignatureStatus.Valid })
        {
            Finding? stubOld = await MismatchFor("tier0_s.dll.old", inertPe, stubValid);
            Check("V051 顶层物理 .old 备份经句柄绑定签名校验有效时降为 Low(15)",
                stubOld is { Severity: FindingSeverity.Low, Score: 15 });
        }

        string nestedZip = Path.Combine(directory, "nested-backup.zip");
        CreateZip(nestedZip, archive =>
        {
            using Stream entry = archive.CreateEntry("bin/steamclient.dll.bak").Open();
            entry.Write(inertPe);
        });
        ScanReport nestedReport;
        using (ContentScanner stubNested = new(new RuleSet()) { PeSignatureVerifier = static (_, _) => SignatureStatus.Valid })
            nestedReport = await ScanV051FixtureAsync(nestedZip, stubNested, inspectArchives: true);
        Finding? nested = nestedReport.Findings.FirstOrDefault(f =>
            f.RuleId == "CONTENT-EXTENSION-MISMATCH" && f.ContentPath?.Contains("!/", StringComparison.Ordinal) == true);
        Check("V051 压缩包内嵌 .bak PE 不参与签名降级并保持 High(65)",
            nested is { Severity: FindingSeverity.High, Score: 65 });

        string signedSource = ResolveSignedDotnetHostPath();
        string signedProbe = Path.Combine(directory, "signed-probe.exe");
        File.Copy(signedSource, signedProbe, overwrite: true);
        if (AuthenticodeVerifier.VerifyOffline(signedProbe).Status != SignatureStatus.Valid)
        {
            Skip("V051 真实有效签名 .bak 降级（本机离线信任缓存无法验证 dotnet.exe 签名）");
            return;
        }
        Finding? signedBak = await MismatchFor("dotnet-host.exe.bak", await File.ReadAllBytesAsync(signedSource));
        Check("V051 真实有效 Authenticode 签名的顶层 .bak PE 降为 Low(15)",
            signedBak is { Severity: FindingSeverity.Low, Score: 15 });
    }

    private static async Task<ScanReport> ScanV051FixtureAsync(string path, ContentScanner? scanner, bool inspectArchives)
    {
        ScanReport report = new();
        ContentScanner active = scanner ?? new ContentScanner(new RuleSet());
        try
        {
            await active.ScanRootAsync(path, report, new ScanOptions
            {
                Mode = ScanMode.Custom,
                IncludeSystem = false,
                IncludeSteam = false,
                IncludeWorkshop = false,
                UseAmsi = false,
                InspectArchives = inspectArchives,
                InspectDeepSignatures = false,
                HashEveryFile = true
            }, new NullPasswordProvider());
        }
        finally
        {
            if (scanner is null) active.Dispose();
        }
        return report;
    }

    private static void TestV051ThirdPartyFirewallOnly()
    {
        RuleSet rules = new();
        ScanReport Process(string json)
        {
            ScanReport report = new();
            using JsonDocument document = JsonDocument.Parse(json);
            SystemScanner.ProcessSecurityControlsJson(document.RootElement, report, rules);
            return report;
        }

        ScanReport firewallOnly = Process("""
            {"AntivirusEnabled":false,"RealTimeProtectionEnabled":false,"BehaviorMonitorEnabled":false,"DefenderUnavailable":true,"FirewallUnavailable":false,"ThirdPartyAntivirus":["Huorong Security"],"FirewallDisabled":["Public","Private"],"ExclusionPath":[]}
            """);
        Finding? medium = firewallOnly.Findings.SingleOrDefault(f => f.RuleId == "SECURITY-CONTROLS-DISABLED");
        Check("V051 第三方杀软已启用且仅防火墙关闭时降为 Medium(45) 并保留一键恢复",
            medium is { Severity: FindingSeverity.Medium, Score: 45, CanRemediate: true } &&
            medium.SuggestedActions.SequenceEqual([SuggestedActionKind.RestoreSecurityControls]) &&
            firewallOnly.Coverage == ScanCoverage.Complete);
        Check("V051 仅防火墙关闭降级使用 V051 标题与处置说明 MessageId 并携带杀软与配置文件参数",
            medium?.TitleMessage?.MessageId == "V051.Detect.Security.FirewallOnlyTitle" &&
            medium.HandlingDetailsMessage?.MessageId == "V051.Detect.Security.FirewallOnlyDesc" &&
            medium.HandlingDetailsMessage.Arguments.Count == 2 &&
            medium.HandlingDetailsMessage.Arguments[0].OriginalText == "Huorong Security" &&
            medium.HandlingDetailsMessage.Arguments[1].OriginalText == "Public, Private");

        ScanReport noThirdPartyFirewall = Process("""
            {"AntivirusEnabled":true,"RealTimeProtectionEnabled":true,"BehaviorMonitorEnabled":true,"DefenderUnavailable":false,"FirewallUnavailable":false,"ThirdPartyAntivirus":[],"FirewallDisabled":["Domain"],"ExclusionPath":[]}
            """);
        ScanReport defenderOff = Process("""
            {"AntivirusEnabled":false,"RealTimeProtectionEnabled":false,"BehaviorMonitorEnabled":false,"DefenderUnavailable":false,"FirewallUnavailable":false,"ThirdPartyAntivirus":[],"FirewallDisabled":[],"ExclusionPath":[]}
            """);
        static bool IsLegacyHigh(Finding? finding) =>
            finding is { Severity: FindingSeverity.High, Score: 80, CanRemediate: true } &&
            finding.TitleMessage?.MessageId == "Backend.Core.SystemScanner.ScanSecurityControlsAsync.02";
        Check("V051 无第三方杀软时防火墙关闭或 Defender 关闭保持 High(80) 与原标题键",
            IsLegacyHigh(noThirdPartyFirewall.Findings.SingleOrDefault(f => f.RuleId == "SECURITY-CONTROLS-DISABLED")) &&
            IsLegacyHigh(defenderOff.Findings.SingleOrDefault(f => f.RuleId == "SECURITY-CONTROLS-DISABLED")));

        ScanReport thirdPartyAllOn = Process("""
            {"AntivirusEnabled":false,"RealTimeProtectionEnabled":false,"BehaviorMonitorEnabled":false,"DefenderUnavailable":true,"FirewallUnavailable":false,"ThirdPartyAntivirus":["Huorong Security"],"FirewallDisabled":[],"ExclusionPath":[]}
            """);
        Check("V051 第三方杀软且防火墙全开时不产生安全控制告警",
            thirdPartyAllOn.Findings.All(f => f.RuleId != "SECURITY-CONTROLS-DISABLED"));
    }

    private static async Task TestV051EmptyWorkshopMetadataAsync(string workDir)
    {
        string library = Path.Combine(workDir, "library");
        string workshopRoot = Path.Combine(library, "steamapps", "workshop", "content", "431960");
        string emptyProject = Path.Combine(workshopRoot, "3100000001");
        string brokenProject = Path.Combine(workshopRoot, "3100000002");
        string missingMetadataProject = Path.Combine(workshopRoot, "3100000003");
        Directory.CreateDirectory(emptyProject);
        Directory.CreateDirectory(brokenProject);
        Directory.CreateDirectory(missingMetadataProject);
        await File.WriteAllTextAsync(Path.Combine(brokenProject, "project.json"), "{ \"title\": broken");
        await File.WriteAllTextAsync(Path.Combine(brokenProject, "scene.txt"), "inert workshop fixture");
        await File.WriteAllTextAsync(Path.Combine(missingMetadataProject, "preview.txt"), "inert workshop fixture");

        Check("V051 空目录判定仅对存在的本地空目录返回真",
            ScanCoordinator.IsSafelyEmptyDirectory(emptyProject) &&
            !ScanCoordinator.IsSafelyEmptyDirectory(brokenProject) &&
            !ScanCoordinator.IsSafelyEmptyDirectory(Path.Combine(workshopRoot, "does-not-exist")));

        SteamLayout layout = new();
        layout.LibraryRoots.Add(library);
        layout.WorkshopRoots.Add(workshopRoot);
        ScanReport report = await new ScanCoordinator(new RuleSet(), layout).RunAsync(new ScanOptions
        {
            Mode = ScanMode.Custom,
            IncludeSystem = false,
            IncludeSteam = false,
            IncludeWorkshop = true,
            IncludeRelatedContent = false,
            UseAmsi = false,
            InspectArchives = false,
            InspectDeepSignatures = false,
            HashEveryFile = true
        });

        Finding? MetadataFor(string directory) => report.Findings.SingleOrDefault(f =>
            f.RuleId == "WORKSHOP-PROJECT-METADATA" &&
            string.Equals(f.Target, directory, StringComparison.OrdinalIgnoreCase));
        Finding? empty = MetadataFor(emptyProject);
        Finding? broken = MetadataFor(brokenProject);
        Finding? missing = MetadataFor(missingMetadataProject);
        Check("V051 空工坊目录元数据缺失降为 Information(5) 并使用 V051 标题与说明 MessageId",
            empty is { Severity: FindingSeverity.Information, Score: 5, CanRemediate: false } &&
            empty.TitleMessage?.MessageId == "V051.Detect.Workshop.EmptyMetadataTitle" &&
            empty.DescriptionMessage?.MessageId == "V051.Detect.Workshop.EmptyMetadataDesc");
        Check("V051 非空工坊目录 project.json 损坏或缺失保持 Medium(35) 与原标题键",
            broken is { Severity: FindingSeverity.Medium, Score: 35 } &&
            broken.TitleMessage?.MessageId == "Backend.Core.ScanCoordinator.RunAsync.26" &&
            missing is { Severity: FindingSeverity.Medium, Score: 35 } &&
            missing.TitleMessage?.MessageId == "Backend.Core.ScanCoordinator.RunAsync.26");
    }
}
