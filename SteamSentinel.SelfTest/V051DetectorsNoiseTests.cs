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
        Check("V052 显式 PE 备份或禁用双后缀识别准确且排除欺骗性双后缀与裸名",
            new[]
            {
                "foo.dll.old",
                "BepInEx/plugins/Mod.DLL.OLD",
                "pack.zip!/a/b/MMHOOK_Assembly-CSharp.dll.backup",
                "pack.zip!/a/b/MMHOOK_Assembly-CSharp.dll.failed",
                "game.exe.disabled",
                "steamclient.dll.bak",
                "plugin.asi.old"
            }.All(FileTypeDetector.IsExplicitPeBackupOrDisabledFile) &&
            !new[]
            {
                null,
                "",
                "payload.bak",
                "payload.old",
                ".dll.old",
                "photo.jpg.old",
                "readme.txt.disabled",
                "lib_burst_generated.data",
                "normal.dll"
            }.Any(FileTypeDetector.IsExplicitPeBackupOrDisabledFile));
        Check("V052 游戏引擎惯例数据文件精确匹配 lib_burst_generated.data",
            new[]
            {
                "lib_burst_generated.data",
                "pack.zip!/BepInEx/plugins/LethalPerformance/LIB_BURST_GENERATED.DATA"
            }.All(FileTypeDetector.IsKnownGameEnginePeDataFile) &&
            !new[]
            {
                "payload.data",
                "my_lib_burst_generated.data",
                "lib_burst_generated.dat"
            }.Any(FileTypeDetector.IsKnownGameEnginePeDataFile));
        Check("V052 泛用二进制数据扩展名识别准确",
            new[] { ".dat", ".DATA", ".bin" }.All(FileTypeDetector.IsGenericBinaryDataExtension) &&
            !new[] { ".jpg", ".dll", ".bak", "", null }.Any(FileTypeDetector.IsGenericBinaryDataExtension));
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
        Finding? png = await MismatchFor("cover.png", inertPe);
        Finding? fakeDouble = await MismatchFor("photo.jpg.old", inertPe);
        Check("V051 伪装为 .jpg/.txt/.png 或 photo.jpg.old 的 PE 仍保持 High(65)",
            jpg is { Severity: FindingSeverity.High, Score: 65 } &&
            txt is { Severity: FindingSeverity.High, Score: 65 } &&
            png is { Severity: FindingSeverity.High, Score: 65 } &&
            fakeDouble is { Severity: FindingSeverity.High, Score: 65 });

        Finding? unsignedBak = await MismatchFor("payload.bak", inertPe);
        Check("V051 未签名单后缀 .bak PE 保持 High(65)", unsignedBak is { Severity: FindingSeverity.High, Score: 65 });

        Finding? nonPe = await MismatchFor("document.png", "%PDF-1.4\n% inert v051 fixture\n"u8.ToArray());
        Check("V051 非 PE 格式不符保持 Medium(40)", nonPe is { Severity: FindingSeverity.Medium, Score: 40 });

        Finding? topDoubleBak = await MismatchFor("steamclient.dll.bak", inertPe);
        Finding? topDoubleDisabled = await MismatchFor("app.exe.disabled", inertPe);
        Check("V052 顶层未签名显式 PE 双后缀降为 Low(15) 且仍完成哈希",
            topDoubleBak is { Severity: FindingSeverity.Low, Score: 15, CanRemediate: false } && topDoubleBak.Sha256 is not null &&
            topDoubleDisabled is { Severity: FindingSeverity.Low, Score: 15, CanRemediate: false } && topDoubleDisabled.Sha256 is not null);

        // 结构完整有效的最小惰性 PE32+ 夹具，确保不会触发 CONTAINER-STRUCTURE-PARTIAL 从而真实检验参考折叠。
        byte[] validMinimalPe = CreateMinimalValidPeFixture();
        string modZip = Path.Combine(directory, "mod-pack-noise.zip");
        CreateZip(modZip, archive =>
        {
            string[] entries =
            [
                "BepInEx/plugins/Mod/Mod.dll.old",
                "MMHOOK/MMHOOK_Assembly-CSharp.dll.backup",
                "MMHOOK/MMHOOK_Assembly-CSharp.dll.failed",
                "BepInEx/plugins/LethalPerformance/lib_burst_generated.data"
            ];
            foreach (string entryName in entries)
            {
                using Stream entry = archive.CreateEntry(entryName).Open();
                entry.Write(validMinimalPe);
            }
        });
        ScanReport modReport = await ScanV051FixtureAsync(modZip, scanner: null, inspectArchives: true);
        Finding[] modMismatches = modReport.Findings
            .Where(f => f.RuleId == "CONTENT-EXTENSION-MISMATCH" && f.ContentPath?.Contains("!/", StringComparison.Ordinal) == true)
            .ToArray();
        IReadOnlySet<string> modRefs = FindingPriorityPresentation.ReferenceFindingIds(modReport);
        Check("V052 压缩包内显式 PE 双后缀与 lib_burst_generated.data 降为 Low(15)、完成哈希并全部折叠进参考",
            modMismatches.Length == 4 &&
            modMismatches.All(f => f is { Severity: FindingSeverity.Low, Score: 15, CanRemediate: false } &&
                f.Sha256 is not null && modRefs.Contains(f.Id)));

        Finding? topDat = await MismatchFor("stage2.dat", inertPe);
        Finding? topData = await MismatchFor("payload.data", inertPe);
        Finding? topBin = await MismatchFor("loader.bin", inertPe);
        string dataZip = Path.Combine(directory, "generic-data.zip");
        CreateZip(dataZip, archive =>
        {
            using Stream entry = archive.CreateEntry("assets/payload.data").Open();
            entry.Write(validMinimalPe);
        });
        ScanReport dataZipReport = await ScanV051FixtureAsync(dataZip, scanner: null, inspectArchives: true);
        Finding? nestedData = dataZipReport.Findings.SingleOrDefault(f =>
            f.RuleId == "CONTENT-EXTENSION-MISMATCH" && f.ContentPath?.Contains("!/", StringComparison.Ordinal) == true);
        IReadOnlySet<string> dataZipRefs = FindingPriorityPresentation.ReferenceFindingIds(dataZipReport);
        Check("V052 泛用 .dat/.data/.bin（含压缩包内嵌）降为 Medium(40) 且留在主表复核",
            topDat is { Severity: FindingSeverity.Medium, Score: 40 } &&
            topData is { Severity: FindingSeverity.Medium, Score: 40 } &&
            topBin is { Severity: FindingSeverity.Medium, Score: 40 } &&
            nestedData is { Severity: FindingSeverity.Medium, Score: 40 } &&
            !dataZipRefs.Contains(nestedData.Id));

        // 验证同包存在精确恶意哈希时，即使包含 Mod.dll.old，实质检测仍正常触发 Critical 且不可被降噪跳过。
        byte[] markedPe = [.. CreateV0117PeHeader(), .. "inert v052 exact hash marker inside mod zip"u8];
        string markedHash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(markedPe));
        string mixedZip = Path.Combine(directory, "mod-with-exact-hash.zip");
        CreateZip(mixedZip, archive =>
        {
            using (Stream oldEntry = archive.CreateEntry("BepInEx/plugins/Mod/Mod.dll.old").Open())
                oldEntry.Write(inertPe);
            using (Stream evilEntry = archive.CreateEntry("BepInEx/plugins/Mod/Evil.dll.old").Open())
                evilEntry.Write(markedPe);
        });
        RuleSet exactRules = new()
        {
            KnownHashes =
            [
                new HashRule
                {
                    Id = "TEST-V052-INERT-DLL-OLD-HASH",
                    Sha256 = markedHash,
                    Label = "Inert v052 hash fixture",
                    Malware = true,
                    Severity = FindingSeverity.Critical
                }
            ]
        };
        ScanReport mixedReport;
        using (ContentScanner exactScanner = new(exactRules))
            mixedReport = await ScanV051FixtureAsync(mixedZip, exactScanner, inspectArchives: true);
        Check("V052 显式 PE 双后缀降噪不跳过实质检测（精确恶意哈希仍报 Critical 且可处置）",
            mixedReport.Findings.Any(f =>
                f.RuleId == "TEST-V052-INERT-DLL-OLD-HASH" &&
                f.Severity == FindingSeverity.Critical &&
                f.Score == 100 &&
                f.IsKnownMalware &&
                f.CanRemediate &&
                f.Sha256 == markedHash));

        // 使用桩签名器隔离签名判定：顶层物理单后缀 .old 备份在“有效签名”时降级，嵌套成员即使桩返回有效也不降级。
        using (ContentScanner stubValid = new(new RuleSet()) { PeSignatureVerifier = static (_, _) => SignatureStatus.Valid })
        {
            Finding? stubOld = await MismatchFor("payload.old", inertPe, stubValid);
            Check("V051 顶层物理单后缀 .old 备份经句柄绑定签名校验有效时降为 Low(15)",
                stubOld is { Severity: FindingSeverity.Low, Score: 15 });
        }

        string nestedZip = Path.Combine(directory, "nested-backup.zip");
        CreateZip(nestedZip, archive =>
        {
            using Stream entry = archive.CreateEntry("bin/payload.bak").Open();
            entry.Write(inertPe);
        });
        ScanReport nestedReport;
        using (ContentScanner stubNested = new(new RuleSet()) { PeSignatureVerifier = static (_, _) => SignatureStatus.Valid })
            nestedReport = await ScanV051FixtureAsync(nestedZip, stubNested, inspectArchives: true);
        Finding? nested = nestedReport.Findings.FirstOrDefault(f =>
            f.RuleId == "CONTENT-EXTENSION-MISMATCH" && f.ContentPath?.Contains("!/", StringComparison.Ordinal) == true);
        Check("V051 压缩包内嵌单后缀 .bak PE 不参与签名降级并保持 High(65)",
            nested is { Severity: FindingSeverity.High, Score: 65 });

        string signedSource = ResolveSignedDotnetHostPath();
        string signedProbe = Path.Combine(directory, "signed-probe.exe");
        File.Copy(signedSource, signedProbe, overwrite: true);
        if (AuthenticodeVerifier.VerifyOffline(signedProbe).Status != SignatureStatus.Valid)
        {
            Skip("V051 真实有效签名 .bak 降级（本机离线信任缓存无法验证 dotnet.exe 签名）");
            return;
        }
        Finding? signedBak = await MismatchFor("signed-payload.bak", await File.ReadAllBytesAsync(signedSource));
        Check("V051 真实有效 Authenticode 签名的顶层单后缀 .bak PE 降为 Low(15)",
            signedBak is { Severity: FindingSeverity.Low, Score: 15 });
    }

    /// <summary>生成 512 字节结构完整的最小惰性 PE32+ 头（不含可执行代码），避免触发结构残缺覆盖缺口。</summary>
    private static byte[] CreateMinimalValidPeFixture()
    {
        byte[] pe = new byte[512];
        pe[0] = (byte)'M';
        pe[1] = (byte)'Z';
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(pe.AsSpan(0x3C), 64);
        "PE\0\0"u8.CopyTo(pe.AsSpan(64));
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(68), 0x8664); // AMD64
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(70), 1);      // NumberOfSections
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(84), 112);    // SizeOfOptionalHeader
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(88), 0x020B); // PE32+
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(88 + 60), 512); // SizeOfHeaders
        return pe;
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
