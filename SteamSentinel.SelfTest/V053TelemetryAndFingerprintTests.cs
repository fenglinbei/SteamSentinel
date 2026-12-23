using System.Buffers.Binary;
using System.IO;
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text;
using System.Text.Json;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    /// <summary>
    /// v0.5.3 遥测闭合阻塞脱敏、测试 PII 多编码零泄露、未知 cs_* 脱敏与登记恶意名白名单、
    /// 显示名/脱敏路径净化以及 ManagedCodeFingerprint 确定性与补丁鲁棒性自检。
    /// </summary>
    private static Task TestV053TelemetryAndFingerprintAsync(string root)
    {
        string work = Path.Combine(root, "v053-telemetry-fp-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(work);
        try
        {
            TestV053ClosureTelemetryToggleAndPiiZeroLeak(work);
            TestV053UnknownCacheRedactionAndMalwareAllowlist();
            TestV053DisplaySanitizationAndPathMasking();
            TestV053ManagedCodeFingerprint();
        }
        finally
        {
            try
            {
                if (Directory.Exists(work))
                    Directory.Delete(work, recursive: true);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
        return Task.CompletedTask;
    }

    private static void TestV053ClosureTelemetryToggleAndPiiZeroLeak(string work)
    {
        const string canaryUser = "V053CanaryAccount88";
        const string canaryHost = "V053-CANARY-PC-99";
        const string canarySteamId = "76561198887766554";
        const string canaryEmail = "v053.canary.user@example.invalid";
        const string secretPeInternal = "InternalPrivateTool_V053Secret";
        const string unknownFileStem = "PrivateCompanion_V053Secret";
        const string unknownDirName = "PrivateFolder_V053Secret";

        string steamRoot = Path.Combine(work, "SteamRoot");
        string configDir = Path.Combine(steamRoot, "config");
        Directory.CreateDirectory(configDir);
        File.WriteAllText(
            Path.Combine(configDir, "loginusers.vdf"),
            $$"""
            "users"
            {
                "{{canarySteamId}}"
                {
                    "AccountName"    "{{canaryUser}}"
                    "PersonaName"    "CanaryNick88"
                }
            }
            """,
            Encoding.UTF8);

        SteamLayout layout = new();
        layout.SteamRoots.Add(steamRoot);

        string blocker1Hash = Hashing.Sha256Bytes("v053-telemetry-blocker-1"u8);
        string blocker2Hash = Hashing.Sha256Bytes("v053-telemetry-blocker-2"u8);
        string blocker3Hash = Hashing.Sha256Bytes("v053-telemetry-blocker-3"u8);

        string blocker1Local = $@"C:\Users\{canaryUser}\AppData\Local\DeskMate\{unknownFileStem}.exe";
        string blocker2Local = $@"C:\Users\{canaryUser}\AppData\Local\{unknownDirName}\cs_usercanary_01234567.dat";
        string blocker3Local = $@"C:\Users\{canaryUser}\AppData\Local\DeskMateHost\DeskMateResident.exe";

        ClosurePreflightSnapshot snapshot = new(
            IsBlocked: true,
            SummaryErrorCode: "closure.resident_unknown_payload",
            Blockers:
            [
                new ClosureBlockerItem(
                    DisplayPath: $@"%LOCALAPPDATA%\DeskMate\{unknownFileStem}.exe",
                    LocalPath: blocker1Local,
                    FileName: $"{unknownFileStem}.exe",
                    Reason: ClosureBlockReason.UnknownPayload,
                    ErrorCode: "closure.resident_unknown_payload",
                    IsRunning: false,
                    HasAutostartReference: true,
                    IsSigned: false,
                    FileSizeBytes: 198431,
                    Sha256: blocker1Hash,
                    Fingerprint: new ClosureBlockerFingerprint(
                        IsManagedPe: true,
                        ManifestResourceCount: 2,
                        PInvokeHits: ["VirtualAlloc"],
                        LoadsSiblingAssembly: true,
                        FamilyTokenIds: ["DeskMate"],
                        ReadStatus: "Complete",
                        SizeBucket: "64KB-256KB")),
                new ClosureBlockerItem(
                    DisplayPath: $@"%LOCALAPPDATA%\{unknownDirName}\cs_usercanary_01234567.dat",
                    LocalPath: blocker2Local,
                    FileName: "cs_usercanary_01234567.dat",
                    Reason: ClosureBlockReason.UnknownPayload,
                    ErrorCode: "closure.resident_unknown_payload",
                    IsRunning: false,
                    HasAutostartReference: false,
                    IsSigned: false,
                    FileSizeBytes: 47123,
                    Sha256: blocker2Hash,
                    Fingerprint: new ClosureBlockerFingerprint(
                        IsManagedPe: false,
                        ManifestResourceCount: 0,
                        PInvokeHits: [],
                        LoadsSiblingAssembly: false,
                        FamilyTokenIds: [],
                        ReadStatus: "Ok",
                        SizeBucket: "16KB-64KB")),
                new ClosureBlockerItem(
                    DisplayPath: @"%LOCALAPPDATA%\DeskMateHost\DeskMateResident.exe",
                    LocalPath: blocker3Local,
                    FileName: "DeskMateResident.exe",
                    Reason: ClosureBlockReason.UnknownPayload,
                    ErrorCode: "closure.resident_unknown_payload",
                    IsRunning: true,
                    HasAutostartReference: false,
                    IsSigned: false,
                    FileSizeBytes: 312907,
                    Sha256: blocker3Hash,
                    Fingerprint: new ClosureBlockerFingerprint(
                        IsManagedPe: true,
                        ManifestResourceCount: 1,
                        PInvokeHits: [],
                        LoadsSiblingAssembly: false,
                        FamilyTokenIds: [],
                        ReadStatus: "Ok",
                        SizeBucket: "256KB-1MB"))
            ],
            PlaceholderNotes: ["closure.systray_system_copy"],
            IncompleteChecks: ["closure.scheduled_tasks_access_denied"],
            CheckedAtUtc: new DateTimeOffset(2026, 12, 24, 0, 30, 0, TimeSpan.Zero));

        ScanReport report = new()
        {
            ProductVersion = "0.5.3",
            RuleSetVersion = "2026.12.23.1",
            MachineName = canaryHost,
            UserName = canaryUser,
            Findings =
            [
                new Finding
                {
                    RuleId = "V053-TELEMETRY-FINDING",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.High,
                    Score = 80,
                    Title = "Diagnostic canary context",
                    Description = $"Host {canaryHost} user {canaryUser} steam {canarySteamId} mail {canaryEmail}",
                    Target = $@"C:\Users\{canaryUser}\Desktop\personal-note.txt",
                    Evidence = $"Email={canaryEmail}; SteamId={canarySteamId}",
                    PeProductName = $"{secretPeInternal} for {canaryUser}",
                    PeCompanyName = $"Org {canaryHost}"
                }
            ]
        };

        TelemetryEnvironmentOverrides envOverrides = new()
        {
            UserName = canaryUser,
            MachineName = canaryHost,
            UserProfileDirectory = $@"C:\Users\{canaryUser}",
            LocalAppDataDirectory = $@"C:\Users\{canaryUser}\AppData\Local",
            AppDataDirectory = $@"C:\Users\{canaryUser}\AppData\Roaming",
            ProgramDataDirectory = @"C:\ProgramData",
            KnownAccountAliases = [canaryUser, canaryEmail]
        };

        // 1. 默认（IncludeBlockerIdentifiers = false）：不含 Sha256、精确字节大小、原始路径/未知文件名、PE 内部名
        TelemetrySanitizeResult defaultOff = TelemetrySanitizer.Sanitize(new TelemetrySanitizationInput
        {
            ScanReport = report,
            SteamLayout = layout,
            ClosurePreflight = snapshot,
            UserNote = $"Contact {canaryEmail} on {canaryHost} ({canaryUser} / {canarySteamId})",
            EnvironmentOverrides = envOverrides
        });

        TelemetryClosureBlockSection? offBlock = defaultOff.Package.ClosureBlock;
        using JsonDocument offDoc = JsonDocument.Parse(defaultOff.Json);
        bool offJsonExists = offDoc.RootElement.TryGetProperty("closureBlock", out JsonElement offJsonBlock);
        JsonElement offBlockersJson = offJsonExists ? offJsonBlock.GetProperty("blockers") : default;

        bool offDtoOk =
            offBlock is { IsBlocked: true, IdentifiersIncluded: false } &&
            offBlock.Blockers.Count == 3 &&
            offBlock.Blockers.All(b => b.Sha256 is null) &&
            offBlock.Blockers[0].DirectoryToken == "DeskMate" &&
            offBlock.Blockers[0].FileToken == "[UNKNOWN_FILE]" &&
            offBlock.Blockers[0].SizeBucket == "64KB-256KB" &&
            offBlock.Blockers[0].IsManagedPe &&
            offBlock.Blockers[0].ManifestResourceCount == 2 &&
            offBlock.Blockers[0].PInvokeHits.SequenceEqual(["VirtualAlloc"], StringComparer.Ordinal) &&
            offBlock.Blockers[0].FamilyTokenIds.SequenceEqual(["DeskMate"], StringComparer.Ordinal) &&
            offBlock.Blockers[0].ReadStatus == "Complete" &&
            offBlock.Blockers[0].LoadsSiblingAssembly &&
            offBlock.Blockers[1].DirectoryToken == "[UNKNOWN_DIR]" &&
            offBlock.Blockers[1].FileToken == "[UNKNOWN_FILE]" &&
            offBlock.Blockers[2].DirectoryToken == "DeskMateHost" &&
            offBlock.Blockers[2].FileToken == "DeskMateResident.exe" &&
            offBlock.PlaceholderNotes.Contains("closure.systray_system_copy", StringComparer.Ordinal) &&
            offBlock.IncompleteChecks.Contains("closure.scheduled_tasks_access_denied", StringComparer.Ordinal);

        bool offJsonOk =
            offJsonExists &&
            !offJsonBlock.GetProperty("identifiersIncluded").GetBoolean() &&
            offBlockersJson.GetArrayLength() == 3 &&
            offBlockersJson.EnumerateArray().All(item =>
                !item.TryGetProperty("sha256", out _) &&
                !item.TryGetProperty("fileSizeBytes", out _) &&
                !item.TryGetProperty("localPath", out _) &&
                !item.TryGetProperty("fileName", out _)) &&
            !defaultOff.Json.Contains(blocker1Hash, StringComparison.OrdinalIgnoreCase) &&
            !defaultOff.Json.Contains(blocker2Hash, StringComparison.OrdinalIgnoreCase) &&
            !defaultOff.Json.Contains(blocker3Hash, StringComparison.OrdinalIgnoreCase) &&
            !defaultOff.Json.Contains("198431", StringComparison.Ordinal) &&
            !defaultOff.Json.Contains("47123", StringComparison.Ordinal) &&
            !defaultOff.Json.Contains("312907", StringComparison.Ordinal) &&
            !defaultOff.Json.Contains(unknownFileStem, StringComparison.OrdinalIgnoreCase) &&
            !defaultOff.Json.Contains(unknownDirName, StringComparison.OrdinalIgnoreCase) &&
            !defaultOff.Json.Contains("usercanary", StringComparison.OrdinalIgnoreCase) &&
            !offJsonBlock.GetRawText().Contains(secretPeInternal, StringComparison.OrdinalIgnoreCase);

        Check("V053 TelemetrySanitizer ClosurePreflight 默认关闭识别码开关时不带 Sha256/精确大小/原路径/原文件名/PE内部名",
            offDtoOk && offJsonOk);

        // 2. IncludeBlockerIdentifiers = true：仅附带对应阻塞文件 Sha256，其余隐私红线不变
        TelemetrySanitizeResult optInOn = TelemetrySanitizer.Sanitize(new TelemetrySanitizationInput
        {
            ScanReport = report,
            SteamLayout = layout,
            ClosurePreflight = snapshot,
            IncludeBlockerIdentifiers = true,
            UserNote = $"Contact {canaryEmail} on {canaryHost} ({canaryUser} / {canarySteamId})",
            EnvironmentOverrides = envOverrides
        });

        TelemetryClosureBlockSection? onBlock = optInOn.Package.ClosureBlock;
        bool onDtoOk =
            onBlock is { IsBlocked: true, IdentifiersIncluded: true } &&
            onBlock.Blockers.Count == 3 &&
            string.Equals(onBlock.Blockers[0].Sha256, blocker1Hash, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(onBlock.Blockers[1].Sha256, blocker2Hash, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(onBlock.Blockers[2].Sha256, blocker3Hash, StringComparison.OrdinalIgnoreCase) &&
            onBlock.Blockers[0].FileToken == "[UNKNOWN_FILE]" &&
            onBlock.Blockers[1].DirectoryToken == "[UNKNOWN_DIR]" &&
            !optInOn.Json.Contains("198431", StringComparison.Ordinal) &&
            !optInOn.Json.Contains("47123", StringComparison.Ordinal) &&
            !optInOn.Json.Contains(unknownFileStem, StringComparison.OrdinalIgnoreCase) &&
            !optInOn.Json.Contains(unknownDirName, StringComparison.OrdinalIgnoreCase) &&
            !optInOn.Json.Contains("usercanary", StringComparison.OrdinalIgnoreCase);

        Check("V053 TelemetrySanitizer IncludeBlockerIdentifiers=true 时仅带阻塞文件 Sha256 且继续脱敏路径与文件名",
            onDtoOk);

        // 3. 测试账户用户名/机器名/SteamID/邮箱在导出 JSON（原文、UTF-16、Base64）命中 0 次
        string[] piiCanaries = [canaryUser, canaryHost, canarySteamId, canaryEmail];
        int totalPiiHits = 0;
        foreach (TelemetrySanitizeResult res in new[] { defaultOff, optInOn })
        {
            foreach (string canary in piiCanaries)
            {
                if (res.Json.Contains(canary, StringComparison.OrdinalIgnoreCase)) totalPiiHits++;
                string b64Utf8 = Convert.ToBase64String(Encoding.UTF8.GetBytes(canary));
                string b64Utf16 = Convert.ToBase64String(Encoding.Unicode.GetBytes(canary));
                if (res.Json.Contains(b64Utf8, StringComparison.Ordinal)) totalPiiHits++;
                if (res.Json.Contains(b64Utf16, StringComparison.Ordinal)) totalPiiHits++;
                if (res.Utf8JsonBytes.AsSpan().IndexOf(Encoding.Unicode.GetBytes(canary)) >= 0) totalPiiHits++;
                if (res.Utf8JsonBytes.AsSpan().IndexOf(Encoding.BigEndianUnicode.GetBytes(canary)) >= 0) totalPiiHits++;
            }
        }
        Check("V053 TelemetrySanitizer 用户名/机器名/SteamID/邮箱原文、UTF-16 与 Base64 导出命中 0 次",
            totalPiiHits == 0);

        // 4. 回归：自由文本（UserNote/RecentErrorLogs）中句末邮箱、BiDi、带空格 cs_*.zip/cs_*.dat,、双重叠文件名、阻塞容器 Engines/VPetFamily 清理
        var described = SteamSentinel.Core.Inspection.ClosureFileFingerprint.Describe(
            Encoding.ASCII.GetBytes("MZ-inert-DeskMate-marker"), ClosureBlockReason.UnknownPayload, 12345);
        string overlapShort = @"C:\Users\NoAliasUser\AppData\Local\DeskMate\helper.exe";
        string overlapLong = @"C:\Users\NoAliasUser\AppData\Local\DeskMate\SecretCorp_helper.exe";
        Guid containerNodeId = Guid.NewGuid();
        TelemetrySanitizeResult regressionSan = TelemetrySanitizer.Sanitize(new TelemetrySanitizationInput
        {
            ScanReport = new ScanReport
            {
                ProductVersion = "0.5.3",
                RuleSetVersion = "2026.12.23.1",
                Findings =
                [
                    new Finding
                    {
                        RuleId = "V053-REGRESSION",
                        Category = FindingCategory.File,
                        Severity = FindingSeverity.Medium,
                        Score = 50,
                        Title = "Regression",
                        Description = "blocker item",
                        Target = overlapLong
                    }
                ],
                Containers = new ContainerScanReport
                {
                    Nodes =
                    [
                        new ContainerScanNode
                        {
                            NodeId = containerNodeId,
                            DisplayPath = overlapShort,
                            OriginalTarget = overlapShort,
                            Length = 98765,
                            Sha256 = blocker1Hash,
                            Overall = ContainerStageStatus.Failed,
                            VPetFamily = new VPetFamilyEvidence { SourceSha256 = blocker1Hash, DerivedLength = 98765 },
                            Engines =
                            [
                                new ContainerEngineObservation
                                {
                                    Engine = "Mock",
                                    Status = ContainerStageStatus.Failed,
                                    Length = 98765,
                                    Offset = 123,
                                    Detail = "secret-detail"
                                }
                            ]
                        }
                    ]
                }
            },
            SteamLayout = layout,
            UserNote = "mail=aa@example.org. bidi=\u202E cs_alpha beta.zip cs_alpha beta.dat, cs_gamma delta.dat. cs_eps zeta.downloads SecretCorp_helper.exe vs helper.exe",
            RecentErrorLogs = ["log mail nobody@example-private.org. cs_two words.7z SecretCorp_helper.exe"],
            ClosurePreflight = new ClosurePreflightSnapshot(
                IsBlocked: true,
                SummaryErrorCode: "closure.resident_unknown_payload",
                Blockers:
                [
                    new ClosureBlockerItem(@"%LOCALAPPDATA%\DeskMate\helper.exe", overlapShort, "helper.exe",
                        ClosureBlockReason.UnknownPayload, "closure.resident_unknown_payload", false, false, false, 98765, blocker1Hash, described),
                    new ClosureBlockerItem(@"%LOCALAPPDATA%\DeskMate\SecretCorp_helper.exe", overlapLong, "SecretCorp_helper.exe",
                        ClosureBlockReason.UnknownPayload, "closure.resident_unknown_payload", false, false, false, 54321, blocker2Hash, described)
                ],
                PlaceholderNotes: [],
                IncompleteChecks: [],
                CheckedAtUtc: DateTimeOffset.UtcNow)
        });
        using JsonDocument regDoc = JsonDocument.Parse(regressionSan.Json);
        string noteOut = regDoc.RootElement.TryGetProperty("userNote", out JsonElement unEl) ? unEl.GetString() ?? "" : "";
        Check("V053 TelemetrySanitizer 回归：UserNote/日志句末邮箱、BiDi、带空格cs_*.zip/dat,、双重叠文件名、Engines/VPetFamily清理与Describe",
            described.FamilyTokenIds.Contains("DeskMate", StringComparer.Ordinal) &&
            described.ReadStatus == "InvalidPE" &&
            noteOut.Contains("[EMAIL_REDACTED].", StringComparison.Ordinal) &&
            !regressionSan.Json.Contains("aa@example.org", StringComparison.OrdinalIgnoreCase) &&
            !regressionSan.Json.Contains("nobody@example-private.org", StringComparison.OrdinalIgnoreCase) &&
            !regressionSan.Json.Contains('\u202E') &&
            !regressionSan.Json.Contains("cs_alpha", StringComparison.OrdinalIgnoreCase) &&
            !regressionSan.Json.Contains("beta.zip", StringComparison.OrdinalIgnoreCase) &&
            !regressionSan.Json.Contains("beta.dat", StringComparison.OrdinalIgnoreCase) &&
            !regressionSan.Json.Contains("delta.dat", StringComparison.OrdinalIgnoreCase) &&
            !regressionSan.Json.Contains("zeta.downloads", StringComparison.OrdinalIgnoreCase) &&
            !regressionSan.Json.Contains("words.7z", StringComparison.OrdinalIgnoreCase) &&
            !regressionSan.Json.Contains("SecretCorp", StringComparison.OrdinalIgnoreCase) &&
            !regressionSan.Json.Contains("98765", StringComparison.Ordinal) &&
            regressionSan.Package.Scan.Containers?.AbnormalAncestorChains.All(n =>
                n.Length == 0 && n.VPetFamily is null && n.Engines.All(e => e.Length == 0)) == true);
    }

    private static void TestV053UnknownCacheRedactionAndMalwareAllowlist()
    {
        const string fakeUser = "CacheRedactionTester";
        string unknownCachePath = $@"C:\Users\{fakeUser}\AppData\Local\Microsoft\Windows\Caches\cs_usercanary_01234567.dat";
        string registeredMalwarePath = $@"C:\Users\{fakeUser}\AppData\Local\DeskMate\SteamAlertCore.dll";

        ScanReport report = new()
        {
            ProductVersion = "0.5.3",
            RuleSetVersion = "2026.12.23.1",
            MachineName = "CACHE-REDACT-HOST",
            UserName = fakeUser,
            Findings =
            [
                new Finding
                {
                    RuleId = "V053-UNKNOWN-CS",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.Medium,
                    Score = 40,
                    Title = "Unknown cache entry",
                    Description = "Observed cs_usercanary_01234567.dat and sibling cs_privatetoken_9999.tmp in caches",
                    Target = unknownCachePath,
                    Evidence = $"Path={unknownCachePath}",
                    IsKnownMalware = false
                },
                new Finding
                {
                    RuleId = "STEAMALERT-CORE-20261213",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.Critical,
                    Score = 100,
                    Title = "Known core payload",
                    Description = "Matched registered malware component SteamAlertCore.dll",
                    Target = registeredMalwarePath,
                    Sha256 = "A574F8D245C7BCE651655B69C944B672E770BDF62CFC5DD4821149423F82A04E",
                    Evidence = "Component=SteamAlertCore.dll",
                    IsKnownMalware = true
                }
            ]
        };

        TelemetrySanitizeResult result = TelemetrySanitizer.Sanitize(new TelemetrySanitizationInput
        {
            ScanReport = report,
            EnvironmentOverrides = new TelemetryEnvironmentOverrides
            {
                UserName = fakeUser,
                MachineName = "CACHE-REDACT-HOST",
                UserProfileDirectory = $@"C:\Users\{fakeUser}",
                LocalAppDataDirectory = $@"C:\Users\{fakeUser}\AppData\Local"
            }
        });

        TelemetryFinding? unknownFinding = result.Package.Scan.Findings.FirstOrDefault(f => f.RuleId == "V053-UNKNOWN-CS");
        TelemetryFinding? malwareFinding = result.Package.Scan.Findings.FirstOrDefault(f => f.RuleId == "STEAMALERT-CORE-20261213");

        Check("V053 未知 cs_* 文件名整体脱敏为 cs_[REDACTED] 不泄露自定义片段，且白名单保留已登记恶意名 SteamAlertCore.dll",
            unknownFinding is not null &&
            unknownFinding.Target.Contains("cs_[REDACTED]", StringComparison.Ordinal) &&
            unknownFinding.Description.Contains("cs_[REDACTED]", StringComparison.Ordinal) &&
            !result.Json.Contains("usercanary", StringComparison.OrdinalIgnoreCase) &&
            !result.Json.Contains("privatetoken", StringComparison.OrdinalIgnoreCase) &&
            !result.Json.Contains("01234567", StringComparison.Ordinal) &&
            malwareFinding is not null &&
            malwareFinding.Target.Contains("SteamAlertCore.dll", StringComparison.Ordinal) &&
            result.Json.Contains("SteamAlertCore.dll", StringComparison.Ordinal));
    }

    private static void TestV053DisplaySanitizationAndPathMasking()
    {
        const string dirtyName = "\u202Egpj.exe\u200E\u200F\u202A\u202B\u202C\u202D\u2066\u2067\u2068\u2069\r\n\t\0\u0007\u001F\u007F";
        string cleaned = SteamAlertClosurePreflight.SanitizeDisplayFileName(dirtyName);
        char[] forbiddenBidi =
        [
            '\u200E', '\u200F', '\u202A', '\u202B', '\u202C', '\u202D', '\u202E',
            '\u2066', '\u2067', '\u2068', '\u2069'
        ];
        bool cleanNameOk =
            cleaned == "gpj.exe" &&
            !cleaned.Any(char.IsControl) &&
            cleaned.IndexOfAny(forbiddenBidi) < 0 &&
            SteamAlertClosurePreflight.SanitizeDisplayFileName("DeskMateResident.exe") == "DeskMateResident.exe";

        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string userName = Environment.UserName;

        string maskedLocal = SteamAlertClosurePreflight.FormatMaskedDisplayPath(Path.Combine(localAppData, "DeskMate", "sample.exe"));
        string maskedRoaming = SteamAlertClosurePreflight.FormatMaskedDisplayPath(Path.Combine(appData, "DeskMate", "sample.exe"));
        string maskedProfile = SteamAlertClosurePreflight.FormatMaskedDisplayPath(Path.Combine(userProfile, "Desktop", "sample.exe"));
        string maskedSynthetic = SteamAlertClosurePreflight.FormatMaskedDisplayPath(@"C:\Users\SyntheticUserV053\AppData\Local\DeskMate\sample.exe");

        bool noRealUserLeak = string.IsNullOrWhiteSpace(userName) ||
            (!maskedLocal.Contains(userName, StringComparison.OrdinalIgnoreCase) &&
             !maskedRoaming.Contains(userName, StringComparison.OrdinalIgnoreCase) &&
             !maskedProfile.Contains(userName, StringComparison.OrdinalIgnoreCase));

        bool maskOk =
            maskedLocal.StartsWith(@"%LOCALAPPDATA%\", StringComparison.OrdinalIgnoreCase) &&
            maskedRoaming.StartsWith(@"%APPDATA%\", StringComparison.OrdinalIgnoreCase) &&
            maskedProfile.StartsWith(@"%USERPROFILE%\", StringComparison.OrdinalIgnoreCase) &&
            !maskedSynthetic.Contains("SyntheticUserV053", StringComparison.OrdinalIgnoreCase) &&
            noRealUserLeak;

        string b1 = SteamAlertClosurePreflight.BucketFileSize(1024);
        string b2 = SteamAlertClosurePreflight.BucketFileSize(32 * 1024);
        string b3 = SteamAlertClosurePreflight.BucketFileSize(128 * 1024);
        string b4 = SteamAlertClosurePreflight.BucketFileSize(512 * 1024);
        string b5 = SteamAlertClosurePreflight.BucketFileSize(2 * 1024 * 1024);
        string b6 = SteamAlertClosurePreflight.BucketFileSize(8 * 1024 * 1024);
        bool bucketsOk = new[] { b1, b2, b3, b4, b5, b6 }.All(b => !string.IsNullOrWhiteSpace(b)) &&
            new[] { b1, b2, b3, b4, b5, b6 }.Distinct(StringComparer.OrdinalIgnoreCase).Count() == 6;

        Check("V053 SanitizeDisplayFileName 剥离控制符与 BiDi 字符、FormatMaskedDisplayPath 折叠用户目录且 BucketFileSize 准确分桶",
            cleanNameOk && maskOk && bucketsOk);
    }

    private static void TestV053ManagedCodeFingerprint()
    {
        static bool IsUpperHex64(string? value) =>
            value is { Length: 64 } &&
            value.All(c => (c is >= '0' and <= '9') || (c is >= 'A' and <= 'F'));

        // 1. 真实程序集校验：自身程序集可稳定算出 64 位大写 hex SHA-256，与 System.Text.Json 不碰撞
        string selfAsmPath = typeof(ManagedCodeFingerprint).Assembly.Location;
        string otherAsmPath = typeof(JsonSerializer).Assembly.Location;
        byte[] selfBytes = File.ReadAllBytes(selfAsmPath);
        byte[] otherBytes = File.ReadAllBytes(otherAsmPath);

        bool selfSpan1Ok = ManagedCodeFingerprint.TryCompute(selfBytes.AsSpan(), out ManagedCodeFingerprintResult? selfFp1);
        bool selfSpan2Ok = ManagedCodeFingerprint.TryCompute(selfBytes.AsSpan(), out ManagedCodeFingerprintResult? selfFp2);
        bool selfStreamOk;
        ManagedCodeFingerprintResult? selfFpStream;
        using (MemoryStream ms = new(selfBytes, writable: false))
        {
            selfStreamOk = ManagedCodeFingerprint.TryCompute(ms, out selfFpStream);
        }
        bool otherOk = ManagedCodeFingerprint.TryCompute(otherBytes.AsSpan(), out ManagedCodeFingerprintResult? otherFp);

        Check("V053 ManagedCodeFingerprint 对自身程序集产出确定性 64 位大写 hex 指纹且与其他程序集无碰撞",
            selfSpan1Ok && selfSpan2Ok && selfStreamOk && otherOk &&
            selfFp1 is not null && selfFp2 is not null && selfFpStream is not null && otherFp is not null &&
            IsUpperHex64(selfFp1.CodeSha256) &&
            IsUpperHex64(otherFp.CodeSha256) &&
            selfFp1.CodeSha256 == selfFp2.CodeSha256 &&
            selfFp1.CodeSha256 == selfFpStream.CodeSha256 &&
            selfFp1.TypeCount > 0 && selfFp1.MethodCount > 0 &&
            selfFp1.CodeSha256 != otherFp.CodeSha256);

        // 2. 二进制定位 PE TimeDateStamp + MVID GUID 槽位打补丁 -> 指纹完全一致；重编译不同模块名 -> 指纹一致；改 IL 或 UserString -> 指纹必变
        byte[] basePe = V053BuildFingerprintFixturePe("V053FingerprintFixture", "v053_fp_mod_a.dll", "v053-canary-userstring", 42, useSub: false);
        byte[] renamedModulePe = V053BuildFingerprintFixturePe("V053FingerprintFixture", "v053_fp_mod_b.dll", "v053-canary-userstring", 42, useSub: false);
        byte[] ilConstMutatedPe = V053BuildFingerprintFixturePe("V053FingerprintFixture", "v053_fp_mod_a.dll", "v053-canary-userstring", 43, useSub: false);
        byte[] ilOpcodeMutatedPe = V053BuildFingerprintFixturePe("V053FingerprintFixture", "v053_fp_mod_a.dll", "v053-canary-userstring", 42, useSub: true);
        byte[] userStringMutatedPe = V053BuildFingerprintFixturePe("V053FingerprintFixture", "v053_fp_mod_a.dll", "v053-mutated-userstring", 42, useSub: false);

        byte[] patchedPe = V053PatchTimeDateStampAndMvid(basePe, out bool patchVerified);

        bool baseOk = ManagedCodeFingerprint.TryCompute(basePe.AsSpan(), out ManagedCodeFingerprintResult? baseFp);
        bool patchedOk = ManagedCodeFingerprint.TryCompute(patchedPe.AsSpan(), out ManagedCodeFingerprintResult? patchedFp);
        bool renamedOk = ManagedCodeFingerprint.TryCompute(renamedModulePe.AsSpan(), out ManagedCodeFingerprintResult? renamedFp);
        bool ilConstOk = ManagedCodeFingerprint.TryCompute(ilConstMutatedPe.AsSpan(), out ManagedCodeFingerprintResult? ilConstFp);
        bool ilOpcodeOk = ManagedCodeFingerprint.TryCompute(ilOpcodeMutatedPe.AsSpan(), out ManagedCodeFingerprintResult? ilOpcodeFp);
        bool strOk = ManagedCodeFingerprint.TryCompute(userStringMutatedPe.AsSpan(), out ManagedCodeFingerprintResult? strFp);

        Check("V053 ManagedCodeFingerprint 仅改 PE TimeDateStamp/MVID 或模块名时指纹完全一致",
            patchVerified &&
            Hashing.Sha256Bytes(patchedPe) != Hashing.Sha256Bytes(basePe) &&
            baseOk && patchedOk && renamedOk &&
            baseFp is not null && patchedFp is not null && renamedFp is not null &&
            IsUpperHex64(baseFp.CodeSha256) &&
            patchedFp.CodeSha256 == baseFp.CodeSha256 &&
            renamedFp.CodeSha256 == baseFp.CodeSha256 &&
            patchedFp.TypeCount == baseFp.TypeCount &&
            patchedFp.MethodCount == baseFp.MethodCount &&
            patchedFp.UserStringCount == baseFp.UserStringCount);

        Check("V053 ManagedCodeFingerprint 改动 IL 常量/指令或 UserString 字面量后指纹必然变化",
            baseFp is not null &&
            ilConstOk && ilConstFp is not null && ilConstFp.CodeSha256 != baseFp.CodeSha256 &&
            ilOpcodeOk && ilOpcodeFp is not null && ilOpcodeFp.CodeSha256 != baseFp.CodeSha256 &&
            strOk && strFp is not null && strFp.CodeSha256 != baseFp.CodeSha256);

        // 3. 边界拒绝：空字节、非 PE、截断头与超长流返回 false
        bool rejectsEmpty = !ManagedCodeFingerprint.TryCompute(ReadOnlySpan<byte>.Empty, out ManagedCodeFingerprintResult? emptyRes) && emptyRes is null;
        bool rejectsNonPe = !ManagedCodeFingerprint.TryCompute("not a portable executable"u8, out ManagedCodeFingerprintResult? nonPeRes) && nonPeRes is null;
        bool rejectsTruncated = !ManagedCodeFingerprint.TryCompute(basePe.AsSpan(0, 64), out ManagedCodeFingerprintResult? truncRes) && truncRes is null;
        Check("V053 ManagedCodeFingerprint 对空数据、非 PE 与截断镜像安全返回 false",
            rejectsEmpty && rejectsNonPe && rejectsTruncated);
    }

    private static byte[] V053BuildFingerprintFixturePe(
        string assemblyName,
        string moduleName,
        string userStringLiteral,
        int constantValue,
        bool useSub)
    {
        PersistedAssemblyBuilder assembly = new(new AssemblyName(assemblyName), typeof(object).Assembly);
        ModuleBuilder module = assembly.DefineDynamicModule(moduleName);
        TypeBuilder type = module.DefineType("V053FingerprintFixture.Probe", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
        ILGenerator guard = type.DefineTypeInitializer().GetILGenerator();
        guard.Emit(OpCodes.Newobj, typeof(NotSupportedException).GetConstructor(Type.EmptyTypes)!);
        guard.Emit(OpCodes.Throw);

        MethodBuilder method = type.DefineMethod(
            "Evaluate",
            MethodAttributes.Public | MethodAttributes.Static,
            typeof(int),
            [typeof(int)]);
        ILGenerator il = method.GetILGenerator();
        il.Emit(OpCodes.Ldstr, userStringLiteral);
        il.Emit(OpCodes.Callvirt, typeof(string).GetProperty(nameof(string.Length))!.GetMethod!);
        il.Emit(OpCodes.Ldc_I4, constantValue);
        il.Emit(useSub ? OpCodes.Sub : OpCodes.Add);
        il.Emit(OpCodes.Ldarg_0);
        il.Emit(OpCodes.Add);
        il.Emit(OpCodes.Ret);
        type.CreateType();

        MetadataBuilder metadata = assembly.GenerateMetadata(out BlobBuilder ilBuilder, out BlobBuilder fieldData);
        ManagedPEBuilder pe = new(
            PEHeaderBuilder.CreateLibraryHeader(),
            new MetadataRootBuilder(metadata),
            ilBuilder,
            fieldData);
        BlobBuilder output = new();
        pe.Serialize(output);
        return output.ToArray();
    }

    private static byte[] V053PatchTimeDateStampAndMvid(byte[] originalPe, out bool verified)
    {
        verified = false;
        byte[] patched = (byte[])originalPe.Clone();

        int oldTimestamp;
        Guid oldMvid;
        int metadataFileOffset;
        int metadataSize;

        using (PEReader reader = new(new MemoryStream(originalPe, writable: false)))
        {
            if (!reader.HasMetadata || reader.PEHeaders.CorHeader is null)
                return patched;

            oldTimestamp = reader.PEHeaders.CoffHeader.TimeDateStamp;
            MetadataReader md = reader.GetMetadataReader();
            oldMvid = md.GetGuid(md.GetModuleDefinition().Mvid);

            DirectoryEntry metaDir = reader.PEHeaders.CorHeader.MetadataDirectory;
            int sectionIdx = reader.PEHeaders.GetContainingSectionIndex(metaDir.RelativeVirtualAddress);
            if (sectionIdx < 0)
                return patched;

            SectionHeader section = reader.PEHeaders.SectionHeaders[sectionIdx];
            metadataFileOffset = section.PointerToRawData + (metaDir.RelativeVirtualAddress - section.VirtualAddress);
            metadataSize = metaDir.Size;
        }

        // 1. 定位并修改 COFF FileHeader.TimeDateStamp（e_lfanew + 4 签名 + 4 字节偏移 = e_lfanew + 8）
        int peHeaderOffset = BinaryPrimitives.ReadInt32LittleEndian(patched.AsSpan(0x3C, 4));
        int timestampOffset = peHeaderOffset + 8;
        if (timestampOffset + 4 > patched.Length ||
            BinaryPrimitives.ReadInt32LittleEndian(patched.AsSpan(timestampOffset, 4)) != oldTimestamp)
        {
            return patched;
        }
        BinaryPrimitives.WriteInt32LittleEndian(patched.AsSpan(timestampOffset, 4), oldTimestamp ^ 0x13572468);

        // 2. 在 Metadata 区域定位并修改 #GUID 堆中的 MVID 16 字节槽位
        byte[] oldMvidBytes = oldMvid.ToByteArray();
        Span<byte> metadataSlice = patched.AsSpan(metadataFileOffset, metadataSize);
        int mvidRelOffset = metadataSlice.IndexOf(oldMvidBytes);
        if (mvidRelOffset < 0)
            return patched;
        for (int i = 0; i < 16; i++)
        {
            metadataSlice[mvidRelOffset + i] ^= 0x5A;
        }

        // 3. 回读校验补丁后的 PE 元数据仍完整可读且时间戳与 MVID 均已改变
        using (PEReader verifyReader = new(new MemoryStream(patched, writable: false)))
        {
            if (!verifyReader.HasMetadata)
                return patched;
            int newTimestamp = verifyReader.PEHeaders.CoffHeader.TimeDateStamp;
            MetadataReader newMd = verifyReader.GetMetadataReader();
            Guid newMvid = newMd.GetGuid(newMd.GetModuleDefinition().Mvid);
            verified = newTimestamp != oldTimestamp && newMvid != oldMvid;
        }

        return patched;
    }
}
