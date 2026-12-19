using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Telemetry;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    /// <summary>
    /// Phase 2 隐私净化与混合加密遥测套件：
    /// 验证路径分类脱敏、个人文件匿名化、SID HMAC 映射、loginusers 抹除、ReportPrivacy 擦洗、
    /// 512 KiB Brotli 诊断瘦身、SSDIAG1 混合加密与篡改拒绝、本机证书库私钥往返及 MicroPow 求解核验。
    /// </summary>
    private static Task TestV050Phase2TelemetryAsync(string root)
    {
        string workDir = Path.Combine(root, "v050-telemetry-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(workDir);

        TelemetrySanitizeResult sanitized = TestV050TelemetrySanitization(workDir);
        TestV050CustomRootNonAsciiAndLogFiltering();
        TestV050TelemetrySlimming();
        TestV050DiagnosticEnvelopeCrypto();
        TestV050LocalReceiverCertificateStoreRoundtrip(sanitized);
        TestV050MicroPow();

        return Task.CompletedTask;
    }

    private static TelemetrySanitizeResult TestV050TelemetrySanitization(string workDir)
    {
        // 1. 构造含本地 loginusers.vdf 的模拟 Steam 根目录，用于验证账号别名与 SteamID64 彻底抹除。
        string steamRoot = Path.Combine(workDir, "SteamRoot");
        string steamConfigDir = Path.Combine(steamRoot, "config");
        Directory.CreateDirectory(steamConfigDir);
        File.WriteAllText(
            Path.Combine(steamConfigDir, "loginusers.vdf"),
            """
            "users"
            {
                "76561198099887766"
                {
                    "AccountName"    "SecretSteamAcct"
                    "PersonaName"    "PrivatePlayerNick"
                    "RememberPassword"    "1"
                    "MostRecent"    "1"
                }
            }
            """,
            Encoding.UTF8);

        string libraryRoot = @"D:\Games\SteamLibrary";
        SteamLayout layout = new();
        layout.SteamRoots.Add(steamRoot);
        layout.LibraryRoots.Add(steamRoot);
        layout.LibraryRoots.Add(libraryRoot);
        layout.WorkshopRoots.Add(Path.Combine(libraryRoot, "steamapps", "workshop"));

        const string fakeUser = "RealPersonName";
        const string fakeHost = "ALICE-WORKSTATION-99";
        const string fakeSid = "S-1-5-21-1234567890-2345678901-3456789012-1001";
        string malwareHash = new('a', 64);
        string workshopHash = new('b', 64);

        string desktopMalware = $@"C:\Users\{fakeUser}\Desktop\EvilStealer.exe";
        string desktopPrivateArchive = $@"C:\Users\{fakeUser}\Desktop\公司财务报表.rar";
        string downloadsPrivateArchive = $@"C:\Users\{fakeUser}\Downloads\个人税务备份.zip";
        string workshopPayload = $@"{libraryRoot}\steamapps\workshop\content\431960\123456\payload.dll";
        string workshopContainer = $@"{libraryRoot}\steamapps\workshop\content\431960\123456\pack.zip!/payload.dll";

        Guid rootNodeId = Guid.NewGuid();
        Guid childAbnormalId = Guid.NewGuid();
        Guid normalNodeId = Guid.NewGuid();

        ScanReport report = new()
        {
            ProductVersion = "0.5.0",
            BuildIdentity = "0.5.0+selftest",
            RuleSetVersion = "2026.12.13.1",
            MachineName = fakeHost,
            UserName = fakeUser,
            Mode = ScanMode.Full,
            Coverage = ScanCoverage.Partial,
            StatusSchemaVersion = ScanExecution.SchemaVersion,
            ExecutionState = ScanExecutionState.Completed,
            ExecutionReasonCode = ReasonCodes.ArchiveEncrypted,
            Roots =
            [
                $@"C:\Users\{fakeUser}\Desktop",
                $@"C:\Users\{fakeUser}\Downloads",
                libraryRoot
            ],
            CandidateRoots = [$@"C:\Users\{fakeUser}\Documents"],
            Findings =
            [
                new Finding
                {
                    RuleId = "KNOWN-STEALER-01",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.Critical,
                    Score = 100,
                    Title = "Confirmed stealer executable",
                    Description = $@"Detected on {desktopMalware} on host {fakeHost}",
                    Target = desktopMalware,
                    Evidence = $"Malware match at {desktopMalware}; token=super-secret-token-xyz",
                    Sha256 = malwareHash,
                    IsKnownMalware = true,
                    CanRemediate = true
                },
                new Finding
                {
                    RuleId = "ARCHIVE-ENCRYPTED-NOT-SCANNED",
                    Category = FindingCategory.Coverage,
                    Severity = FindingSeverity.Information,
                    Score = 0,
                    Title = "Encrypted personal archive skipped",
                    Description = $@"Skipped encrypted archive 公司财务报表.rar under C:\Users\{fakeUser}\Desktop",
                    Target = desktopPrivateArchive,
                    Evidence = $"Archive {desktopPrivateArchive} requires password",
                    ReasonCode = ReasonCodes.ArchiveEncrypted,
                    IsKnownMalware = false
                },
                new Finding
                {
                    RuleId = "HEUR-WORKSHOP-DLL",
                    Category = FindingCategory.WallpaperEngine,
                    Severity = FindingSeverity.High,
                    Score = 85,
                    Title = "Suspicious workshop payload",
                    Description = $"Located at {workshopPayload}",
                    Target = workshopPayload,
                    ContentPath = workshopContainer,
                    WorkshopId = "123456",
                    AppId = "431960",
                    Sha256 = workshopHash,
                    Evidence = $"Workshop artifact {workshopPayload}",
                    IsKnownMalware = false
                },
                new Finding
                {
                    RuleId = "REG-RUN-PERSIST",
                    Category = FindingCategory.Persistence,
                    Severity = FindingSeverity.High,
                    Score = 80,
                    Title = "Suspicious Run value",
                    Description = "Run persistence",
                    Target = $@"HKU\{fakeSid}\Software\Microsoft\Windows\CurrentVersion\Run\Bad",
                    RegistryHive = "HKEY_USERS",
                    RegistryKey = $@"{fakeSid}\Software\Microsoft\Windows\CurrentVersion\Run",
                    RegistryValueName = "Bad",
                    Evidence = "Command=launcher.exe password=\"my-secret-pw\"",
                    IsKnownMalware = false
                }
            ],
            CoverageNotices =
            [
                new CoverageNotice(
                    ReasonCodes.ArchiveEncrypted,
                    $"Encrypted personal archive: {downloadsPrivateArchive}",
                    downloadsPrivateArchive)
            ],
            Containers = new ContainerScanReport
            {
                Complete = false,
                Nodes =
                [
                    new ContainerScanNode
                    {
                        NodeId = rootNodeId,
                        ParentId = null,
                        Kind = ContainerNodeKind.File,
                        DisplayPath = desktopPrivateArchive,
                        OriginalTarget = desktopPrivateArchive,
                        Format = "RAR",
                        Depth = 0,
                        Overall = ContainerStageStatus.Partial
                    },
                    new ContainerScanNode
                    {
                        NodeId = childAbnormalId,
                        ParentId = rootNodeId,
                        Kind = ContainerNodeKind.ArchiveMember,
                        DisplayPath = $"{desktopPrivateArchive}!/私密薪资表.xlsx",
                        OriginalTarget = desktopPrivateArchive,
                        Format = "XLSX",
                        Depth = 1,
                        Decryption = ContainerStageStatus.PasswordRequired,
                        Overall = ContainerStageStatus.PasswordRequired
                    },
                    new ContainerScanNode
                    {
                        NodeId = normalNodeId,
                        ParentId = null,
                        Kind = ContainerNodeKind.File,
                        DisplayPath = $@"{libraryRoot}\steamapps\workshop\content\431960\999\clean.zip",
                        OriginalTarget = $@"{libraryRoot}\steamapps\workshop\content\431960\999\clean.zip",
                        Format = "ZIP",
                        Depth = 0,
                        Recognition = ContainerStageStatus.Complete,
                        DirectoryRead = ContainerStageStatus.Complete,
                        Decryption = ContainerStageStatus.Complete,
                        Integrity = ContainerStageStatus.Complete,
                        ContentCheck = ContainerStageStatus.Complete,
                        Overall = ContainerStageStatus.Complete
                    }
                ]
            },
            TrustProxyDiagnostics = new TrustProxyDiagnosticReport
            {
                TargetUserSid = fakeSid,
                Proxies =
                [
                    new ProxyConfigurationObservation
                    {
                        Source = "WinInet",
                        Scope = "CurrentUser",
                        UserSid = fakeSid,
                        Location = $@"HKU\{fakeSid}\Internet Settings",
                        Status = DiagnosticReadStatus.Complete,
                        ProxyEnabled = true,
                        ProxyServer = "127.0.0.1:8899",
                        Detail = "Proxy enabled"
                    },
                    new ProxyConfigurationObservation
                    {
                        Source = "WinHttp",
                        Scope = "LocalMachine",
                        Location = "WinHTTP",
                        Status = DiagnosticReadStatus.Complete,
                        ProxyEnabled = false,
                        Detail = "Direct"
                    }
                ],
                Certificates =
                [
                    new CertificateObservation
                    {
                        DerSha256 = new string('c', 64),
                        Sha1Thumbprint = new string('d', 40),
                        Subject = "CN=RogueProxyRoot",
                        Issuer = "CN=RogueProxyRoot",
                        SubjectEqualsIssuer = true,
                        SelfSignatureVerified = true,
                        ChainStatus = DiagnosticReadStatus.Complete,
                        ChainFlags = ["UntrustedRoot"],
                        ChainDetail = "Self-signed root"
                    },
                    new CertificateObservation
                    {
                        DerSha256 = new string('e', 64),
                        Sha1Thumbprint = new string('f', 40),
                        Subject = "CN=Microsoft Root",
                        Issuer = "CN=Microsoft Root",
                        SubjectEqualsIssuer = false,
                        SelfSignatureVerified = false,
                        ChainStatus = DiagnosticReadStatus.Complete,
                        ChainDetail = "Valid"
                    }
                ]
            }
        };

        RemediationPlan plan = new()
        {
            RequestedBy = fakeUser,
            RequestedBySid = fakeSid,
            Actions =
            [
                new RemediationAction
                {
                    Type = RemediationActionType.QuarantineFile,
                    DisplayName = "Quarantine known stealer",
                    Target = desktopMalware,
                    ExpectedSha256 = malwareHash,
                    IsKnownMalware = true
                },
                new RemediationAction
                {
                    Type = RemediationActionType.QuarantineFile,
                    DisplayName = "Quarantine embedded host",
                    Target = $@"C:\Users\{fakeUser}\AppData\Local\WceStudents\renamed.exe",
                    ExpectedSha256 = new string('e', 64),
                    ContentEvidenceRuleId = "STEAMALERT-EMBEDDED-CORE-HOST"
                }
            ]
        };

        RemediationBatchSession batchSession = new()
        {
            SelectedFindingCount = 2,
            ExecutionStarted = true,
            ExecutionFinished = true,
            Targets =
            [
                new RemediationTargetOutcome
                {
                    Key = "done-1",
                    Target = desktopMalware,
                    State = RemediationTargetState.Completed,
                    ReasonCode = ReasonCodes.ActionsVerified
                },
                new RemediationTargetOutcome
                {
                    Key = "fail-1",
                    Target = $@"C:\Users\{fakeUser}\AppData\Local\Temp\locked.dll",
                    State = RemediationTargetState.Failed,
                    ReasonCode = ReasonCodes.ActionFailed,
                    ReasonDetails = $"Failed on {fakeHost} under user {fakeUser}"
                }
            ]
        };

        RemediationRunResult runResult = new()
        {
            PlanId = plan.PlanId,
            Success = false,
            Disposition = RemediationRunDisposition.Completed,
            VerificationStatus = RemediationVerificationStatus.ResidualDetected,
            VerificationSummary = $"Residual found on {fakeHost}",
            ManifestPath = $@"C:\ProgramData\SteamSentinel\Quarantine\manifest.json",
            Errors = [$"Access denied for {fakeSid}"],
            Actions =
            [
                new RemediationActionResult
                {
                    Type = RemediationActionType.QuarantineFile,
                    Target = desktopMalware,
                    Success = true,
                    ExecutionStatus = RemediationExecutionStatus.Succeeded,
                    VerificationStatus = RemediationVerificationStatus.Verified
                },
                new RemediationActionResult
                {
                    Type = RemediationActionType.RemoveRegistryValue,
                    Target = $@"HKU\{fakeSid}\Run\Bad",
                    Success = false,
                    ExecutionStatus = RemediationExecutionStatus.Failed,
                    Message = $"Failed to remove value for {fakeUser}",
                    VerificationStatus = RemediationVerificationStatus.ResidualDetected
                }
            ]
        };

        RemediationCaseRecord caseRecord = new()
        {
            UserSid = fakeSid,
            OriginalScan = report,
            Notes = [$"Case note for {fakeUser} / SecretSteamAcct"]
        };

        string longUserNote = $"用户 {fakeUser} 在 {fakeHost} 提交排障，token=note-secret-123，账号 PrivatePlayerNick。" +
                              string.Concat(Enumerable.Repeat("备注", 120));

        List<string> logs =
        [
            $"SteamSentinel local error report / 1\nUTC: 2026-12-10T01:00:00Z\nOldest log for {fakeUser}",
            $"SteamSentinel local error report / 1\nUTC: 2026-12-13T10:00:00Z\nPath: C:\\Users\\{fakeUser}\\AppData\\Local\\SteamSentinel\\err2.txt\nUser={PrivateSafe(fakeUser)}\nAuthorization: Bearer eyJhbGciOiSecret2",
            $"SteamSentinel local error report / 1\nUTC: 2026-12-13T12:00:00Z\nPath: C:\\Users\\{fakeUser}\\AppData\\Roaming\\SteamSentinel\\err3.txt\nSid={fakeSid}\nAccount=PrivatePlayerNick (76561198099887766)"
        ];

        TelemetrySanitizeResult result = TelemetrySanitizer.Sanitize(
            report,
            batchSession,
            plan,
            runResult,
            caseRecord,
            layout,
            longUserNote,
            logs);

        string json = result.Json;

        bool zeroPiiLeak =
            !json.Contains(fakeUser, StringComparison.OrdinalIgnoreCase) &&
            !json.Contains(fakeHost, StringComparison.OrdinalIgnoreCase) &&
            !json.Contains(fakeSid, StringComparison.OrdinalIgnoreCase) &&
            !json.Contains("公司财务报表", StringComparison.Ordinal) &&
            !json.Contains("个人税务备份", StringComparison.Ordinal) &&
            !json.Contains("私密薪资表", StringComparison.Ordinal) &&
            !json.Contains("SecretSteamAcct", StringComparison.OrdinalIgnoreCase) &&
            !json.Contains("PrivatePlayerNick", StringComparison.OrdinalIgnoreCase) &&
            !json.Contains("76561198099887766", StringComparison.Ordinal) &&
            !json.Contains("super-secret-token-xyz", StringComparison.Ordinal) &&
            !json.Contains("my-secret-pw", StringComparison.Ordinal) &&
            !json.Contains("note-secret-123", StringComparison.Ordinal) &&
            !json.Contains("eyJhbGciOiSecret2", StringComparison.Ordinal) &&
            !json.Contains("Oldest log", StringComparison.Ordinal);

        Check("V050 TelemetrySanitizer 真实用户名/SID/私人压缩包/Steam账号/口令Token在输出JSON中零残留", zeroPiiLeak);

        bool workshopAndMalwarePreserved =
            json.Contains(@"431960\\123456\\payload.dll", StringComparison.Ordinal) &&
            json.Contains(@"pack.zip!/payload.dll", StringComparison.Ordinal) &&
            json.Contains("%STEAMLIB_1%", StringComparison.Ordinal) &&
            json.Contains(@"%USERPROFILE%\\Desktop\\EvilStealer.exe", StringComparison.Ordinal) &&
            json.Contains(malwareHash, StringComparison.Ordinal) &&
            json.Contains(workshopHash, StringComparison.Ordinal);

        Check("V050 TelemetrySanitizer 完整保留公开创意工坊路径与已知恶意文件名及SHA256证据", workshopAndMalwarePreserved);

        bool personalFilesDeterministicallyAnonymized =
            Regex.IsMatch(json, @"%USERPROFILE%\\\\Desktop\\\\\[USER_FILE_#\d+\]\.rar") &&
            Regex.IsMatch(json, @"%USERPROFILE%\\\\Downloads\\\\\[USER_FILE_#\d+\]\.zip") &&
            result.Package.Scan.Containers is { AbnormalNodesCount: 2, CompletedNodes: 1, AbnormalAncestorChains.Count: 2 } &&
            result.Package.Scan.Containers.AbnormalAncestorChains[0].OriginalTarget ==
            result.Package.Scan.Containers.AbnormalAncestorChains[1].OriginalTarget;

        Check("V050 TelemetrySanitizer 个人目录普通文件确定性匿名化且保留扩展名与异常容器链", personalFilesDeterministicallyAnonymized);

        bool sidMappedAndBounded =
            result.Package.Remediation?.Plan?.RequestedBySid == "SID#1(RID:1001)" &&
            result.Package.Scan.TrustProxy?.TargetUserSid == "SID#1(RID:1001)" &&
            result.Package.Remediation?.CaseRecord?.UserSid == "SID#1(RID:1001)" &&
            result.Package.UserNote is { Length: <= TelemetrySanitizer.MaximumUserNoteCharacters } &&
            result.Package.RecentErrorLogs.Count == TelemetrySanitizer.MaximumRecentErrorLogs &&
            result.Package.RecentErrorLogs.All(l => l.Contains("2026-12-13", StringComparison.Ordinal)) &&
            result.Package.Scan.TrustProxy is { AbnormalProxies.Count: 1, AbnormalCertificates.Count: 1, TotalCertificates: 2 } &&
            result.Package.Remediation?.BatchSession is { NonCompletedTargets.Count: 1, CompletedCount: 1 } &&
            result.Package.Remediation?.RunResult is { NonSucceededActions.Count: 1, SucceededActions: 1 };

        Check("V050 TelemetrySanitizer SID单次盐HMAC映射/备注截断/最近2份日志/TrustProxy异常与失败处置明细保留", sidMappedAndBounded);

        using JsonDocument planDoc = JsonDocument.Parse(json);
        JsonElement exportedActions = planDoc.RootElement
            .GetProperty("remediation")
            .GetProperty("plan")
            .GetProperty("actions");
        bool contentEvidenceExported =
            exportedActions.GetArrayLength() == 2 &&
            !exportedActions[0].TryGetProperty("contentEvidenceRuleId", out _) &&
            exportedActions[1].TryGetProperty("contentEvidenceRuleId", out JsonElement evidenceProp) &&
            evidenceProp.GetString() == "STEAMALERT-EMBEDDED-CORE-HOST" &&
            result.Package.Remediation?.Plan?.Actions[1].ContentEvidenceRuleId == "STEAMALERT-EMBEDDED-CORE-HOST";
        Check("V050 TelemetrySanitizer plan.actions 保留 contentEvidenceRuleId 且空值省略", contentEvidenceExported);

        return result;

        static string PrivateSafe(string v) => v;
    }

    private static void TestV050CustomRootNonAsciiAndLogFiltering()
    {
        const string customRoot = @"I:\资料\假红信\测试";
        const string benignCustomFile = $@"{customRoot}\私密目录\普通文件.exe";
        const string malwareCustomFile = $@"{customRoot}\私密目录\Evil.exe";
        const string unregisteredChineseFile = @"E:\私人照片\报表.pdf";
        const string systemFile = @"C:\Windows\System32\kernel32.dll";
        const string steamGameFile = @"D:\Games\SteamLibrary\steamapps\common\Game\a.dll";
        const string embeddedProbeText = $@"此字节范围尚未由所支持的容器结构建立归属；不是恶意性判断。：{customRoot}\私密目录\probe.exe!/@unknown-7168-8";

        ScanReport report = new()
        {
            ProductVersion = "0.5.0",
            RuleSetVersion = "2026.12.13.1",
            Mode = ScanMode.Custom,
            Coverage = ScanCoverage.Partial,
            StatusSchemaVersion = ScanExecution.SchemaVersion,
            ExecutionState = ScanExecutionState.Completed,
            CompletedAtUtc = new DateTimeOffset(2026, 12, 17, 6, 0, 0, TimeSpan.Zero),
            ContentScanSettings = new()
            {
                Mode = ScanMode.Custom,
                IncludeSystem = false,
                IncludeSteam = false,
                IncludeWorkshop = false,
                CustomRoots = [customRoot]
            },
            Roots = [customRoot],
            Findings =
            [
                new Finding
                {
                    RuleId = "HEUR-CUSTOM-BENIGN",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.Medium,
                    Score = 45,
                    Target = benignCustomFile,
                    IsKnownMalware = false
                },
                new Finding
                {
                    RuleId = "KNOWN-CUSTOM-MALWARE",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.Critical,
                    Score = 100,
                    Target = malwareCustomFile,
                    Sha256 = new string('c', 64),
                    IsKnownMalware = true,
                    CanRemediate = true
                },
                new Finding
                {
                    RuleId = "HEUR-UNREG-CHINESE",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.Medium,
                    Score = 45,
                    Target = unregisteredChineseFile,
                    IsKnownMalware = false
                },
                new Finding
                {
                    RuleId = "HEUR-SYSTEM-FILE",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.Medium,
                    Score = 40,
                    Target = systemFile,
                    IsKnownMalware = false
                },
                new Finding
                {
                    RuleId = "HEUR-STEAMAPPS-FILE",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.Medium,
                    Score = 40,
                    Target = steamGameFile,
                    IsKnownMalware = false
                },
                new Finding
                {
                    RuleId = "CONTAINER-UNKNOWN-RANGE",
                    ReasonCode = ReasonCodes.UnknownContainerRange,
                    Category = FindingCategory.Coverage,
                    Severity = FindingSeverity.Information,
                    Target = $@"{customRoot}\私密目录\probe.exe",
                    Description = embeddedProbeText
                }
            ]
        };

        List<string> logs =
        [
            "SteamSentinel 0.1.19\nUTC: 2026-09-06T07:16:47Z\nlegacy old crash",
            "SteamSentinel local error report / 1\nUTC: 2026-12-16T01:00:00Z\nVersion: 0.4.2\nprev minor log",
            "SteamSentinel local error report / 1\nUTC: 2026-10-01T00:00:00Z\nVersion: 0.5.0\nstale v050 log",
            "SteamSentinel local error report / 1\nUTC: 2026-12-16T10:00:00Z\nVersion: 0.5.0\nrecent v050 log",
            "SteamSentinel local error report / 1\nUTC: 2026-12-17T05:00:00Z\nVersion: 0.5.1\nrecent v051 log"
        ];

        TelemetrySanitizeResult result = TelemetrySanitizer.Sanitize(report, recentErrorLogs: logs);
        string json = result.Json;

        bool customNoLeak =
            !json.Contains("资料", StringComparison.Ordinal) &&
            !json.Contains("假红信", StringComparison.Ordinal) &&
            !json.Contains("测试", StringComparison.Ordinal) &&
            !json.Contains("私密目录", StringComparison.Ordinal) &&
            !json.Contains("普通文件", StringComparison.Ordinal) &&
            !json.Contains("私人照片", StringComparison.Ordinal) &&
            !json.Contains("报表", StringComparison.Ordinal) &&
            !json.Contains("probe.exe", StringComparison.OrdinalIgnoreCase);

        string? benignTarget = result.Package.Scan.Findings.FirstOrDefault(f => f.RuleId == "HEUR-CUSTOM-BENIGN")?.Target;
        string? malwareTarget = result.Package.Scan.Findings.FirstOrDefault(f => f.RuleId == "KNOWN-CUSTOM-MALWARE")?.Target;
        string? unregTarget = result.Package.Scan.Findings.FirstOrDefault(f => f.RuleId == "HEUR-UNREG-CHINESE")?.Target;
        string? sysTarget = result.Package.Scan.Findings.FirstOrDefault(f => f.RuleId == "HEUR-SYSTEM-FILE")?.Target;
        string? steamTarget = result.Package.Scan.Findings.FirstOrDefault(f => f.RuleId == "HEUR-STEAMAPPS-FILE")?.Target;

        bool pathCategorizationOk =
            customNoLeak &&
            benignTarget is not null &&
            benignTarget.StartsWith(@"%USERROOT_1%\[USER_DIR_#1]\[USER_FILE_#", StringComparison.Ordinal) &&
            benignTarget.EndsWith(".exe", StringComparison.Ordinal) &&
            malwareTarget == @"%USERROOT_1%\[USER_DIR_#1]\Evil.exe" &&
            unregTarget is not null &&
            unregTarget.StartsWith(@"E:\[USER_DIR_#", StringComparison.Ordinal) &&
            unregTarget.Contains("[USER_FILE_#", StringComparison.Ordinal) &&
            unregTarget.EndsWith(".pdf", StringComparison.Ordinal) &&
            sysTarget == systemFile &&
            steamTarget == steamGameFile;

        Check("V050 TelemetrySanitizer 非系统自定义根及中文目录匿名化并保留恶意文件名与系统/Steam路径", pathCategorizationOk);

        TelemetryCoverageGroup? unknownGroup = result.Package.Scan.CoverageSummary.Groups
            .FirstOrDefault(g => g.RuleId == "CONTAINER-UNKNOWN-RANGE");
        bool coverageTextOk =
            unknownGroup is not null &&
            unknownGroup.ReasonCode == ReasonCodes.UnknownContainerRange &&
            unknownGroup.SampleDetails.Count == 1 &&
            unknownGroup.SampleDetails[0].Contains("!/@unknown-7168-8", StringComparison.Ordinal) &&
            unknownGroup.SampleDetails[0].Contains(@"[USER_FILE_#", StringComparison.Ordinal);

        Check("V050 TelemetrySanitizer 覆盖说明嵌入路径与 !/@unknown 偏移同步脱敏且保留原因码", coverageTextOk);

        bool logFilteringOk =
            result.Package.RecentErrorLogs.Count == 2 &&
            result.Package.RecentErrorLogs[0].Contains("recent v051 log", StringComparison.Ordinal) &&
            result.Package.RecentErrorLogs[1].Contains("recent v050 log", StringComparison.Ordinal) &&
            !json.Contains("legacy old crash", StringComparison.Ordinal) &&
            !json.Contains("prev minor log", StringComparison.Ordinal) &&
            !json.Contains("stale v050 log", StringComparison.Ordinal);

        Check("V050 TelemetrySanitizer 仅保留近期且与当前主次版本一致的错误日志", logFilteringOk);
    }

    private static void TestV050TelemetrySlimming()
    {
        // A. 大批量良性目录覆盖与正常容器节点折叠后不触发强制裁剪，Brotli 压缩体积远小于 512 KiB。
        ScanReport benignLargeReport = new()
        {
            ProductVersion = "0.5.0",
            RuleSetVersion = "2026.12.13.1",
            MachineName = "LARGE-BOX",
            UserName = "Tester",
            Containers = new ContainerScanReport { Complete = true }
        };

        for (int i = 0; i < 6000; i++)
        {
            benignLargeReport.Findings.Add(new Finding
            {
                RuleId = $"COVERAGE-BENIGN-{i % 5}",
                Category = FindingCategory.Coverage,
                Severity = FindingSeverity.Information,
                Target = $@"D:\SteamLibrary\steamapps\common\Game\file_{i}.pak",
                Description = "Benign skipped file " + i,
                ReasonCode = ReasonCodes.QuickContent
            });

            benignLargeReport.Containers.Nodes.Add(new ContainerScanNode
            {
                DisplayPath = $@"D:\SteamLibrary\steamapps\common\Game\pkg_{i}.zip",
                OriginalTarget = $@"D:\SteamLibrary\steamapps\common\Game\pkg_{i}.zip",
                Format = "ZIP",
                Recognition = ContainerStageStatus.Complete,
                DirectoryRead = ContainerStageStatus.Complete,
                Decryption = ContainerStageStatus.Complete,
                Integrity = ContainerStageStatus.Complete,
                ContentCheck = ContainerStageStatus.Complete,
                Overall = ContainerStageStatus.Complete
            });
        }

        benignLargeReport.Findings.Add(new Finding
        {
            RuleId = "KNOWN-THREAT-KEEP",
            Category = FindingCategory.File,
            Severity = FindingSeverity.Critical,
            Score = 100,
            Title = "Critical threat",
            Target = @"C:\Users\Tester\Desktop\dropper.exe",
            Sha256 = new string('9', 64),
            Evidence = "Must remain after folding",
            IsKnownMalware = true
        });

        TelemetrySanitizeResult foldedResult = TelemetrySanitizer.Sanitize(benignLargeReport);
        Check("V050 TelemetrySanitizer 良性覆盖明细折叠为聚合统计且保留高危检出",
            foldedResult.CompressedBytes <= TelemetrySanitizer.MaximumCompressedBytes &&
            !foldedResult.Slimmed &&
            foldedResult.Package.Scan.Findings.Count == 1 &&
            foldedResult.Package.Scan.CoverageSummary.TotalCoverageFindings == 6000 &&
            foldedResult.Package.Scan.Containers is { TotalNodes: 6000, CompletedNodes: 6000, AbnormalAncestorChains.Count: 0 });

        // B. 极端高熵巨型模拟报告：4500 条不可压缩随机 HEX 载荷（原始 JSON > 6 MiB），强制触发阶梯裁剪且保证 <= 512 KiB。
        ScanReport giantReport = new()
        {
            ProductVersion = "0.5.0",
            RuleSetVersion = "2026.12.13.1",
            MachineName = "GIANT-BOX",
            UserName = "GiantUser"
        };

        byte[] entropy = new byte[768];
        for (int i = 0; i < 4500; i++)
        {
            RandomNumberGenerator.Fill(entropy);
            string noise = Convert.ToHexString(entropy);
            FindingSeverity severity = i < 10
                ? FindingSeverity.Critical
                : (i % 3 == 0 ? FindingSeverity.High : FindingSeverity.Low);

            giantReport.Findings.Add(new Finding
            {
                RuleId = $"GIANT-RULE-{i % 20}",
                Category = FindingCategory.File,
                Severity = severity,
                Score = severity == FindingSeverity.Critical ? 100 : 50,
                Title = "Giant finding " + i,
                Description = "High entropy detail " + noise[..512],
                Target = $@"C:\ProgramData\Sample\item_{i}.bin",
                Evidence = noise,
                Sha256 = Convert.ToHexString(SHA256.HashData(entropy)),
                IsKnownMalware = i < 5
            });
        }

        int originalGiantBytes = Encoding.UTF8.GetByteCount(JsonSerializer.Serialize(giantReport));
        TelemetrySanitizeResult slimmedResult = TelemetrySanitizer.Sanitize(giantReport);
        Check("V050 TelemetrySanitizer 极端巨型高熵报告触发阶梯瘦身且 Brotli 压缩严格 <= 512 KiB",
            originalGiantBytes > 2 * 1024 * 1024 &&
            slimmedResult.CompressedBytes <= TelemetrySanitizer.MaximumCompressedBytes &&
            slimmedResult.RawJsonBytes < originalGiantBytes &&
            slimmedResult.Slimmed &&
            slimmedResult.SlimmingTier >= 1 &&
            slimmedResult.Package.Scan.Findings.Any(f => f.IsKnownMalware));
    }

    private static void TestV050DiagnosticEnvelopeCrypto()
    {
        using X509Certificate2 embeddedCert = DiagnosticEnvelopeCrypto.LoadEmbeddedCertificate();
        using RSA? embeddedPub = embeddedCert.GetRSAPublicKey();
        Check("V050 内置诊断公钥证书加载与固定40位Thumbprint核验通过",
            !embeddedCert.HasPrivateKey &&
            embeddedCert.Thumbprint == DiagnosticEnvelopeCrypto.PinnedCertificateThumbprint &&
            embeddedPub is { KeySize: 4096 });

        using RSA tempRsa = RSA.Create(4096);
        using RSA tempPub = RSA.Create();
        tempPub.ImportParameters(tempRsa.ExportParameters(false));
        using RSA wrongRsa = RSA.Create(4096);

        byte[] plaintext = Encoding.UTF8.GetBytes("{\"schemaVersion\":1,\"msg\":\"hello-ssdiag1\",\"items\":[1,2,3]}");
        string customKeyId = new('A', 40);
        DiagnosticEnvelope envelope = DiagnosticEnvelopeCrypto.EncryptAndCompress(plaintext, tempPub, customKeyId);
        string camelJson = DiagnosticEnvelopeCrypto.SerializeEnvelope(envelope);

        using JsonDocument doc = JsonDocument.Parse(camelJson);
        JsonElement rootElem = doc.RootElement;
        bool hasCamelCaseFields =
            rootElem.GetProperty("magic").GetString() == "SSDIAG1" &&
            rootElem.GetProperty("keyId").GetString() == customKeyId &&
            !string.IsNullOrEmpty(rootElem.GetProperty("wrappedKeyBase64").GetString()) &&
            !string.IsNullOrEmpty(rootElem.GetProperty("nonceBase64").GetString()) &&
            !string.IsNullOrEmpty(rootElem.GetProperty("tagBase64").GetString()) &&
            !string.IsNullOrEmpty(rootElem.GetProperty("ciphertextBase64").GetString());

        DiagnosticEnvelope reparsed = DiagnosticEnvelopeCrypto.DeserializeEnvelope(camelJson);
        byte[] decrypted = DiagnosticEnvelopeCrypto.DecryptAndDecompress(reparsed, tempRsa, customKeyId);

        Check("V050 SSDIAG1 临时RSA-4096加解密往返与camelCase JSON契约一致",
            hasCamelCaseFields && decrypted.SequenceEqual(plaintext));

        static string FlipFirstByteBase64(string b64)
        {
            byte[] data = Convert.FromBase64String(b64);
            data[0] ^= 0xFF;
            return Convert.ToBase64String(data);
        }

        bool ThrowsCrypto(Func<byte[]> action)
        {
            try
            {
                _ = action();
                return false;
            }
            catch (CryptographicException)
            {
                return true;
            }
        }

        bool tamperRejected =
            ThrowsCrypto(() => DiagnosticEnvelopeCrypto.DecryptAndDecompress(
                envelope with { CiphertextBase64 = FlipFirstByteBase64(envelope.CiphertextBase64) }, tempRsa)) &&
            ThrowsCrypto(() => DiagnosticEnvelopeCrypto.DecryptAndDecompress(
                envelope with { TagBase64 = FlipFirstByteBase64(envelope.TagBase64) }, tempRsa)) &&
            ThrowsCrypto(() => DiagnosticEnvelopeCrypto.DecryptAndDecompress(
                envelope with { NonceBase64 = FlipFirstByteBase64(envelope.NonceBase64) }, tempRsa)) &&
            ThrowsCrypto(() => DiagnosticEnvelopeCrypto.DecryptAndDecompress(
                envelope with { WrappedKeyBase64 = FlipFirstByteBase64(envelope.WrappedKeyBase64) }, tempRsa)) &&
            ThrowsCrypto(() => DiagnosticEnvelopeCrypto.DecryptAndDecompress(
                envelope with { Magic = "SSDIAG9" }, tempRsa)) &&
            ThrowsCrypto(() => DiagnosticEnvelopeCrypto.DecryptAndDecompress(
                envelope, wrongRsa)) &&
            ThrowsCrypto(() => DiagnosticEnvelopeCrypto.DecryptAndDecompress(
                envelope, tempRsa, new string('B', 40)));

        Check("V050 SSDIAG1 篡改密文/Tag/Nonce/WrappedKey/Magic/密钥均抛出CryptographicException", tamperRejected);
    }

    private static void TestV050LocalReceiverCertificateStoreRoundtrip(TelemetrySanitizeResult sanitized)
    {
        using X509Store store = new(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly);

        X509Certificate2? receiverCert = store.Certificates
            .Find(X509FindType.FindByThumbprint, DiagnosticEnvelopeCrypto.PinnedCertificateThumbprint, validOnly: false)
            .OfType<X509Certificate2>()
            .FirstOrDefault(c => c.HasPrivateKey &&
                                 string.Equals(c.Subject, "CN=SteamSentinel-Diagnostic-Receiver", StringComparison.Ordinal));

        if (receiverCert is null &&
            string.Equals(Environment.GetEnvironmentVariable("GITHUB_ACTIONS"), "true", StringComparison.OrdinalIgnoreCase))
        {
            // GitHub Runner 无开发者本机接收端私钥：校验内置固定指纹公钥证书属性与信封加密结构（保持与私钥路径一致的 2 项检查计数）。
            using X509Certificate2 embeddedCert = DiagnosticEnvelopeCrypto.LoadEmbeddedCertificate();
            Check("V050 CI 内置诊断公钥证书指纹/主题匹配且绝不含私钥",
                !embeddedCert.HasPrivateKey &&
                string.Equals(embeddedCert.Thumbprint, DiagnosticEnvelopeCrypto.PinnedCertificateThumbprint, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(embeddedCert.Subject, "CN=SteamSentinel-Diagnostic-Receiver", StringComparison.Ordinal));

            DiagnosticEnvelope ciEnvelope = DiagnosticEnvelopeCrypto.EncryptAndCompress(sanitized.Utf8JsonBytes);
            bool validEnvelopeFields =
                string.Equals(ciEnvelope.Magic, "SSDIAG1", StringComparison.Ordinal) &&
                string.Equals(ciEnvelope.KeyId, DiagnosticEnvelopeCrypto.PinnedCertificateThumbprint, StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrWhiteSpace(ciEnvelope.WrappedKeyBase64) &&
                !string.IsNullOrWhiteSpace(ciEnvelope.NonceBase64) &&
                !string.IsNullOrWhiteSpace(ciEnvelope.TagBase64) &&
                !string.IsNullOrWhiteSpace(ciEnvelope.CiphertextBase64) &&
                Convert.FromBase64String(ciEnvelope.WrappedKeyBase64).Length > 0 &&
                Convert.FromBase64String(ciEnvelope.NonceBase64).Length == 12 &&
                Convert.FromBase64String(ciEnvelope.TagBase64).Length == 16 &&
                Convert.FromBase64String(ciEnvelope.CiphertextBase64).Length > 0;
            Check("V050 CI 内置公钥产出的真实 SSDIAG1 信封结构与固定 KeyId 校验通过", validEnvelopeFields);
            return;
        }

        Check("V050 本机 Cert:\\CurrentUser\\My 存在 CN=SteamSentinel-Diagnostic-Receiver 且持有私钥",
            receiverCert is not null);
        if (receiverCert is null)
        {
            return;
        }

        try
        {
            DiagnosticEnvelope liveEnvelope = DiagnosticEnvelopeCrypto.EncryptAndCompress(sanitized.Utf8JsonBytes);
            using RSA? privateKey = receiverCert.GetRSAPrivateKey();
            bool roundtripOk = false;
            if (privateKey is not null)
            {
                byte[] restored = DiagnosticEnvelopeCrypto.DecryptAndDecompress(
                    liveEnvelope,
                    privateKey,
                    DiagnosticEnvelopeCrypto.PinnedCertificateThumbprint);
                roundtripOk = restored.SequenceEqual(sanitized.Utf8JsonBytes);
            }

            Check("V050 本机证书库私钥内存中解封内置公钥产出的真实 SSDIAG1 信封往返成功",
                liveEnvelope.KeyId == DiagnosticEnvelopeCrypto.PinnedCertificateThumbprint && roundtripOk);
        }
        finally
        {
            receiverCert.Dispose();
        }
    }

    private static void TestV050MicroPow()
    {
        const string fastChallenge = "v050-fast-token-1234";
        string fastNonce = MicroPow.Solve(fastChallenge, difficultyBits: 12);
        bool fastValid = MicroPow.Verify(fastChallenge, fastNonce, difficultyBits: 12);

        const string prodChallenge = "mG5xK9pQ2rW7zB4nL8vT1cY6jF3hD0sA";
        string prodNonce = MicroPow.Solve(prodChallenge, MicroPow.DefaultDifficultyBits);
        bool prodValid = MicroPow.Verify(prodChallenge, prodNonce, MicroPow.DefaultDifficultyBits);

        byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes($"{prodChallenge}:{prodNonce}"));
        int zeroBits = MicroPow.CountLeadingZeroBits(digest);

        bool invalidRejected =
            !MicroPow.Verify(prodChallenge, prodNonce + "9", 28) &&
            !MicroPow.Verify(prodChallenge + "x", prodNonce, MicroPow.DefaultDifficultyBits) &&
            !MicroPow.Verify(prodChallenge, "", MicroPow.DefaultDifficultyBits) &&
            !MicroPow.Verify(prodChallenge, "abc:123", 1) &&
            !MicroPow.Verify("bad:challenge", "0", 1);

        bool invalidSolveThrows = false;
        try
        {
            _ = MicroPow.Solve("bad:challenge", 12);
        }
        catch (ArgumentException)
        {
            invalidSolveThrows = true;
        }

        Check("V050 MicroPow 12-bit与18-bit求解/前导零核验及错误nonce或非法challenge拒绝",
            fastValid && prodValid && zeroBits >= 18 && invalidRejected && invalidSolveThrows);
    }
}
