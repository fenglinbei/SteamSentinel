using System.Security.Cryptography;
using System.Text.Json;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Reporting;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    /// <summary>
    /// v0.5.1 零隐私排障元数据脱敏与瘦身兼容性自检：
    /// 校验 PE 版本/时间/大小/签名枚举/WinTrust 错误码、仅含键名的 steam.cfg 列表、
    /// 证书存储区 StoreLocation/StoreName 关联以及分级瘦身 <= 512 KiB 兼容性。
    /// </summary>
    private static Task TestV051TelemetryMetadataAsync(string root)
    {
        _ = root;
        TestV051NormalPassthroughAndNullOmission();
        TestV051PeMetadataSanitizationAndPiiScrubbing();
        TestV051SignatureWinTrustAndConfigKeysValidation();
        TestV051CertificateStoreCorrelationAndSafety();
        TestV051SlimmingCompatibilityWithNewMetadata();
        return Task.CompletedTask;
    }

    private static void TestV051NormalPassthroughAndNullOmission()
    {
        DateTimeOffset nonUtcWriteTime = new(2026, 12, 17, 16, 30, 45, TimeSpan.FromHours(8));
        DateTimeOffset expectedUtcWriteTime = nonUtcWriteTime.ToUniversalTime();

        ScanReport report = new()
        {
            ProductVersion = "0.5.1",
            RuleSetVersion = "2026.12.13.1",
            MachineName = "LAB-HOST-01",
            UserName = "LabOperator",
            Findings =
            [
                new Finding
                {
                    RuleId = "V051-META-PASS",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.High,
                    Score = 80,
                    Title = "Signed binary diagnostic",
                    Target = @"D:\SteamLibrary\steamapps\workshop\content\431960\777\helper.dll",
                    FileSize = 262144,
                    FileLastWriteTimeUtc = nonUtcWriteTime,
                    PeFileVersion = "1.2.3.4",
                    PeProductName = "Steam Helper Module",
                    PeCompanyName = "Example Studio",
                    SignatureStatusName = "Untrusted",
                    WinTrustErrorHex = "0x800B0109",
                    ConfigKeyNames = ["BootStrapperInhibitAll", "BootStrapperForceAll", "Client.Beta_1-Flag"]
                },
                new Finding
                {
                    RuleId = "V051-META-ZERO-AND-NEG",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.Medium,
                    Score = 50,
                    Title = "Zero-byte and negative file size boundary",
                    Target = @"C:\ProgramData\Sample\empty.cfg",
                    FileSize = 0
                },
                new Finding
                {
                    RuleId = "V051-META-NULLS",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.Medium,
                    Score = 40,
                    Title = "Negative size should drop",
                    Target = @"C:\ProgramData\Sample\neg.bin",
                    FileSize = -42
                }
            ]
        };

        TelemetrySanitizeResult result = TelemetrySanitizer.Sanitize(report);
        TelemetryFinding? passFinding = result.Package.Scan.Findings.FirstOrDefault(f => f.RuleId == "V051-META-PASS");
        TelemetryFinding? zeroFinding = result.Package.Scan.Findings.FirstOrDefault(f => f.RuleId == "V051-META-ZERO-AND-NEG");
        TelemetryFinding? negFinding = result.Package.Scan.Findings.FirstOrDefault(f => f.RuleId == "V051-META-NULLS");

        bool dtoOk =
            !result.Slimmed &&
            result.SlimmingTier == 0 &&
            passFinding is not null &&
            passFinding.FileSize == 262144 &&
            passFinding.FileLastWriteTimeUtc == expectedUtcWriteTime &&
            passFinding.FileLastWriteTimeUtc?.Offset == TimeSpan.Zero &&
            passFinding.PeFileVersion == "1.2.3.4" &&
            passFinding.PeProductName == "Steam Helper Module" &&
            passFinding.PeCompanyName == "Example Studio" &&
            passFinding.SignatureStatusName == "Untrusted" &&
            passFinding.WinTrustErrorHex == "0x800B0109" &&
            passFinding.ConfigKeyNames is ["BootStrapperInhibitAll", "BootStrapperForceAll", "Client.Beta_1-Flag"] &&
            zeroFinding is { FileSize: 0 } &&
            negFinding is { FileSize: null };

        // 验证 JSON 输出中各新增字段的序列化与 null 省略行为。
        using JsonDocument doc = JsonDocument.Parse(result.Json);
        JsonElement findingsArray = doc.RootElement.GetProperty("scan").GetProperty("findings");
        JsonElement firstJson = findingsArray[0];
        JsonElement thirdJson = findingsArray[2];

        bool jsonOk =
            firstJson.GetProperty("fileSize").GetInt64() == 262144 &&
            firstJson.GetProperty("fileLastWriteTimeUtc").GetDateTimeOffset() == expectedUtcWriteTime &&
            firstJson.GetProperty("peFileVersion").GetString() == "1.2.3.4" &&
            firstJson.GetProperty("peProductName").GetString() == "Steam Helper Module" &&
            firstJson.GetProperty("peCompanyName").GetString() == "Example Studio" &&
            firstJson.GetProperty("signatureStatusName").GetString() == "Untrusted" &&
            firstJson.GetProperty("winTrustErrorHex").GetString() == "0x800B0109" &&
            firstJson.GetProperty("configKeyNames").GetArrayLength() == 3 &&
            !thirdJson.TryGetProperty("fileSize", out _) &&
            !thirdJson.TryGetProperty("fileLastWriteTimeUtc", out _) &&
            !thirdJson.TryGetProperty("peFileVersion", out _) &&
            !thirdJson.TryGetProperty("peProductName", out _) &&
            !thirdJson.TryGetProperty("peCompanyName", out _) &&
            !thirdJson.TryGetProperty("signatureStatusName", out _) &&
            !thirdJson.TryGetProperty("winTrustErrorHex", out _) &&
            !thirdJson.TryGetProperty("configKeyNames", out _);

        Check("V051 TelemetrySanitizer 零隐私元数据正常透传、UTC归一化与null省略", dtoOk && jsonOk);
    }

    private static void TestV051PeMetadataSanitizationAndPiiScrubbing()
    {
        const string fakeUser = "AliceSecretUser";
        const string hiddenPeUser = "HiddenPeBuilder";
        const string fakeHost = "ALICE-PRIVATE-PC";
        const string fakeSid = "S-1-5-21-987654321-123456789-555666777-1002";

        string personalFile = $@"C:\Users\{fakeUser}\Desktop\个人保密合同.docx";
        string peEmbeddedPath = $@"C:\Users\{hiddenPeUser}\Desktop\BuildSecret.exe";
        string overLongWithSurrogate = new string('A', 127) + "\U0001F600" + "TrailingText";

        ScanReport report = new()
        {
            ProductVersion = "0.5.1",
            RuleSetVersion = "2026.12.13.1",
            MachineName = fakeHost,
            UserName = fakeUser,
            Findings =
            [
                new Finding
                {
                    RuleId = "V051-PE-PII-1",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.High,
                    Score = 75,
                    Title = "Personal target reference",
                    Target = personalFile,
                    PeFileVersion = "2.0.0\r\n\t\0\u0007\u001F",
                    PeProductName = $"  \u0001Built\r\nby\t{fakeUser}\u007F on {fakeHost} ({fakeSid})\u2028",
                    PeCompanyName = $"Corp token=my-top-secret {peEmbeddedPath} 个人保密合同.docx"
                },
                new Finding
                {
                    RuleId = "V051-PE-LONG-AND-EMPTY",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.Medium,
                    Score = 50,
                    Title = "Length truncation and empty control input",
                    Target = @"C:\ProgramData\Sample\longmeta.dll",
                    PeFileVersion = "   \r\n\t\0\u0001\u007F   ",
                    PeProductName = overLongWithSurrogate,
                    PeCompanyName = new string('B', 115) + $@" C:\Users\{fakeUser}\Desktop\SecretPayload.exe"
                },
                new Finding
                {
                    RuleId = "V051-PE-HIDDEN-USER-CHECK",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.Medium,
                    Score = 45,
                    Title = "Cross-finding hidden user check",
                    Target = @"C:\ProgramData\Sample\other.dll",
                    Description = $"Built for {hiddenPeUser}"
                }
            ]
        };

        TelemetrySanitizeResult result = TelemetrySanitizer.Sanitize(report);
        TelemetryFinding? f1 = result.Package.Scan.Findings.FirstOrDefault(f => f.RuleId == "V051-PE-PII-1");
        TelemetryFinding? f2 = result.Package.Scan.Findings.FirstOrDefault(f => f.RuleId == "V051-PE-LONG-AND-EMPTY");
        TelemetryFinding? f3 = result.Package.Scan.Findings.FirstOrDefault(f => f.RuleId == "V051-PE-HIDDEN-USER-CHECK");

        string json = result.Json;
        bool zeroLeak =
            !json.Contains(fakeUser, StringComparison.OrdinalIgnoreCase) &&
            !json.Contains(hiddenPeUser, StringComparison.OrdinalIgnoreCase) &&
            !json.Contains(fakeHost, StringComparison.OrdinalIgnoreCase) &&
            !json.Contains(fakeSid, StringComparison.OrdinalIgnoreCase) &&
            !json.Contains("个人保密合同", StringComparison.Ordinal) &&
            !json.Contains("BuildSecret", StringComparison.OrdinalIgnoreCase) &&
            !json.Contains("SecretPayload", StringComparison.OrdinalIgnoreCase) &&
            !json.Contains("my-top-secret", StringComparison.OrdinalIgnoreCase);

        bool peSanitizedOk =
            f1 is not null &&
            f1.PeFileVersion == "2.0.0" &&
            f1.PeProductName is not null &&
            !f1.PeProductName.Any(char.IsControl) &&
            f1.PeProductName.Contains("[REDACTED_USER]", StringComparison.Ordinal) &&
            f1.PeProductName.Contains("[REDACTED_HOST]", StringComparison.Ordinal) &&
            f1.PeProductName.Contains("SID#1(RID:1002)", StringComparison.Ordinal) &&
            f1.PeCompanyName is not null &&
            f1.PeCompanyName.Contains("%USERPROFILE%\\Desktop\\[USER_FILE_#", StringComparison.Ordinal) &&
            f1.PeCompanyName.Contains("[REDACTED]", StringComparison.Ordinal) &&
            f2 is not null &&
            f2.PeFileVersion is null &&
            f2.PeProductName is { Length: <= 128 } &&
            f2.PeProductName.EndsWith("…", StringComparison.Ordinal) &&
            !char.IsHighSurrogate(f2.PeProductName[^2]) &&
            f2.PeCompanyName is { Length: <= 128 } &&
            f3 is not null &&
            f3.Description.Contains("[REDACTED_USER]", StringComparison.Ordinal);

        Check("V051 TelemetrySanitizer PE元数据控制字符剥离、128字符安全截断与用户名/主机名/本地路径严格脱敏",
            zeroLeak && peSanitizedOk);
    }

    private static void TestV051SignatureWinTrustAndConfigKeysValidation()
    {
        List<string> manyKeys = [];
        manyKeys.Add("BootStrapperInhibitAll=enable");
        manyKeys.Add("bad key with spaces");
        manyKeys.Add("newline\nkey");
        manyKeys.Add("slash/key");
        manyKeys.Add("colon:key");
        manyKeys.Add("semicolon;key");
        manyKeys.Add(string.Empty);
        manyKeys.Add(new string('K', 65));
        manyKeys.Add("Developer");
        manyKeys.Add("developer");
        for (int i = 0; i < 80; i++)
        {
            manyKeys.Add($"Valid_Key.{i:D2}-Item");
        }

        ScanReport report = new()
        {
            ProductVersion = "0.5.1",
            RuleSetVersion = "2026.12.13.1",
            Findings =
            [
                new Finding
                {
                    RuleId = "V051-VALID-TOKENS",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.Medium,
                    Score = 50,
                    Target = @"C:\ProgramData\Sample\a.dll",
                    SignatureStatusName = new string('A', 32),
                    WinTrustErrorHex = "0x800b010a",
                    ConfigKeyNames = manyKeys
                },
                new Finding
                {
                    RuleId = "V051-INVALID-TOKENS-1",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.Medium,
                    Score = 45,
                    Target = @"C:\ProgramData\Sample\b.dll",
                    SignatureStatusName = "Valid\n",
                    WinTrustErrorHex = "0x800B0109\n",
                    ConfigKeyNames = ["Key=Value", "Bad Space", "TooLong_" + new string('x', 60)]
                },
                new Finding
                {
                    RuleId = "V051-INVALID-TOKENS-2",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.Medium,
                    Score = 40,
                    Target = @"C:\ProgramData\Sample\c.dll",
                    SignatureStatusName = "Valid Status",
                    WinTrustErrorHex = "0X800B0109",
                    ConfigKeyNames = []
                },
                new Finding
                {
                    RuleId = "V051-INVALID-TOKENS-3",
                    Category = FindingCategory.File,
                    Severity = FindingSeverity.Medium,
                    Score = 35,
                    Target = @"C:\ProgramData\Sample\d.dll",
                    SignatureStatusName = new string('B', 33),
                    WinTrustErrorHex = "0x800B010G"
                }
            ]
        };

        TelemetrySanitizeResult result = TelemetrySanitizer.Sanitize(report);
        TelemetryFinding? valid = result.Package.Scan.Findings.FirstOrDefault(f => f.RuleId == "V051-VALID-TOKENS");
        TelemetryFinding? inv1 = result.Package.Scan.Findings.FirstOrDefault(f => f.RuleId == "V051-INVALID-TOKENS-1");
        TelemetryFinding? inv2 = result.Package.Scan.Findings.FirstOrDefault(f => f.RuleId == "V051-INVALID-TOKENS-2");
        TelemetryFinding? inv3 = result.Package.Scan.Findings.FirstOrDefault(f => f.RuleId == "V051-INVALID-TOKENS-3");

        bool validOk =
            valid is not null &&
            valid.SignatureStatusName == new string('A', 32) &&
            valid.WinTrustErrorHex == "0x800b010a" &&
            valid.ConfigKeyNames is { Count: 64 } &&
            valid.ConfigKeyNames[0] == "Developer" &&
            !valid.ConfigKeyNames.Contains("developer", StringComparer.Ordinal) &&
            !valid.ConfigKeyNames.Any(k => k.Contains('=') || k.Contains(' ') || k.Contains('\n') || k.Contains('/'));

        bool invalidFilteredOk =
            inv1 is { SignatureStatusName: null, WinTrustErrorHex: null, ConfigKeyNames: null } &&
            inv2 is { SignatureStatusName: null, WinTrustErrorHex: null, ConfigKeyNames: null } &&
            inv3 is { SignatureStatusName: null, WinTrustErrorHex: null };

        bool jsonSafe =
            !result.Json.Contains("BootStrapperInhibitAll=enable", StringComparison.Ordinal) &&
            !result.Json.Contains("Key=Value", StringComparison.Ordinal);

        Check("V051 TelemetrySanitizer SignatureStatusName/WinTrustErrorHex 严格格式校验与 ConfigKeyNames 过滤去重及64上限",
            validOk && invalidFilteredOk && jsonSafe);
    }

    private static void TestV051CertificateStoreCorrelationAndSafety()
    {
        const string fakeUser = "CertOwnerAlice";
        const string fakeSid = "S-1-5-21-111222333-444555666-777888999-1003";

        ScanReport report = new()
        {
            ProductVersion = "0.5.1",
            RuleSetVersion = "2026.12.13.1",
            UserName = fakeUser,
            TrustProxyDiagnostics = new TrustProxyDiagnosticReport
            {
                TargetUserSid = fakeSid,
                CertificateStores =
                [
                    new CertificateStoreObservation
                    {
                        Id = "store-lm-root",
                        Scope = "LocalMachine",
                        StoreName = "Root",
                        Status = DiagnosticReadStatus.Complete
                    },
                    new CertificateStoreObservation
                    {
                        Id = "store-cu-ca",
                        Scope = "CurrentUser",
                        StoreName = "CA",
                        UserSid = fakeSid,
                        Status = DiagnosticReadStatus.Complete
                    },
                    new CertificateStoreObservation
                    {
                        Id = "store-lm-authroot",
                        Scope = "LocalMachine",
                        StoreName = "AuthRoot",
                        Status = DiagnosticReadStatus.Complete
                    },
                    new CertificateStoreObservation
                    {
                        Id = "store-cu-my",
                        Scope = "CurrentUser",
                        StoreName = "My",
                        UserSid = fakeSid,
                        Status = DiagnosticReadStatus.Complete
                    },
                    new CertificateStoreObservation
                    {
                        Id = "store-unsafe-tokens",
                        Scope = $@"C:\Users\{fakeUser}\Certs",
                        StoreName = fakeSid,
                        UserSid = fakeSid,
                        Status = DiagnosticReadStatus.Complete
                    },
                    new CertificateStoreObservation
                    {
                        Id = "store-ctrl-char",
                        Scope = "LocalMachine\nInjected",
                        StoreName = "Root Store",
                        Status = DiagnosticReadStatus.Complete
                    }
                ],
                Certificates =
                [
                    new CertificateObservation
                    {
                        Id = "cert-1",
                        StoreObservationId = "store-lm-root",
                        DerSha256 = new string('1', 64),
                        Sha1Thumbprint = new string('a', 40),
                        Subject = "CN=RogueRootCA",
                        Issuer = "CN=RogueRootCA",
                        SubjectEqualsIssuer = true,
                        SelfSignatureVerified = true,
                        ChainStatus = DiagnosticReadStatus.Complete,
                        ChainFlags = ["UntrustedRoot"]
                    },
                    new CertificateObservation
                    {
                        Id = "cert-2",
                        StoreObservationId = "store-cu-ca",
                        DerSha256 = new string('2', 64),
                        Sha1Thumbprint = new string('b', 40),
                        Subject = "CN=RogueIntermediate",
                        Issuer = "CN=RogueIntermediate",
                        SubjectEqualsIssuer = true,
                        SelfSignatureVerified = true,
                        ChainStatus = DiagnosticReadStatus.Complete
                    },
                    new CertificateObservation
                    {
                        Id = "cert-3",
                        StoreObservationId = "store-lm-authroot",
                        DerSha256 = new string('3', 64),
                        Sha1Thumbprint = new string('c', 40),
                        Subject = "CN=RogueAuthRoot",
                        Issuer = "CN=RogueAuthRoot",
                        SubjectEqualsIssuer = true,
                        SelfSignatureVerified = true,
                        ChainStatus = DiagnosticReadStatus.Complete
                    },
                    new CertificateObservation
                    {
                        Id = "cert-4",
                        StoreObservationId = "store-cu-my",
                        DerSha256 = new string('4', 64),
                        Sha1Thumbprint = new string('d', 40),
                        Subject = "CN=RoguePersonal",
                        Issuer = "CN=RoguePersonal",
                        SubjectEqualsIssuer = true,
                        SelfSignatureVerified = true,
                        ChainStatus = DiagnosticReadStatus.Complete
                    },
                    new CertificateObservation
                    {
                        Id = "cert-5-unsafe",
                        StoreObservationId = "store-unsafe-tokens",
                        DerSha256 = new string('5', 64),
                        Sha1Thumbprint = new string('e', 40),
                        Subject = "CN=UnsafeStoreCert",
                        Issuer = "CN=UnsafeStoreCert",
                        SubjectEqualsIssuer = true,
                        SelfSignatureVerified = true,
                        ChainStatus = DiagnosticReadStatus.Complete
                    },
                    new CertificateObservation
                    {
                        Id = "cert-6-ctrl",
                        StoreObservationId = "store-ctrl-char",
                        DerSha256 = new string('6', 64),
                        Sha1Thumbprint = new string('f', 40),
                        Subject = "CN=CtrlStoreCert",
                        Issuer = "CN=CtrlStoreCert",
                        SubjectEqualsIssuer = true,
                        SelfSignatureVerified = true,
                        ChainStatus = DiagnosticReadStatus.Complete
                    },
                    new CertificateObservation
                    {
                        Id = "cert-7-missing",
                        StoreObservationId = "non-existent-store",
                        DerSha256 = new string('7', 64),
                        Sha1Thumbprint = new string('0', 40),
                        Subject = "CN=OrphanCert",
                        Issuer = "CN=OrphanCert",
                        SubjectEqualsIssuer = true,
                        SelfSignatureVerified = true,
                        ChainStatus = DiagnosticReadStatus.Complete
                    }
                ]
            }
        };

        TelemetrySanitizeResult result = TelemetrySanitizer.Sanitize(report);
        List<TelemetryCertificateObservation>? certs = result.Package.Scan.TrustProxy?.AbnormalCertificates;

        bool correlatedOk =
            certs is { Count: 7 } &&
            certs[0] is { StoreLocation: "LocalMachine", StoreName: "Root" } &&
            certs[1] is { StoreLocation: "CurrentUser", StoreName: "CA" } &&
            certs[2] is { StoreLocation: "LocalMachine", StoreName: "AuthRoot" } &&
            certs[3] is { StoreLocation: "CurrentUser", StoreName: "My" } &&
            certs[4] is { StoreLocation: null, StoreName: null } &&
            certs[5] is { StoreLocation: null, StoreName: null } &&
            certs[6] is { StoreLocation: null, StoreName: null };

        bool noLeak =
            !result.Json.Contains(fakeUser, StringComparison.OrdinalIgnoreCase) &&
            !result.Json.Contains(fakeSid, StringComparison.OrdinalIgnoreCase) &&
            !result.Json.Contains("Root Store", StringComparison.Ordinal);

        using JsonDocument doc = JsonDocument.Parse(result.Json);
        JsonElement abnormalCertsJson = doc.RootElement
            .GetProperty("scan")
            .GetProperty("trustProxy")
            .GetProperty("abnormalCertificates");
        bool jsonOmitWhenNull =
            abnormalCertsJson[0].GetProperty("storeLocation").GetString() == "LocalMachine" &&
            abnormalCertsJson[0].GetProperty("storeName").GetString() == "Root" &&
            !abnormalCertsJson[4].TryGetProperty("storeLocation", out _) &&
            !abnormalCertsJson[4].TryGetProperty("storeName", out _) &&
            !abnormalCertsJson[6].TryGetProperty("storeLocation", out _) &&
            !abnormalCertsJson[6].TryGetProperty("storeName", out _);

        Check("V051 TelemetrySanitizer 异常证书 StoreLocation/StoreName 关联与路径/SID/非法字符清洗",
            correlatedOk && noLeak && jsonOmitWhenNull);
    }

    private static void TestV051SlimmingCompatibilityWithNewMetadata()
    {
        const string fakeUser = "GiantSlimUser";
        ScanReport giantReport = new()
        {
            ProductVersion = "0.5.1",
            RuleSetVersion = "2026.12.13.1",
            MachineName = "GIANT-META-BOX",
            UserName = fakeUser,
            TrustProxyDiagnostics = new TrustProxyDiagnosticReport
            {
                TargetUserSid = "S-1-5-21-222333444-555666777-888999000-1001",
                CertificateStores =
                [
                    new CertificateStoreObservation
                    {
                        Id = "giant-store-1",
                        Scope = "LocalMachine",
                        StoreName = "Root",
                        Status = DiagnosticReadStatus.Complete
                    }
                ],
                Certificates =
                [
                    new CertificateObservation
                    {
                        Id = "giant-cert-1",
                        StoreObservationId = "giant-store-1",
                        DerSha256 = new string('a', 64),
                        Sha1Thumbprint = new string('b', 40),
                        Subject = "CN=GiantRogueRoot",
                        Issuer = "CN=GiantRogueRoot",
                        SubjectEqualsIssuer = true,
                        SelfSignatureVerified = true,
                        ChainStatus = DiagnosticReadStatus.Complete
                    }
                ]
            }
        };

        byte[] entropy = new byte[512];
        for (int i = 0; i < 3200; i++)
        {
            RandomNumberGenerator.Fill(entropy);
            string noise = Convert.ToHexString(entropy);
            bool isTopMalware = i < 3;
            giantReport.Findings.Add(new Finding
            {
                RuleId = $"V051-GIANT-{i % 15}",
                Category = FindingCategory.File,
                Severity = isTopMalware ? FindingSeverity.Critical : (i % 2 == 0 ? FindingSeverity.High : FindingSeverity.Low),
                Score = isTopMalware ? 100 : 50,
                Title = "Giant metadata finding " + i,
                Description = "Entropy " + noise[..256],
                Target = $@"C:\Users\{fakeUser}\Desktop\sample_{i}.bin",
                Evidence = noise,
                Sha256 = Convert.ToHexString(SHA256.HashData(entropy)),
                IsKnownMalware = isTopMalware,
                FileSize = 1024L + i,
                FileLastWriteTimeUtc = new DateTimeOffset(2026, 12, 17, 8, 0, 0, TimeSpan.FromHours(8)),
                PeFileVersion = $"{i % 10}.{i % 20}.0.{i}",
                PeProductName = isTopMalware ? $"TopProduct_{i}" : noise[..120],
                PeCompanyName = isTopMalware ? $"TopCompany_{i}" : $"C:\\Users\\{fakeUser}\\Desktop\\{noise[..60]}.dll",
                SignatureStatusName = "Untrusted",
                WinTrustErrorHex = "0x800B0109",
                ConfigKeyNames = isTopMalware
                    ? ["BootStrapperInhibitAll", "Developer"]
                    : Enumerable.Range(0, 12).Select(k => $"K_{noise[..(Math.Min(24, noise.Length))]}_{k}").ToList()
            });
        }

        TelemetrySanitizeResult slimmed = TelemetrySanitizer.Sanitize(giantReport);
        TelemetryFinding? keptMalware = slimmed.Package.Scan.Findings.FirstOrDefault(f => f.IsKnownMalware);

        bool budgetOk =
            slimmed.CompressedBytes <= TelemetrySanitizer.MaximumCompressedBytes &&
            slimmed.Slimmed &&
            slimmed.SlimmingTier >= 1 &&
            keptMalware is not null &&
            keptMalware.SignatureStatusName == "Untrusted" &&
            keptMalware.WinTrustErrorHex == "0x800B0109" &&
            keptMalware.FileLastWriteTimeUtc?.Offset == TimeSpan.Zero &&
            keptMalware.ConfigKeyNames is ["BootStrapperInhibitAll", "Developer"] &&
            !slimmed.Json.Contains(fakeUser, StringComparison.OrdinalIgnoreCase);

        Check("V051 TelemetrySanitizer 新增元数据在触发阶梯瘦身(<=512KiB)时兼容保留且零隐私泄露", budgetOk);
    }
}
