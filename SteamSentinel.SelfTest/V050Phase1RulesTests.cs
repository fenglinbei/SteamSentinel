using System.Diagnostics;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SteamSentinel.Broker;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Rules;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    private static async Task TestV050Phase1RulesAsync(string root)
    {
        string work = Path.Combine(root, "v050-rules-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(work);

        using RSA rsa = RSA.Create(2048);
        using RSA publicOnly = RSA.Create();
        publicOnly.ImportParameters(rsa.ExportParameters(false));

        DateTimeOffset now = DateTimeOffset.UtcNow;
        JsonSerializerOptions webJson = new(JsonSerializerDefaults.Web)
        {
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            Converters = { new JsonStringEnumConverter() }
        };

        byte[] SignEnvelopeBytes(byte[] payloadBytes, string? keyId = null, int envelopeSchema = 2, bool tamperSignature = false)
        {
            byte[] signature = rsa.SignData(payloadBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            if (tamperSignature) signature[0] ^= 0xFF;
            var envelope = new
            {
                schemaVersion = envelopeSchema,
                keyId = keyId ?? RulePackageManager.SigningKeyId,
                payloadBase64 = Convert.ToBase64String(payloadBytes),
                signatureBase64 = Convert.ToBase64String(signature)
            };
            return Encoding.UTF8.GetBytes(JsonSerializer.Serialize(envelope, webJson));
        }

        TestV050SchemaCompatibility(webJson);
        TestV050RevokedRuleIdsAndTransitions(work, rsa, publicOnly, now, webJson, SignEnvelopeBytes);
        TestV050DeclarativePathTemplateSecurity(work);
        TestV050DeclarativeFamilyAndBrokerClosure(work);
        await TestV050DualLayerWatermarkAndBrokerPromoteAsync(work, rsa, publicOnly, now, webJson, SignEnvelopeBytes);
        TestV050RemoteUpdateManifestVerification(rsa, publicOnly, now, webJson, SignEnvelopeBytes);
        TestV050InstallerSecurityAndScriptContract(work);
    }

    private static void TestV050SchemaCompatibility(JsonSerializerOptions webJson)
    {
        RuleSet builtIn = RuleLoader.LoadEmbedded();

        // 1. RuleSet 向后兼容 SchemaVersion 字符串 "1"、"2" 与整型 1、2
        RuleSet? v1Int = JsonSerializer.Deserialize<RuleSet>(
            JsonSerializer.Serialize(new
            {
                schemaVersion = 1,
                version = builtIn.Version,
                publishedAtUtc = builtIn.PublishedAtUtc,
                knownHashes = builtIn.KnownHashes,
                knownDomains = builtIn.KnownDomains,
                knownProcessNames = builtIn.KnownProcessNames,
                knownRunValueNames = builtIn.KnownRunValueNames,
                knownTaskNames = builtIn.KnownTaskNames,
                knownPathTemplates = builtIn.KnownPathTemplates,
                suspiciousStrings = builtIn.SuspiciousStrings,
                steamInjectionNames = builtIn.SteamInjectionNames,
                dangerousExtensions = builtIn.DangerousExtensions,
                archiveExtensions = builtIn.ArchiveExtensions
            }, webJson),
            webJson);
        RuleSet? v2Str = JsonSerializer.Deserialize<RuleSet>(
            JsonSerializer.Serialize(new
            {
                schemaVersion = "2",
                version = builtIn.Version,
                publishedAtUtc = builtIn.PublishedAtUtc,
                knownHashes = builtIn.KnownHashes,
                knownDomains = builtIn.KnownDomains,
                knownProcessNames = builtIn.KnownProcessNames,
                knownRunValueNames = builtIn.KnownRunValueNames,
                knownTaskNames = builtIn.KnownTaskNames,
                knownPathTemplates = builtIn.KnownPathTemplates,
                suspiciousStrings = builtIn.SuspiciousStrings,
                steamInjectionNames = builtIn.SteamInjectionNames,
                dangerousExtensions = builtIn.DangerousExtensions,
                archiveExtensions = builtIn.ArchiveExtensions,
                revokedRuleIds = Array.Empty<string>(),
                families = Array.Empty<DeclarativeFamilyDefinition>()
            }, webJson),
            webJson);
        Check("V050 Schema 兼容整型 1 与字符串 \"2\" 反序列化",
            v1Int is not null && v1Int.SchemaVersion == "1" &&
            v2Str is not null && v2Str.SchemaVersion == "2");

        // 2. Envelope 与 Payload 同时兼容字符串与数字 SchemaVersion
        RulePackageEnvelope? envStr = JsonSerializer.Deserialize<RulePackageEnvelope>(
            "{\"schemaVersion\":\"2\",\"keyId\":\"K\",\"payloadBase64\":\"e30=\",\"signatureBase64\":\"AA==\"}",
            webJson);
        RulePackagePayload? payloadStr = JsonSerializer.Deserialize<RulePackagePayload>(
            "{\"schemaVersion\":\"2\",\"product\":\"SteamSentinel\",\"version\":\"2099.01.01.1\",\"publishedAtUtc\":\"2099-01-01T00:00:00Z\",\"expiresAtUtc\":\"2099-06-01T00:00:00Z\",\"minimumEngineVersion\":\"0.5.0\"}",
            webJson);
        bool badSchemaThrows = false;
        try
        {
            _ = JsonSerializer.Deserialize<RulePackageEnvelope>(
                "{\"schemaVersion\":\"02\",\"keyId\":\"K\",\"payloadBase64\":\"e30=\",\"signatureBase64\":\"AA==\"}",
                webJson);
        }
        catch (JsonException) { badSchemaThrows = true; }

        Check("V050 Envelope 与 Payload 支持字符串 \"2\" 且拒绝非法前导零版本",
            envStr?.SchemaVersion == 2 && payloadStr?.SchemaVersion == 2 && badSchemaThrows);
    }

    private static void TestV050RevokedRuleIdsAndTransitions(
        string work,
        RSA rsa,
        RSA publicOnly,
        DateTimeOffset now,
        JsonSerializerOptions webJson,
        Func<byte[], string?, int, bool, byte[]> signEnvelope)
    {
        RuleSet builtIn = RuleLoader.LoadEmbedded();
        HashRule revocableBuiltInHash = builtIn.KnownHashes.First(h => !RuleLoader.IsProtectedBuiltInRuleId(h.Id));
        StringRule revocableBuiltInString = builtIn.SuspiciousStrings.First(s => !RuleLoader.IsProtectedBuiltInRuleId(s.Id));

        DeclarativeFamilyDefinition extraFamily = new()
        {
            FamilyId = "DECL-TEST-REVOCABLE-FAM",
            ResidentDirectoryTemplates = [@"%LOCALAPPDATA%\DeclRevokeResident"],
            UpdaterDirectoryTemplates = [@"%PROGRAMDATA%\DeclRevokeUpdater"],
            BackupExtensions = [".stage"],
            WatchdogRequiredTokens = ["DECL-TOKEN-1"],
            RoleMappings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["DECL-REV-RES-001"] = "Resident",
                ["DECL-REV-WD-001"] = "Watchdog"
            }
        };

        string pkgDir = Path.Combine(work, "revocation-store");
        Directory.CreateDirectory(pkgDir);

        // 1. 导入带声明式家族的 Schema v2 规则包
        byte[] baseV2Bytes = signEnvelope(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
        {
            schemaVersion = 2,
            product = "SteamSentinel",
            version = "2099.01.01.1",
            publishedAtUtc = now.AddMinutes(-10),
            expiresAtUtc = now.AddDays(90),
            minimumEngineVersion = ProductInfo.Version,
            families = new[] { extraFamily }
        }, webJson)), null, 2, false);
        string basePkgPath = Path.Combine(work, "base-v2.srules");
        File.WriteAllBytes(basePkgPath, baseV2Bytes);
        ActiveRuleSnapshot baseSnap = RulePackageManager.Import(basePkgPath, pkgDir, watermarkStore: null, publicOnly, now);
        Check("V050 Schema v2 签名导入成功携带声明式家族",
            baseSnap.Metadata.Version == "2099.01.01.1" &&
            baseSnap.Rules.Families.Any(f => f.FamilyId == "DECL-TEST-REVOCABLE-FAM"));

        // 2. 通过 RevokedRuleIds 显式墓碑撤回：内置非关键哈希、内置可疑串及先前导入的家族
        byte[] revokePkgBytes = signEnvelope(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
        {
            schemaVersion = 2,
            product = "SteamSentinel",
            version = "2099.01.02.1",
            publishedAtUtc = now.AddMinutes(-5),
            expiresAtUtc = now.AddDays(90),
            minimumEngineVersion = ProductInfo.Version,
            revokedRuleIds = new[] { revocableBuiltInHash.Id, revocableBuiltInString.Id, "DECL-TEST-REVOCABLE-FAM" }
        }, webJson)), null, 2, false);
        string revokePkgPath = Path.Combine(work, "revoke-v2.srules");
        File.WriteAllBytes(revokePkgPath, revokePkgBytes);
        ActiveRuleSnapshot revokedSnap = RulePackageManager.Import(revokePkgPath, pkgDir, watermarkStore: null, publicOnly, now);
        Check("V050 RevokedRuleIds 显式撤回非关键内置规则与声明式家族生效",
            !revokedSnap.Rules.KnownHashes.Any(h => h.Id.Equals(revocableBuiltInHash.Id, StringComparison.OrdinalIgnoreCase)) &&
            !revokedSnap.Rules.SuspiciousStrings.Any(s => s.Id.Equals(revocableBuiltInString.Id, StringComparison.OrdinalIgnoreCase)) &&
            !revokedSnap.Rules.Families.Any(f => f.FamilyId.Equals("DECL-TEST-REVOCABLE-FAM", StringComparison.OrdinalIgnoreCase)) &&
            revokedSnap.Rules.RevokedRuleIds.Contains(revocableBuiltInHash.Id, StringComparer.OrdinalIgnoreCase));

        // 3. 拒绝撤回内置关键自保护规则 (STEAMALERT-* / SteamAlert / DeskMateHost)
        bool protectedRevokeRejected = true;
        foreach (string protectedId in new[] { "STEAMALERT-RESIDENT", "STEAMALERT-WATCHDOG", "SteamAlert", "DeskMateHost" })
        {
            byte[] badProtectBytes = signEnvelope(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
            {
                schemaVersion = 2,
                product = "SteamSentinel",
                version = "2099.01.03.1",
                publishedAtUtc = now.AddMinutes(-2),
                expiresAtUtc = now.AddDays(90),
                minimumEngineVersion = ProductInfo.Version,
                revokedRuleIds = new[] { protectedId }
            }, webJson)), null, 2, false);
            try
            {
                _ = RulePackageManager.VerifyPackage(badProtectBytes, publicOnly, now);
                protectedRevokeRejected = false;
            }
            catch (InvalidDataException) { }
        }
        Check("V050 严禁签名包撤回 STEAMALERT/DeskMateHost 等内置关键自保护规则", protectedRevokeRejected);

        // 4. 拒绝规则与 RevokedRuleIds 同包冲突
        string conflictHash = new('a', 64);
        byte[] conflictBytes = signEnvelope(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
        {
            schemaVersion = 2,
            product = "SteamSentinel",
            version = "2099.01.03.1",
            publishedAtUtc = now.AddMinutes(-2),
            expiresAtUtc = now.AddDays(90),
            minimumEngineVersion = ProductInfo.Version,
            knownHashes = new[]
            {
                new HashRule { Id = "CONFLICT-RULE-1", Sha256 = conflictHash, Label = "Conflict", Severity = FindingSeverity.High }
            },
            revokedRuleIds = new[] { "CONFLICT-RULE-1" }
        }, webJson)), null, 2, false);
        bool conflictRejected = false;
        try { _ = RulePackageManager.VerifyPackage(conflictBytes, publicOnly, now); }
        catch (InvalidDataException) { conflictRejected = true; }
        Check("V050 拒绝同一规则同时出现在有效规则与 RevokedRuleIds 中", conflictRejected);

        // 5. 拒绝未列在 RevokedRuleIds 中的隐式删改或同版本篡改
        RuleSet addedBase = new()
        {
            SchemaVersion = "2",
            Version = "2099.01.01.1",
            PublishedAtUtc = now.AddMinutes(-10),
            KnownHashes = [.. builtIn.KnownHashes, new HashRule { Id = "UNREVOKED-CUSTOM-1", Sha256 = new('b', 64), Label = "Custom1", Severity = FindingSeverity.High }],
            KnownDomains = [.. builtIn.KnownDomains],
            KnownProcessNames = [.. builtIn.KnownProcessNames],
            KnownRunValueNames = [.. builtIn.KnownRunValueNames],
            KnownTaskNames = [.. builtIn.KnownTaskNames],
            KnownPathTemplates = [.. builtIn.KnownPathTemplates],
            SuspiciousStrings = [.. builtIn.SuspiciousStrings],
            SteamInjectionNames = [.. builtIn.SteamInjectionNames],
            DangerousExtensions = [.. builtIn.DangerousExtensions],
            ArchiveExtensions = [.. builtIn.ArchiveExtensions]
        };
        RuleSet implicitDrop = new()
        {
            SchemaVersion = "2",
            Version = "2099.01.02.1",
            PublishedAtUtc = now.AddMinutes(-5),
            KnownHashes = [.. builtIn.KnownHashes],
            KnownDomains = [.. builtIn.KnownDomains],
            KnownProcessNames = [.. builtIn.KnownProcessNames],
            KnownRunValueNames = [.. builtIn.KnownRunValueNames],
            KnownTaskNames = [.. builtIn.KnownTaskNames],
            KnownPathTemplates = [.. builtIn.KnownPathTemplates],
            SuspiciousStrings = [.. builtIn.SuspiciousStrings],
            SteamInjectionNames = [.. builtIn.SteamInjectionNames],
            DangerousExtensions = [.. builtIn.DangerousExtensions],
            ArchiveExtensions = [.. builtIn.ArchiveExtensions]
        };
        bool implicitDropRejected = false;
        try
        {
            RulePackageManager.ValidateTransition(
                new ActiveRuleSnapshot(addedBase, new("2099.01.01.1", now.AddMinutes(-10), RulePackageManager.SourceSignedPackage, addedBase.KnownHashes.Count, addedBase.KnownDomains.Count)),
                "2099.01.02.1",
                implicitDrop);
        }
        catch (InvalidDataException) { implicitDropRejected = true; }

        bool sameVersionMutationRejected = false;
        try
        {
            RulePackageManager.ValidateTransition(revokedSnap, "2099.01.02.1", baseSnap.Rules);
        }
        catch (InvalidDataException) { sameVersionMutationRejected = true; }

        Check("V050 未撤回规则严禁隐式删改且同版本差异迁移被拒绝",
            implicitDropRejected && sameVersionMutationRejected);
    }

    private static void TestV050DeclarativePathTemplateSecurity(string work)
    {
        // 1. 允许的三个安全用户/应用数据前缀及非空子目录
        string[] safeTemplates =
        [
            @"%LOCALAPPDATA%\EvilDeclHost",
            @"%APPDATA%\VendorStub\Sub",
            @"%PROGRAMDATA%\DeclUpdaterSvc"
        ];
        bool allSafeValid = safeTemplates.All(RuleLoader.IsValidSafeDirectoryTemplate);

        // 2. 禁止的不安全模板（根目录、系统目录、Traversal、UNC、禁止前缀、系统及自保护目录）
        string[] unsafeTemplates =
        [
            "",
            @"%LOCALAPPDATA%\",
            @"%LOCALAPPDATA%",
            @"%APPDATA%\..\Escape",
            @"%PROGRAMDATA%\Evil/Slash",
            @"\\server\share\Evil",
            @"C:\Windows\System32\Evil",
            @"%WINDIR%\Temp\Evil",
            @"%USERPROFILE%\Downloads\Evil",
            @"%LOCALAPPDATA%\SteamSentinel",
            @"%PROGRAMDATA%\SteamSentinel\Rules",
            @"%LOCALAPPDATA%\Microsoft\Caches",
            @"%LOCALAPPDATA%\Temp\drop",
            @"%LOCALAPPDATA%\Programs",
            @"%PROGRAMDATA%\Package Cache",
            @"%LOCALAPPDATA%\con",
            @"%LOCALAPPDATA%\Bad:Stream",
            @"%LOCALAPPDATA%\Bad."
        ];
        bool allUnsafeRejected = unsafeTemplates.All(t => !RuleLoader.IsValidSafeDirectoryTemplate(t));

        // 3. 验证 RuleLoader.Validate 对不安全模板和无效备份扩展名/角色抛 InvalidDataException
        RuleSet builtIn = RuleLoader.LoadEmbedded();
        RuleSet badTemplateRules = CloneWithFamily(builtIn, new DeclarativeFamilyDefinition
        {
            FamilyId = "UNSAFE-PATH-FAMILY",
            ResidentDirectoryTemplates = [@"%WINDIR%\System32\Bad"],
            RoleMappings = new Dictionary<string, string> { ["R1"] = "Resident" }
        });
        bool validateThrowsUnsafe = false;
        try { RuleLoader.Validate(badTemplateRules); }
        catch (InvalidDataException) { validateThrowsUnsafe = true; }

        RuleSet badExtRules = CloneWithFamily(builtIn, new DeclarativeFamilyDefinition
        {
            FamilyId = "BAD-EXT-FAMILY",
            ResidentDirectoryTemplates = [@"%LOCALAPPDATA%\GoodDir"],
            BackupExtensions = ["nodot"],
            RoleMappings = new Dictionary<string, string> { ["R1"] = "Resident" }
        });
        bool validateThrowsBadExt = false;
        try { RuleLoader.Validate(badExtRules); }
        catch (InvalidDataException) { validateThrowsBadExt = true; }

        // 4. 运行期重解析点 (NTFS Junction) 必须被 TryExpandSafeDirectoryTemplate 拒绝
        string localMock = Path.Combine(work, "mock-localappdata");
        string realTarget = Path.Combine(work, "junction-target");
        string junctionDir = Path.Combine(localMock, "JunctionResident");
        Directory.CreateDirectory(localMock);
        Directory.CreateDirectory(realTarget);
        bool junctionCreated = TryCreateJunction(junctionDir, realTarget);
        bool cleanExpanded;
        string cleanFull;
        bool junctionRejected;
        try
        {
            Dictionary<string, string> folderOverrides = new() { ["%LOCALAPPDATA%"] = localMock };
            cleanExpanded = SteamAlertInstallation.TryExpandSafeDirectoryTemplate(
                @"%LOCALAPPDATA%\CleanSubDir", folderOverrides, out cleanFull);
            junctionRejected = !junctionCreated || !SteamAlertInstallation.TryExpandSafeDirectoryTemplate(
                @"%LOCALAPPDATA%\JunctionResident", folderOverrides, out _);
        }
        finally
        {
            TryDeleteJunction(junctionDir);
        }

        Check("V050 声明式路径模板安全校验与重解析点拒绝生效",
            allSafeValid && allUnsafeRejected && validateThrowsUnsafe && validateThrowsBadExt &&
            cleanExpanded && cleanFull.EndsWith("CleanSubDir", StringComparison.OrdinalIgnoreCase) &&
            junctionRejected);
    }

    private static void TestV050DeclarativeFamilyAndBrokerClosure(string work)
    {
        string localRoot = Path.Combine(work, "decl-localappdata");
        string programDataRoot = Path.Combine(work, "decl-programdata");
        string residentDir = Path.Combine(localRoot, "DeclMalwareHost");
        string updaterDir = Path.Combine(programDataRoot, "DeclMalwareUpdater");
        string steamRoot = Path.Combine(work, "decl-steam");
        Directory.CreateDirectory(residentDir);
        Directory.CreateDirectory(updaterDir);
        Directory.CreateDirectory(steamRoot);

        string resExePath = Path.Combine(residentDir, "declhost.exe");
        string resBackupPath = Path.Combine(residentDir, "declhost.exe.stage");
        string wdScriptPath = Path.Combine(updaterDir, "decl_watch.ps1");
        byte[] resBytes = Encoding.ASCII.GetBytes("MZ-DECL-HOST-PAYLOAD");
        byte[] bakBytes = Encoding.ASCII.GetBytes("MZ-DECL-BACKUP-STAGE");
        byte[] wdBytes = Encoding.UTF8.GetBytes("# DECL-WD-TOKEN-A DECL-WD-TOKEN-B\nStart-Sleep 5");
        File.WriteAllBytes(resExePath, resBytes);
        File.WriteAllBytes(resBackupPath, bakBytes);
        File.WriteAllBytes(wdScriptPath, wdBytes);

        string resHash = Convert.ToHexString(SHA256.HashData(resBytes));
        string bakHash = Convert.ToHexString(SHA256.HashData(bakBytes));
        string wdHash = Convert.ToHexString(SHA256.HashData(wdBytes));

        RuleSet builtIn = RuleLoader.LoadEmbedded();
        DeclarativeFamilyDefinition declFamily = new()
        {
            FamilyId = "FAM-DECL-V2-ALPHA",
            ResidentDirectoryTemplates = [@"%LOCALAPPDATA%\DeclMalwareHost"],
            UpdaterDirectoryTemplates = [@"%PROGRAMDATA%\DeclMalwareUpdater"],
            BackupExtensions = [".stage"],
            WatchdogRequiredTokens = ["DECL-WD-TOKEN-A", "DECL-WD-TOKEN-B"],
            RoleMappings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["DECL-RESIDENT-001"] = "Resident",
                ["DECL-BACKUP-001"] = "Resident",
                ["DECL-WATCHDOG-001"] = "Watchdog"
            }
        };
        RuleSet familyRules = new()
        {
            SchemaVersion = "2",
            Version = "2099.01.01.1",
            PublishedAtUtc = builtIn.PublishedAtUtc,
            KnownHashes =
            [
                .. builtIn.KnownHashes,
                new HashRule { Id = "DECL-RESIDENT-001", Sha256 = resHash, Label = "DeclResident", Severity = FindingSeverity.Critical, Remediable = true },
                new HashRule { Id = "DECL-BACKUP-001", Sha256 = bakHash, Label = "DeclBackup", Severity = FindingSeverity.Critical, Remediable = true },
                new HashRule { Id = "DECL-WATCHDOG-001", Sha256 = wdHash, Label = "DeclWatchdog", Severity = FindingSeverity.Critical, Remediable = true }
            ],
            KnownDomains = [.. builtIn.KnownDomains],
            KnownProcessNames = [.. builtIn.KnownProcessNames],
            KnownRunValueNames = [.. builtIn.KnownRunValueNames],
            KnownTaskNames = [.. builtIn.KnownTaskNames],
            KnownPathTemplates = [.. builtIn.KnownPathTemplates],
            SuspiciousStrings = [.. builtIn.SuspiciousStrings],
            SteamInjectionNames = [.. builtIn.SteamInjectionNames],
            DangerousExtensions = [.. builtIn.DangerousExtensions],
            ArchiveExtensions = [.. builtIn.ArchiveExtensions],
            Families = [declFamily]
        };
        RuleLoader.Validate(familyRules);

        Dictionary<string, string> overrides = new()
        {
            ["%LOCALAPPDATA%"] = localRoot,
            ["%PROGRAMDATA%"] = programDataRoot
        };
        SteamLayout layout = new();
        layout.SteamRoots.Add(steamRoot);

        bool installRecognized =
            SteamAlertInstallation.IsInstalled("DECL-RESIDENT-001", resExePath, layout, Path.Combine(work, "unused-res"), Path.Combine(work, "unused-upd"), null, null, familyRules, overrides) &&
            SteamAlertInstallation.IsInstalledResidentPayloadPath(resBackupPath, Path.Combine(work, "unused-res"), null, Path.Combine(work, "unused-upd"), familyRules, overrides) &&
            SteamAlertInstallation.IsInstalled("DECL-WATCHDOG-001", wdScriptPath, layout, Path.Combine(work, "unused-res"), Path.Combine(work, "unused-upd"), null, null, familyRules, overrides) &&
            SteamAlertInstallation.MatchesWatchdogTokens(Encoding.UTF8.GetString(wdBytes), familyRules);

        BrokerEngine broker = new(new FixtureTrustStore(null), new FixtureIncidentStateSecurity(), new SteamProcessController(), layout);
        string requesterSid = WindowsIdentity.GetCurrent().User!.Value;
        DateTimeOffset now = DateTimeOffset.UtcNow;
        string psPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe");
        string psCmd = $"\"{psPath}\" -File \"{wdScriptPath}\"";
        string psHash = new('1', 64);
        DateTimeOffset psStarted = now.AddMinutes(-3);

        SteamAlertClosureTestEnvironment closureEnv = new()
        {
            ResidentDirectory = Path.Combine(work, "unused-res"),
            UpdaterDirectory = Path.Combine(work, "unused-upd"),
            FamilyRules = familyRules,
            DeclarativeFolderOverrides = overrides,
            ScriptHosts =
            [
                new PowerShellScriptHostSnapshot
                {
                    ProcessId = 7777,
                    StartedAtUtc = psStarted,
                    ImagePath = psPath,
                    CommandLine = psCmd,
                    Status = ScriptHostReadStatus.Readable
                }
            ],
            RunEntries = [new("HKCU", "Default", @"Software\Microsoft\Windows\CurrentVersion\Run", "DeclRun", $"\"{resExePath}\"")],
            SkipLiveProcessProbe = true
        };

        Guid chainId = Guid.NewGuid();
        RemediationAction stopHost = new()
        {
            ActionId = Guid.NewGuid(),
            ChainId = chainId,
            Type = RemediationActionType.StopHostProcess,
            Target = psPath,
            DisplayName = "Stop Decl Watchdog Host",
            ConfigurationKind = SteamAlertWatchdog.ScriptHostKind,
            ConfigurationSnapshot = psCmd,
            ProcessId = 7777,
            ProcessStartedAtUtc = psStarted,
            ExpectedSha256 = psHash,
            RelatedFilePath = wdScriptPath,
            RelatedFileSha256 = wdHash
        };
        RemediationAction removeRun = new()
        {
            ActionId = Guid.NewGuid(),
            ChainId = chainId,
            Type = RemediationActionType.RemoveRegistryValue,
            Target = "DeclRun",
            DisplayName = "Remove Decl Run",
            RegistryHive = "HKCU",
            RegistryView = "Default",
            RegistryKey = @"Software\Microsoft\Windows\CurrentVersion\Run",
            RegistryValueName = "DeclRun",
            ExpectedValueData = $"\"{resExePath}\"",
            RelatedFilePath = resExePath,
            RelatedFileSha256 = resHash
        };
        RemediationAction qWatchdog = new()
        {
            ActionId = Guid.NewGuid(),
            ChainId = chainId,
            Type = RemediationActionType.QuarantineFile,
            Target = wdScriptPath,
            DisplayName = "Quarantine Decl Watchdog",
            ExpectedSha256 = wdHash,
            IsKnownMalware = true
        };
        RemediationAction qResident = new()
        {
            ActionId = Guid.NewGuid(),
            ChainId = chainId,
            Type = RemediationActionType.QuarantineFile,
            Target = resExePath,
            DisplayName = "Quarantine Decl Resident",
            ExpectedSha256 = resHash,
            IsKnownMalware = true
        };
        RemediationAction qBackup = new()
        {
            ActionId = Guid.NewGuid(),
            ChainId = chainId,
            Type = RemediationActionType.QuarantineFile,
            Target = resBackupPath,
            DisplayName = "Quarantine Decl Stage Backup",
            ExpectedSha256 = bakHash,
            IsKnownMalware = true
        };

        RemediationPlan completePlan = BuildV050Plan(now, requesterSid, stopHost, removeRun, qWatchdog, qResident, qBackup);

        bool fullClosurePasses = true;
        try { broker.ValidateSteamAlertClosureForTesting(completePlan, closureEnv); }
        catch { fullClosurePasses = false; }

        // 遗漏声明式 .stage 备份、遗漏 Run 键或遗漏 StopHostProcess 时必须闭合失败
        bool missingBackupRejected = false;
        try
        {
            broker.ValidateSteamAlertClosureForTesting(
                BuildV050Plan(now, requesterSid, stopHost, removeRun, qWatchdog, qResident),
                closureEnv);
        }
        catch (InvalidOperationException) { missingBackupRejected = true; }

        bool missingRunRejected = false;
        try
        {
            broker.ValidateSteamAlertClosureForTesting(
                BuildV050Plan(now, requesterSid, stopHost, qWatchdog, qResident, qBackup),
                closureEnv);
        }
        catch (InvalidOperationException) { missingRunRejected = true; }

        bool missingScriptHostRejected = false;
        try
        {
            broker.ValidateSteamAlertClosureForTesting(
                BuildV050Plan(now, requesterSid, removeRun, qWatchdog, qResident, qBackup),
                closureEnv);
        }
        catch (InvalidOperationException) { missingScriptHostRejected = true; }

        // 若声明式更新目录被替换成重解析点，Broker 闭合检查必须失败关闭
        string juncUpdaterParent = Path.Combine(work, "decl-junc-progdata");
        string juncTarget = Path.Combine(work, "decl-junc-real");
        string juncUpdater = Path.Combine(juncUpdaterParent, "DeclMalwareUpdater");
        Directory.CreateDirectory(juncUpdaterParent);
        Directory.CreateDirectory(juncTarget);
        bool junctionCreated = TryCreateJunction(juncUpdater, juncTarget);
        bool junctionClosureRejected = !junctionCreated;
        try
        {
            if (junctionCreated)
            {
                Dictionary<string, string> juncOverrides = new()
                {
                    ["%LOCALAPPDATA%"] = localRoot,
                    ["%PROGRAMDATA%"] = juncUpdaterParent
                };
                try
                {
                    broker.ValidateSteamAlertClosureForTesting(
                        completePlan,
                        new SteamAlertClosureTestEnvironment
                        {
                            ResidentDirectory = Path.Combine(work, "unused-res"),
                            UpdaterDirectory = Path.Combine(work, "unused-upd"),
                            FamilyRules = familyRules,
                            DeclarativeFolderOverrides = juncOverrides,
                            ScriptHosts = closureEnv.ScriptHosts,
                            RunEntries = closureEnv.RunEntries,
                            SkipLiveProcessProbe = true
                        });
                }
                catch (InvalidOperationException) { junctionClosureRejected = true; }
            }
        }
        finally
        {
            TryDeleteJunction(juncUpdater);
        }

        Check("V050 声明式家族接入安装识别与 Broker 全闭环校验正反例",
            installRecognized && fullClosurePasses && missingBackupRejected &&
            missingRunRejected && missingScriptHostRejected && junctionClosureRejected);
    }

    private static async Task TestV050DualLayerWatermarkAndBrokerPromoteAsync(
        string work,
        RSA rsa,
        RSA publicOnly,
        DateTimeOffset now,
        JsonSerializerOptions webJson,
        Func<byte[], string?, int, bool, byte[]> signEnvelope)
    {
        string machineDir = Path.Combine(work, "programdata-rules");
        string userDir = Path.Combine(work, "localappdata-rules");
        InMemoryRuleWatermarkStore watermark = new();

        byte[] SignVersion(string ver) => signEnvelope(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
        {
            schemaVersion = 2,
            product = "SteamSentinel",
            version = ver,
            publishedAtUtc = now.AddMinutes(-10),
            expiresAtUtc = now.AddDays(90),
            minimumEngineVersion = ProductInfo.Version
        }, webJson)), null, 2, false);

        // 1. 双层目录取高版本（Local 2099.02 vs Machine 2099.01 => 2099.02）
        string pkgV1 = Path.Combine(work, "v1.srules");
        string pkgV2 = Path.Combine(work, "v2.srules");
        string pkgV3 = Path.Combine(work, "v3.srules");
        byte[] bytesV1 = SignVersion("2099.01.01.1");
        byte[] bytesV2 = SignVersion("2099.02.01.1");
        byte[] bytesV3 = SignVersion("2099.03.01.1");
        File.WriteAllBytes(pkgV1, bytesV1);
        File.WriteAllBytes(pkgV2, bytesV2);
        File.WriteAllBytes(pkgV3, bytesV3);

        _ = RulePackageManager.PromoteToMachineStore(
            bytesV1, Convert.ToHexString(SHA256.HashData(bytesV1)),
            machineDir, watermark, publicOnly, now, applyProtectedAcl: false);
        _ = RulePackageManager.Import(pkgV2, userDir, watermark, publicOnly, now);

        ActiveRuleSnapshot userHigher = RulePackageManager.LoadActive(machineDir, userDir, watermark, publicOnly, now);
        Check("V050 双层规则目录优先选择版本更高的用户态规则包",
            userHigher.Metadata.Source == RulePackageManager.SourceSignedPackage &&
            userHigher.Metadata.Version == "2099.02.01.1" &&
            userHigher.Metadata.Notice is null);

        // 2. 删除用户态高版本规则包后若水位线已推进，回退触发双语防降级告警
        watermark.AdvanceMinRuleVersion("2099.02.01.1");
        File.Delete(Path.Combine(userDir, "active.rules.json"));
        ActiveRuleSnapshot downgraded = RulePackageManager.LoadActive(machineDir, userDir, watermark, publicOnly, now);
        Check("V050 删除本地新版包后触发低于 HKLM 水位线的双语降级警告",
            downgraded.Metadata.Version == "2099.01.01.1" &&
            !string.IsNullOrWhiteSpace(downgraded.Metadata.Notice) &&
            downgraded.Metadata.Notice.Contains("2099.01.01.1", StringComparison.Ordinal) &&
            downgraded.Metadata.Notice.Contains("2099.02.01.1", StringComparison.Ordinal));

        // 3. Machine 升级至 2099.03 后水位线单调推进且 Machine 胜出，旧包不可再提升
        _ = RulePackageManager.PromoteToMachineStore(
            bytesV3, Convert.ToHexString(SHA256.HashData(bytesV3)),
            machineDir, watermark, publicOnly, now, applyProtectedAcl: false);
        _ = RulePackageManager.Import(pkgV2, userDir, watermarkStore: null, publicOnly, now);
        ActiveRuleSnapshot machineHigher = RulePackageManager.LoadActive(machineDir, userDir, watermark, publicOnly, now);
        bool promoteDowngradeRejected = false;
        try
        {
            _ = RulePackageManager.PromoteToMachineStore(
                bytesV1, Convert.ToHexString(SHA256.HashData(bytesV1)),
                machineDir, watermark, publicOnly, now, applyProtectedAcl: false);
        }
        catch (InvalidDataException) { promoteDowngradeRejected = true; }

        Check("V050 双层机器级高版本胜出且水位线禁止旧版规则包提升降级",
            machineHigher.Metadata.Version == "2099.03.01.1" &&
            machineHigher.Metadata.Notice is null &&
            watermark.ReadMinRuleVersion() == "2099.03.01.1" &&
            promoteDowngradeRejected);

        // 4. BrokerEngine.ExecuteAsync 端到端执行 RemediationActionType.PromoteRulePackage
        byte[] bytesV4 = SignVersion("2099.04.01.1");
        string shaV4 = Convert.ToHexString(SHA256.HashData(bytesV4));
        string stagedV4 = Path.Combine(work, "staged-v4.srules");
        File.WriteAllBytes(stagedV4, bytesV4);

        BrokerEngine promoteBroker = new(
            new FixtureTrustStore(null),
            new FixtureIncidentStateSecurity(),
            new SteamProcessController(),
            steamLayoutOverride: null,
            verifySteamPackageExecutable: null,
            testQuarantineRoot: null,
            testMachineRulesDirectory: machineDir,
            testRuleWatermarkStore: watermark,
            testRulePublicKey: publicOnly);
        string sid = WindowsIdentity.GetCurrent().User!.Value;
        RemediationPlan promotePlan = new()
        {
            PlanId = Guid.NewGuid(),
            CreatedAtUtc = now.AddSeconds(-5),
            ExpiresAtUtc = now.AddMinutes(30),
            RequestedBy = WindowsIdentity.GetCurrent().Name,
            RequestedBySid = sid,
            Actions =
            [
                new RemediationAction
                {
                    ActionId = Guid.NewGuid(),
                    ChainId = Guid.NewGuid(),
                    Type = RemediationActionType.PromoteRulePackage,
                    Target = stagedV4,
                    DisplayName = "Promote v2099.04 rule package",
                    ExpectedSha256 = shaV4
                }
            ]
        };
        RemediationRunResult promoteResult = await promoteBroker.ExecuteAsync(promotePlan);
        ActiveRuleSnapshot promotedActive = RulePackageManager.LoadActive(machineDir, userDir, watermark, publicOnly, now);

        // 错配哈希的提升请求必须被 Broker 拒绝且不改写机器规则目录或水位线
        bool wrongHashRejected = false;
        RemediationPlan badHashPlan = BuildV050Plan(
            now,
            sid,
            new RemediationAction
            {
                ActionId = Guid.NewGuid(),
                ChainId = Guid.NewGuid(),
                Type = RemediationActionType.PromoteRulePackage,
                Target = stagedV4,
                DisplayName = "Promote v2099.04 rule package (tampered hash)",
                ExpectedSha256 = new('f', 64)
            });
        RemediationRunResult badHashResult = await promoteBroker.ExecuteAsync(badHashPlan);
        wrongHashRejected = !badHashResult.Success && watermark.ReadMinRuleVersion() == "2099.04.01.1";

        Check("V050 BrokerEngine PromoteRulePackage 端到端验签写入并推进水位线",
            promoteResult.Success &&
            promoteResult.Actions.Single().VerificationStatus == RemediationVerificationStatus.Verified &&
            promotedActive.Metadata.Version == "2099.04.01.1" &&
            RulePackageManager.VerifyMachineActivePackage(machineDir, shaV4, publicOnly) &&
            watermark.ReadMinRuleVersion() == "2099.04.01.1" &&
            wrongHashRejected);

        // 5. 真实 HKLM 只读水位线读取不抛未处理异常
        string? hostMinRule = new RegistryRuleWatermarkStore().ReadMinRuleVersion();
        Check("V050 默认 HKLM 水位线只读读取不破坏普通权限流程", hostMinRule is null || Version.TryParse(hostMinRule, out _));
    }

    private static void TestV050RemoteUpdateManifestVerification(
        RSA rsa,
        RSA publicOnly,
        DateTimeOffset now,
        JsonSerializerOptions webJson,
        Func<byte[], string?, int, bool, byte[]> signEnvelope)
    {
        byte[] MakeManifest(
            string? ruleUrl = null,
            string? ruleSha = null,
            string? latestApp = null,
            string? minApp = null,
            string[]? appUrls = null,
            string? appSha = null,
            DateTimeOffset? expires = null,
            string? notesZh = null,
            string? notesEn = null,
            string? keyId = null,
            bool tamperSig = false)
        {
            byte[] payloadBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
            {
                schemaVersion = 2,
                publishedAtUtc = now.AddMinutes(-5),
                expiresAtUtc = expires ?? now.AddDays(30),
                latestRuleVersion = "2099.05.01.1",
                rulePackageUrl = ruleUrl ?? "https://updates.example.invalid/rules/active.srules",
                rulePackageSha256 = ruleSha ?? new('a', 64),
                latestAppVersion = latestApp ?? "0.6.0",
                minimumSupportedAppVersion = minApp ?? "0.5.0",
                appDownloadUrls = appUrls ?? ["https://updates.example.invalid/app/SteamSentinel-0.6.0.exe"],
                appInstallerSha256 = appSha ?? new('b', 64),
                releaseNotesZh = notesZh ?? "规则库与引擎安全更新",
                releaseNotesEn = notesEn ?? "Rule library and engine security update"
            }, webJson));
            return signEnvelope(payloadBytes, keyId, 2, tamperSig);
        }

        RemoteUpdateManifest valid = RulePackageManager.VerifyRemoteUpdateManifest(MakeManifest(), publicOnly, now);
        bool validOk = valid.SchemaVersion == 2 &&
                       valid.LatestRuleVersion == "2099.05.01.1" &&
                       valid.LatestAppVersion == "0.6.0" &&
                       valid.MinimumSupportedAppVersion == "0.5.0" &&
                       valid.AppDownloadUrls.Count == 1;

        bool ExpectReject(byte[] bytes)
        {
            try { _ = RulePackageManager.VerifyRemoteUpdateManifest(bytes, publicOnly, now); return false; }
            catch (InvalidDataException) { return true; }
        }

        bool negativeAllRejected =
            ExpectReject(MakeManifest(tamperSig: true)) &&
            ExpectReject(MakeManifest(keyId: new string('0', 40))) &&
            ExpectReject(MakeManifest(expires: now.AddSeconds(-1))) &&
            ExpectReject(MakeManifest(ruleUrl: "http://insecure.example.invalid/rules.srules")) &&
            ExpectReject(MakeManifest(ruleSha: "not-sha")) &&
            ExpectReject(MakeManifest(latestApp: "0.4.0", minApp: "0.5.0")) &&
            ExpectReject(MakeManifest(appUrls: ["https://updates.example.invalid/a.exe?x=1#frag"])) &&
            ExpectReject(MakeManifest(notesEn: " ")) &&
            ExpectReject(MakeManifest(notesZh: ""));

        Check("V050 RemoteUpdateManifest RSA-PSS 验签正反例全通过", validOk && negativeAllRejected);
    }

    private static void TestV050InstallerSecurityAndScriptContract(string work)
    {
        // 1. Rules 受保护目录与文件 SDDL 不向 BuiltinUsers 授予任何写入权限
        DirectorySecurity dirAcl = RulePackageManager.BuildProtectedRuleDirectorySecurity();
        FileSecurity fileAcl = RulePackageManager.BuildProtectedRuleFileSecurity();
        SecurityIdentifier usersSid = new(WellKnownSidType.BuiltinUsersSid, null);
        bool dirUsersReadOnly = true;
        foreach (FileSystemAccessRule rule in dirAcl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
        {
            if (rule.IdentityReference == usersSid &&
                (rule.FileSystemRights & (FileSystemRights.Write | FileSystemRights.Delete | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership)) != 0)
            {
                dirUsersReadOnly = false;
            }
        }
        bool fileUsersReadOnly = true;
        foreach (FileSystemAccessRule rule in fileAcl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
        {
            if (rule.IdentityReference == usersSid &&
                (rule.FileSystemRights & (FileSystemRights.Write | FileSystemRights.Delete | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership)) != 0)
            {
                fileUsersReadOnly = false;
            }
        }

        // 2. 安装脚本 SteamSentinel.iss / MachineStateBootstrap.cs / new-rule-package.ps1 契约与语法校验
        string repoRoot = FindV050RepoRoot();
        string issText = File.ReadAllText(Path.Combine(repoRoot, "installer", "SteamSentinel.iss"));
        string bootstrapText = File.ReadAllText(Path.Combine(repoRoot, "installer", "MachineStateBootstrap.cs"));
        string scriptPath = Path.Combine(repoRoot, "scripts", "new-rule-package.ps1");
        string scriptText = File.ReadAllText(scriptPath);
        string escapedScript = scriptPath.Replace("'", "''");
        bool psSyntaxValid = false;
        try
        {
            using Process? ps = Process.Start(new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe"),
                Arguments = $"-NoProfile -NonInteractive -Command \"$errs=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('{escapedScript}', [ref]$null, [ref]$errs); if ($errs.Count -gt 0) {{ exit 1 }}\"",
                CreateNoWindow = true,
                UseShellExecute = false
            });
            if (ps is not null)
            {
                ps.WaitForExit(10_000);
                psSyntaxValid = ps.ExitCode == 0;
            }
        }
        catch { psSyntaxValid = false; }

        Check("V050 规则目录 ACL 只读限制及安装与签发脚本契约校验",
            dirUsersReadOnly && fileUsersReadOnly &&
            issText.Contains(@"{commonappdata}\SteamSentinel\Rules", StringComparison.OrdinalIgnoreCase) &&
            bootstrapText.Contains("EnsureRulesDirectory", StringComparison.Ordinal) &&
            scriptText.Contains("RevokedRuleIds", StringComparison.Ordinal) &&
            scriptText.Contains("FamiliesJsonPath", StringComparison.Ordinal) &&
            psSyntaxValid);
    }

    private static RemediationPlan BuildV050Plan(DateTimeOffset now, string sid, params RemediationAction[] actions) => new()
    {
        PlanId = Guid.NewGuid(),
        CreatedAtUtc = now.AddSeconds(-5),
        ExpiresAtUtc = now.AddMinutes(30),
        RequestedBy = WindowsIdentity.GetCurrent().Name,
        RequestedBySid = sid,
        Actions = [.. actions]
    };

    private static string FindV050RepoRoot()
    {
        DirectoryInfo? cursor = new(AppContext.BaseDirectory);
        while (cursor is not null &&
               (!File.Exists(Path.Combine(cursor.FullName, "Directory.Build.props")) ||
                !File.Exists(Path.Combine(cursor.FullName, "SteamSentinel.slnx"))))
        {
            cursor = cursor.Parent;
        }
        return cursor?.FullName ?? throw new DirectoryNotFoundException("Unable to locate repository root.");
    }

    private static RuleSet CloneWithFamily(RuleSet source, DeclarativeFamilyDefinition family) => new()
    {
        SchemaVersion = "2",
        Version = source.Version,
        PublishedAtUtc = source.PublishedAtUtc,
        KnownHashes = [.. source.KnownHashes],
        KnownDomains = [.. source.KnownDomains],
        KnownProcessNames = [.. source.KnownProcessNames],
        KnownRunValueNames = [.. source.KnownRunValueNames],
        KnownTaskNames = [.. source.KnownTaskNames],
        KnownPathTemplates = [.. source.KnownPathTemplates],
        SuspiciousStrings = [.. source.SuspiciousStrings],
        SteamInjectionNames = [.. source.SteamInjectionNames],
        DangerousExtensions = [.. source.DangerousExtensions],
        ArchiveExtensions = [.. source.ArchiveExtensions],
        Families = [family]
    };

    private static bool TryCreateJunction(string linkPath, string targetPath)
    {
        try
        {
            using Process? p = Process.Start(new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe"),
                Arguments = $"/c mklink /J \"{linkPath}\" \"{targetPath}\"",
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            if (p is null) return false;
            p.WaitForExit(5000);
            return p.ExitCode == 0 && Directory.Exists(linkPath);
        }
        catch { return false; }
    }

    private static void TryDeleteJunction(string linkPath)
    {
        try
        {
            if (Directory.Exists(linkPath))
                Directory.Delete(linkPath, recursive: false);
        }
        catch { }
    }
}
