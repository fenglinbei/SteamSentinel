using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Rules;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    /// <summary>v0.5.1 规则 Schema v3：官方二进制白名单、本地 CA 提示、v1/v2 兼容与发布脚本契约。</summary>
    private static Task TestV051RulesSchemaAsync(string root)
    {
        string work = Path.Combine(root, "v051-rules-" + Guid.NewGuid().ToString("N"));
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

        byte[] Sign(Dictionary<string, object?> payload, int envelopeSchema = 2)
        {
            byte[] payloadBytes = JsonSerializer.SerializeToUtf8Bytes(payload, webJson);
            byte[] signature = rsa.SignData(payloadBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            return JsonSerializer.SerializeToUtf8Bytes(new
            {
                schemaVersion = envelopeSchema,
                keyId = RulePackageManager.SigningKeyId,
                payloadBase64 = Convert.ToBase64String(payloadBytes),
                signatureBase64 = Convert.ToBase64String(signature)
            }, webJson);
        }

        Dictionary<string, object?> Payload(int schema, string version) => new(StringComparer.Ordinal)
        {
            ["schemaVersion"] = schema,
            ["product"] = "SteamSentinel",
            ["version"] = version,
            ["publishedAtUtc"] = now.AddMinutes(-10),
            ["expiresAtUtc"] = now.AddDays(90),
            ["minimumEngineVersion"] = ProductInfo.Version
        };

        try
        {
            TestV051BuiltInRules();
            TestV051RuleSetSchemaValidation();
            TestV051PackageSchemaGate(publicOnly, now, Sign, Payload);
            TestV051MergeAndRevocation(work, publicOnly, now, Sign, Payload);
            TestV051VerifiedBinaryValidation();
            TestV051CaHintValidation();
            TestV051ScriptContracts();
        }
        finally
        {
            try { Directory.Delete(work, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
        return Task.CompletedTask;
    }

    private static readonly string V051ForbiddenVerifiedHash = "062F3D64FBF943A3E804354FB19098EAC681B7F9EC48FC252E485270D195CED8";

    private static string V051Hash(string seed) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("v051-" + seed)));

    private static bool V051Rejects(Action action)
    {
        try { action(); return false; }
        catch (InvalidDataException) { return true; }
        catch (JsonException) { return true; }
    }

    private static RuleSet V051Clone(
        RuleSet source,
        string schema,
        List<VerifiedSteamBinaryRule>? binaries = null,
        List<KnownLocalCaHintRule>? hints = null,
        List<string>? revoked = null) => new()
        {
            SchemaVersion = schema,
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
            RevokedRuleIds = revoked ?? [.. source.RevokedRuleIds],
            Families = [.. source.Families],
            VerifiedSteamBinaryHashes = binaries ?? [],
            KnownLocalCaHints = hints ?? []
        };

    private static void TestV051BuiltInRules()
    {
        RuleSet builtIn = RuleLoader.LoadEmbedded();
        string[] expectedSubjects =
        [
            "WMPVP Local CA", "ETALIEN Game Booster CA", "Watt Toolkit", "BeyondDimension", "NetEase UU",
            "Leigod", "DO_NOT_TRUST_FiddlerRoot", "Charles Proxy CA", "Huorong", "LiuKaiyuan (Odysseus.Yuan)"
        ];
        Check("V051 内置规则升级为 Schema v3 且版本号已升级为 2026.12.23.1",
            builtIn.SchemaVersion == "3" && builtIn.Version == "2026.12.23.1");
        Check("V051 内置官方二进制白名单为空且不含禁用哈希",
            builtIn.VerifiedSteamBinaryHashes.Count == 0 &&
            !builtIn.VerifiedSteamBinaryHashes.Any(r => r.Sha256.Equals(V051ForbiddenVerifiedHash, StringComparison.OrdinalIgnoreCase)));
        Check("V051 内置本地 CA 提示完整覆盖 10 项合法工具且不含 SteamTools/Ysnet",
            builtIn.KnownLocalCaHints.Count == expectedSubjects.Length &&
            expectedSubjects.All(s => builtIn.KnownLocalCaHints.Any(h => h.SubjectContains == s && h.DisplayName.Length > 0)) &&
            !builtIn.KnownLocalCaHints.Any(h =>
                h.SubjectContains.Contains("SteamTools", StringComparison.OrdinalIgnoreCase) ||
                h.SubjectContains.Contains("Ysnet", StringComparison.OrdinalIgnoreCase) ||
                h.DisplayName.Contains("SteamTools", StringComparison.OrdinalIgnoreCase) ||
                h.DisplayName.Contains("Ysnet", StringComparison.OrdinalIgnoreCase)));
        Check("V051 内置恶意哈希规则未被删改（STEAMALERT 关键规则仍在）",
            builtIn.KnownHashes.Count >= 14 &&
            builtIn.KnownHashes.Any(h => h.Id == "STEAMALERT-RESIDENT" && h.Malware) &&
            builtIn.KnownHashes.Any(h => h.Id == "STEAMALERT-CORE-20261203" && h.Malware));
    }

    private static void TestV051RuleSetSchemaValidation()
    {
        RuleSet builtIn = RuleLoader.LoadEmbedded();
        bool v1Ok = !V051Rejects(() => RuleLoader.Validate(V051Clone(builtIn, "1")));
        bool v2Ok = !V051Rejects(() => RuleLoader.Validate(V051Clone(builtIn, "2")));
        bool v3Ok = !V051Rejects(() => RuleLoader.Validate(V051Clone(builtIn, "3", hints: [.. builtIn.KnownLocalCaHints])));
        bool v4Rejected = V051Rejects(() => RuleLoader.Validate(V051Clone(builtIn, "4")));
        Check("V051 RuleSet 接受 Schema 1/2/3 并拒绝 4", v1Ok && v2Ok && v3Ok && v4Rejected);

        bool v2WithHintsRejected = V051Rejects(() => RuleLoader.Validate(V051Clone(builtIn, "2", hints: [.. builtIn.KnownLocalCaHints])));
        bool v1WithBinaryRejected = V051Rejects(() => RuleLoader.Validate(V051Clone(builtIn, "1",
            binaries: [new VerifiedSteamBinaryRule { Id = "V051-BIN-X", RelativePath = "steamui.dll", Sha256 = V051Hash("x"), Label = "x" }])));
        Check("V051 Schema v1/v2 RuleSet 携带 v3 白名单或 CA 提示时 fail-closed 拒绝",
            v2WithHintsRejected && v1WithBinaryRejected);

        RuleSet? v3FromString = JsonSerializer.Deserialize<RuleSet>("{\"SchemaVersion\":\"3\"}");
        RuleSet? v3FromNumber = JsonSerializer.Deserialize<RuleSet>("{\"SchemaVersion\":3}");
        Check("V051 RuleSet 架构版本兼容字符串 \"3\" 与整数 3",
            v3FromString?.SchemaVersion == "3" && v3FromNumber?.SchemaVersion == "3");

        Check("V051 合并架构版本取内置与外部包最大值",
            RulePackageManager.EffectiveSchemaVersion("1", 2) == "2" &&
            RulePackageManager.EffectiveSchemaVersion("3", 1) == "3" &&
            RulePackageManager.EffectiveSchemaVersion("3", 2) == "3" &&
            RulePackageManager.EffectiveSchemaVersion("2", 3) == "3" &&
            RulePackageManager.EffectiveSchemaVersion("1", 1) == "1" &&
            V051Rejects(() => RulePackageManager.EffectiveSchemaVersion("3", 4)) &&
            V051Rejects(() => RulePackageManager.EffectiveSchemaVersion("9", 2)));
    }

    private static void TestV051PackageSchemaGate(
        RSA publicOnly,
        DateTimeOffset now,
        Func<Dictionary<string, object?>, int, byte[]> sign,
        Func<int, string, Dictionary<string, object?>> payload)
    {
        Dictionary<string, object?> v1 = payload(1, "2099.04.01.1");
        Dictionary<string, object?> v2 = payload(2, "2099.04.01.1");
        v2["revokedRuleIds"] = Array.Empty<string>();
        Dictionary<string, object?> v3 = payload(3, "2099.04.01.1");
        v3["verifiedSteamBinaryHashes"] = new[]
        {
            new VerifiedSteamBinaryRule { Id = "V051-BIN-STEAMUI", RelativePath = "steamui.dll", Sha256 = V051Hash("steamui"), Label = "steamui.dll" }
        };
        v3["knownLocalCaHints"] = new[]
        {
            new KnownLocalCaHintRule { Id = "V051-CA-EXAMPLE", SubjectContains = "Example Accelerator Root", DisplayName = "示例加速器", Category = "Accelerator" }
        };

        RulePackagePayload p1 = RulePackageManager.VerifyPackage(sign(v1, 2), publicOnly, now);
        RulePackagePayload p2 = RulePackageManager.VerifyPackage(sign(v2, 2), publicOnly, now);
        RulePackagePayload p3 = RulePackageManager.VerifyPackage(sign(v3, 2), publicOnly, now);
        Check("V051 签名规则包 Schema 1/2/3 均可验签通过",
            p1.SchemaVersion == 1 && p2.SchemaVersion == 2 && p3.SchemaVersion == 3 &&
            p3.VerifiedSteamBinaryHashes?.Count == 1 && p3.KnownLocalCaHints?.Count == 1);

        Dictionary<string, object?> v4 = payload(4, "2099.04.01.1");
        Check("V051 签名规则包拒绝 Schema 4 与 Schema 3 信封",
            V051Rejects(() => RulePackageManager.VerifyPackage(sign(v4, 2), publicOnly, now)) &&
            V051Rejects(() => RulePackageManager.VerifyPackage(sign(v3, 3), publicOnly, now)));

        Dictionary<string, object?> v2WithEmptyHints = payload(2, "2099.04.01.1");
        v2WithEmptyHints["knownLocalCaHints"] = Array.Empty<KnownLocalCaHintRule>();
        Dictionary<string, object?> v2WithBinaries = payload(2, "2099.04.01.1");
        v2WithBinaries["verifiedSteamBinaryHashes"] = v3["verifiedSteamBinaryHashes"];
        Dictionary<string, object?> v1WithHints = payload(1, "2099.04.01.1");
        v1WithHints["knownLocalCaHints"] = v3["knownLocalCaHints"];
        Check("V051 Schema v1/v2 签名包出现 v3 字段（含空数组）一律拒收",
            V051Rejects(() => RulePackageManager.VerifyPackage(sign(v2WithEmptyHints, 2), publicOnly, now)) &&
            V051Rejects(() => RulePackageManager.VerifyPackage(sign(v2WithBinaries, 2), publicOnly, now)) &&
            V051Rejects(() => RulePackageManager.VerifyPackage(sign(v1WithHints, 2), publicOnly, now)));

        Dictionary<string, object?> v3Unknown = payload(3, "2099.04.01.1");
        v3Unknown["verifiedSteamBinaryWildcards"] = Array.Empty<string>();
        Dictionary<string, object?> v3UnknownNested = payload(3, "2099.04.01.1");
        v3UnknownNested["knownLocalCaHints"] = new[]
        {
            new { id = "V051-CA-NESTED", subjectContains = "Nested Example CA", displayName = "x", category = "x", trusted = true }
        };
        Check("V051 Schema v3 仍保持 UnmappedMemberHandling.Disallow（顶层与嵌套未知字段拒收）",
            V051Rejects(() => RulePackageManager.VerifyPackage(sign(v3Unknown, 2), publicOnly, now)) &&
            V051Rejects(() => RulePackageManager.VerifyPackage(sign(v3UnknownNested, 2), publicOnly, now)));
    }

    private static void TestV051MergeAndRevocation(
        string work,
        RSA publicOnly,
        DateTimeOffset now,
        Func<Dictionary<string, object?>, int, byte[]> sign,
        Func<int, string, Dictionary<string, object?>> payload)
    {
        RuleSet builtIn = RuleLoader.LoadEmbedded();
        string minEngine = ProductInfo.Version;

        // 1. v2 包与内置 v3 合并：保留内置 CA 提示/白名单，架构版本取 "3"
        RulePackagePayload v2Plain = new(2, "SteamSentinel", "2099.05.01.1", now, now.AddDays(30), minEngine,
            KnownDomains: ["v051-merge.invalid"]);
        RuleSet mergedV2 = RulePackageManager.MergeWithBuiltIn(builtIn, v2Plain);
        Check("V051 v2 包合并保留内置 v3 CA 提示与白名单并将架构版本提升为 3",
            mergedV2.SchemaVersion == "3" &&
            mergedV2.KnownLocalCaHints.Count == builtIn.KnownLocalCaHints.Count &&
            mergedV2.VerifiedSteamBinaryHashes.Count == builtIn.VerifiedSteamBinaryHashes.Count &&
            mergedV2.KnownDomains.Contains("v051-merge.invalid"));

        // 2. 内置 v1 基线与 v2 包合并保持原有行为（架构 "2"）
        RuleSet builtInV1 = V051Clone(builtIn, "1");
        RuleSet mergedLegacy = RulePackageManager.MergeWithBuiltIn(builtInV1, v2Plain);
        RuleSet mergedLegacyV1 = RulePackageManager.MergeWithBuiltIn(builtInV1,
            new RulePackagePayload(1, "SteamSentinel", "2099.05.01.1", now, now.AddDays(30), minEngine));
        Check("V051 旧版 v1 基线与 v1/v2 包合并架构版本保持 1/2 不变",
            mergedLegacy.SchemaVersion == "2" && mergedLegacyV1.SchemaVersion == "1");

        // 3. v2 包通过 RevokedRuleIds 撤回内置 CA 提示
        RulePackagePayload v2Revoke = new(2, "SteamSentinel", "2099.05.02.1", now, now.AddDays(30), minEngine,
            RevokedRuleIds: ["LOCALCA-FIDDLER"]);
        RuleSet mergedRevoked = RulePackageManager.MergeWithBuiltIn(builtIn, v2Revoke);
        Check("V051 v2 包 RevokedRuleIds 可撤回内置本地 CA 提示",
            mergedRevoked.KnownLocalCaHints.Count == builtIn.KnownLocalCaHints.Count - 1 &&
            !mergedRevoked.KnownLocalCaHints.Any(h => h.Id == "LOCALCA-FIDDLER") &&
            mergedRevoked.RevokedRuleIds.Contains("LOCALCA-FIDDLER"));

        // 4. v3 包按 Id 合并去重，相同 Id 同内容允许，改写或同包定义并撤回均拒绝
        VerifiedSteamBinaryRule binary = new() { Id = "V051-BIN-TIER0", RelativePath = @"bin\tier0_s64.dll", Sha256 = V051Hash("tier0"), Label = "tier0_s64.dll" };
        KnownLocalCaHintRule builtInFiddler = builtIn.KnownLocalCaHints.Single(h => h.Id == "LOCALCA-FIDDLER");
        KnownLocalCaHintRule duplicateFiddler = new()
        {
            Id = builtInFiddler.Id,
            SubjectContains = builtInFiddler.SubjectContains,
            DisplayName = builtInFiddler.DisplayName,
            Category = builtInFiddler.Category
        };
        KnownLocalCaHintRule newHint = new() { Id = "V051-CA-NEW", SubjectContains = "Example Game Booster Root", DisplayName = "示例", Category = "Accelerator" };
        RulePackagePayload v3Add = new(3, "SteamSentinel", "2099.05.03.1", now, now.AddDays(30), minEngine,
            VerifiedSteamBinaryHashes: [binary], KnownLocalCaHints: [duplicateFiddler, newHint]);
        RuleSet mergedV3 = RulePackageManager.MergeWithBuiltIn(builtIn, v3Add);
        Check("V051 v3 包按 Id 合并去重新增白名单与 CA 提示",
            mergedV3.SchemaVersion == "3" &&
            mergedV3.VerifiedSteamBinaryHashes.Count == 1 &&
            mergedV3.KnownLocalCaHints.Count == builtIn.KnownLocalCaHints.Count + 1 &&
            mergedV3.KnownLocalCaHints.Count(h => h.Id == "LOCALCA-FIDDLER") == 1);

        KnownLocalCaHintRule rewrittenFiddler = new() { Id = "LOCALCA-FIDDLER", SubjectContains = "Fiddler Everywhere Root", DisplayName = "Fiddler", Category = "Developer" };
        Check("V051 v3 包改写已有 Id 或同包定义并撤回同一条目均被拒绝",
            V051Rejects(() => RulePackageManager.MergeWithBuiltIn(builtIn,
                new RulePackagePayload(3, "SteamSentinel", "2099.05.03.1", now, now.AddDays(30), minEngine, KnownLocalCaHints: [rewrittenFiddler]))) &&
            V051Rejects(() => RulePackageManager.MergeWithBuiltIn(builtIn,
                new RulePackagePayload(3, "SteamSentinel", "2099.05.03.1", now, now.AddDays(30), minEngine,
                    RevokedRuleIds: ["V051-BIN-TIER0"], VerifiedSteamBinaryHashes: [binary]))));
        RuleSet mergedDuplicate = RulePackageManager.MergeWithBuiltIn(builtIn,
            new RulePackagePayload(3, "SteamSentinel", "2099.05.03.1", now, now.AddDays(30), minEngine,
                VerifiedSteamBinaryHashes: [binary, binary]));
        Check("V051 v3 包内相同 Id 同内容条目按 Id 去重", mergedDuplicate.VerifiedSteamBinaryHashes.Count == 1);

        RuleSet mergedV3Revoke = RulePackageManager.MergeWithBuiltIn(builtIn,
            new RulePackagePayload(3, "SteamSentinel", "2099.05.04.1", now, now.AddDays(30), minEngine,
                RevokedRuleIds: ["LOCALCA-WMPVP"], KnownLocalCaHints: [newHint]));
        Check("V051 v3 包 RevokedRuleIds 撤回内置 CA 提示并同时新增条目",
            !mergedV3Revoke.KnownLocalCaHints.Any(h => h.Id == "LOCALCA-WMPVP") &&
            mergedV3Revoke.KnownLocalCaHints.Any(h => h.Id == "V051-CA-NEW"));

        // 5. v3 白名单与恶意哈希或已有规则 Id 冲突拒绝
        HashRule malware = builtIn.KnownHashes.First(h => h.Malware);
        Check("V051 v3 白名单哈希与内置或同包恶意哈希冲突时拒绝",
            V051Rejects(() => RulePackageManager.MergeWithBuiltIn(builtIn,
                new RulePackagePayload(3, "SteamSentinel", "2099.05.05.1", now, now.AddDays(30), minEngine,
                    VerifiedSteamBinaryHashes: [new VerifiedSteamBinaryRule { Id = "V051-BIN-MAL", RelativePath = "steamui.dll", Sha256 = malware.Sha256.ToLowerInvariant(), Label = "x" }]))) &&
            V051Rejects(() => RulePackageManager.MergeWithBuiltIn(builtIn,
                new RulePackagePayload(3, "SteamSentinel", "2099.05.05.1", now, now.AddDays(30), minEngine,
                    KnownHashes: [new HashRule { Id = "V051-NEW-MAL", Sha256 = V051Hash("newmal"), Label = "x", Severity = FindingSeverity.Critical }],
                    VerifiedSteamBinaryHashes: [new VerifiedSteamBinaryRule { Id = "V051-BIN-MAL2", RelativePath = "steamui.dll", Sha256 = V051Hash("newmal"), Label = "x" }]))));
        Check("V051 v3 白名单/CA 提示 Id 与恶意规则或彼此冲突时拒绝",
            V051Rejects(() => RulePackageManager.MergeWithBuiltIn(builtIn,
                new RulePackagePayload(3, "SteamSentinel", "2099.05.05.1", now, now.AddDays(30), minEngine,
                    VerifiedSteamBinaryHashes: [new VerifiedSteamBinaryRule { Id = malware.Id, RelativePath = "steamui.dll", Sha256 = V051Hash("idclash"), Label = "x" }]))) &&
            V051Rejects(() => RulePackageManager.MergeWithBuiltIn(builtIn,
                new RulePackagePayload(3, "SteamSentinel", "2099.05.05.1", now, now.AddDays(30), minEngine,
                    VerifiedSteamBinaryHashes: [binary],
                    KnownLocalCaHints: [new KnownLocalCaHintRule { Id = binary.Id, SubjectContains = "Clash Example Root", DisplayName = "x", Category = "x" }]))));

        // 6. 迁移：同版本 CA 提示差异拒绝；v3 包之后发布更高版本 v2 包允许（放行类条目缩减更保守）
        ActiveRuleSnapshot v3Snapshot = new(mergedV3, new RuleSetMetadata("2099.05.03.1", now, RulePackageManager.SourceSignedPackage,
            mergedV3.KnownHashes.Count, mergedV3.KnownDomains.Count));
        RuleSet sameVersionDifferent = RulePackageManager.MergeWithBuiltIn(builtIn,
            new RulePackagePayload(3, "SteamSentinel", "2099.05.03.1", now, now.AddDays(30), minEngine, VerifiedSteamBinaryHashes: [binary]));
        bool sameVersionRejected = V051Rejects(() => RulePackageManager.ValidateTransition(v3Snapshot, "2099.05.03.1", sameVersionDifferent));
        bool sameVersionIdentical = !V051Rejects(() => RulePackageManager.ValidateTransition(v3Snapshot, "2099.05.03.1",
            RulePackageManager.MergeWithBuiltIn(builtIn, v3Add)));
        RuleSet laterV2 = RulePackageManager.MergeWithBuiltIn(builtIn,
            new RulePackagePayload(2, "SteamSentinel", "2099.05.06.1", now, now.AddDays(30), minEngine));
        bool laterV2Allowed = !V051Rejects(() => RulePackageManager.ValidateTransition(v3Snapshot, "2099.05.06.1", laterV2));
        Check("V051 迁移校验：同版本白名单差异拒绝、同内容放行、v3 后更高版本 v2 包放行",
            sameVersionRejected && sameVersionIdentical && laterV2Allowed);

        // 7. 端到端：签名导入 v3 包后再导入更高版本 v2 包，生效集保留内置 CA 提示
        string storeDir = Path.Combine(work, "store");
        Directory.CreateDirectory(storeDir);
        Dictionary<string, object?> v3Pkg = payload(3, "2099.06.01.1");
        v3Pkg["verifiedSteamBinaryHashes"] = new[] { binary };
        v3Pkg["knownLocalCaHints"] = new[] { newHint };
        string v3Path = Path.Combine(work, "v3.srules");
        File.WriteAllBytes(v3Path, sign(v3Pkg, 2));
        ActiveRuleSnapshot afterV3 = RulePackageManager.Import(v3Path, storeDir, new InMemoryRuleWatermarkStore(), publicOnly, now);

        Dictionary<string, object?> v2Pkg = payload(2, "2099.06.02.1");
        v2Pkg["revokedRuleIds"] = new[] { "LOCALCA-LEIGOD" };
        string v2Path = Path.Combine(work, "v2.srules");
        File.WriteAllBytes(v2Path, sign(v2Pkg, 2));
        ActiveRuleSnapshot afterV2 = RulePackageManager.Import(v2Path, storeDir, new InMemoryRuleWatermarkStore(), publicOnly, now);
        Check("V051 端到端导入 v3 包生效白名单/CA 提示，后续 v2 包保留内置提示并应用撤回",
            afterV3.Metadata.Source == RulePackageManager.SourceSignedPackage &&
            afterV3.Rules.SchemaVersion == "3" &&
            afterV3.Rules.VerifiedSteamBinaryHashes.Any(r => r.Id == binary.Id) &&
            afterV3.Rules.KnownLocalCaHints.Any(h => h.Id == newHint.Id) &&
            afterV2.Metadata.Version == "2099.06.02.1" &&
            afterV2.Rules.SchemaVersion == "3" &&
            afterV2.Rules.VerifiedSteamBinaryHashes.Count == 0 &&
            afterV2.Rules.KnownLocalCaHints.Count == builtIn.KnownLocalCaHints.Count - 1 &&
            !afterV2.Rules.KnownLocalCaHints.Any(h => h.Id == "LOCALCA-LEIGOD"));
    }

    private static void TestV051VerifiedBinaryValidation()
    {
        RuleSet builtIn = RuleLoader.LoadEmbedded();
        bool Accepts(VerifiedSteamBinaryRule rule) =>
            !V051Rejects(() => RuleLoader.Validate(V051Clone(builtIn, "3", binaries: [rule])));

        VerifiedSteamBinaryRule Make(string path, string? sha = null, string id = "V051-BIN-CASE") =>
            new() { Id = id, RelativePath = path, Sha256 = sha ?? V051Hash(path), Label = "case" };

        Check("V051 白名单接受规范相对路径（含反斜杠子目录）",
            Accepts(Make("steamui.dll")) && Accepts(Make(@"bin\cef\cef.win64\libcef.dll")) && Accepts(Make("bin/steamservice.exe")));

        Check("V051 白名单严禁 steam.exe（忽略大小写、任意目录层级）",
            !Accepts(Make("steam.exe")) && !Accepts(Make("STEAM.EXE")) && !Accepts(Make("Steam.Exe")) &&
            !Accepts(Make(@"bin\steam.exe")) && !Accepts(Make("package/Steam.exe")));

        Check("V051 白名单拒绝通配符、绝对路径、穿越与非法字符",
            !Accepts(Make("bin/*.dll")) && !Accepts(Make("steam?.dll")) && !Accepts(Make(@"C:\Steam\steamui.dll")) &&
            !Accepts(Make("/steamui.dll")) && !Accepts(Make(@"..\steamui.dll")) && !Accepts(Make("bin//x.dll")) &&
            !Accepts(Make("")) && !Accepts(Make(" steamui.dll")) && !Accepts(Make("steamui.dll.")));

        Check("V051 白名单拒绝非 64 位十六进制 SHA-256、空 Id 与禁用 steam.exe 篡改哈希不会通过 steam.exe 路径放行",
            !Accepts(Make("steamui.dll", sha: "ABC")) && !Accepts(Make("steamui.dll", sha: new string('G', 64))) &&
            !Accepts(Make("steamui.dll", id: "")) && !Accepts(Make("steam.exe", sha: V051ForbiddenVerifiedHash)));

        Check("V051 白名单拒绝与 RevokedRuleIds 冲突的条目",
            V051Rejects(() => RuleLoader.Validate(V051Clone(builtIn, "3",
                binaries: [Make("steamui.dll", id: "V051-BIN-REVOKED")], revoked: ["V051-BIN-REVOKED"]))));
    }

    private static void TestV051CaHintValidation()
    {
        RuleSet builtIn = RuleLoader.LoadEmbedded();
        bool Accepts(string subject, string id = "V051-CA-CASE") =>
            !V051Rejects(() => RuleLoader.Validate(V051Clone(builtIn, "3",
                hints: [new KnownLocalCaHintRule { Id = id, SubjectContains = subject, DisplayName = "case", Category = "case" }])));

        string[] broad = ["CA", "Root", "CN=", "O=", "Trust", "mitmproxy", ".steampowered.com", " root ", "MITMPROXY", "  CN=  ", "TRUST", ".STEAMPOWERED.COM"];
        Check("V051 CA 提示拒绝过泛子串（忽略大小写与前后空白）",
            broad.All(s => !Accepts(s)) && broad.All(RuleLoader.IsOverlyBroadCaSubjectFragment));

        Check("V051 CA 提示长度限制 4..128 且拒绝控制字符",
            !Accepts("abc") && Accepts("abcd") && Accepts(new string('x', 128)) && !Accepts(new string('x', 129)) &&
            !Accepts("Example\nRoot CA") && !Accepts(""));

        Check("V051 CA 提示拒绝空 Id、重复主题与撤回冲突",
            !Accepts("Example Booster Root", id: "") &&
            V051Rejects(() => RuleLoader.Validate(V051Clone(builtIn, "3", hints:
            [
                new KnownLocalCaHintRule { Id = "V051-CA-A", SubjectContains = "Example Booster Root", DisplayName = "a", Category = "a" },
                new KnownLocalCaHintRule { Id = "V051-CA-B", SubjectContains = " example booster root ", DisplayName = "b", Category = "b" }
            ]))) &&
            V051Rejects(() => RuleLoader.Validate(V051Clone(builtIn, "3",
                hints: [new KnownLocalCaHintRule { Id = "V051-CA-R", SubjectContains = "Example Booster Root", DisplayName = "r", Category = "r" }],
                revoked: ["V051-CA-R"]))));
    }

    private static void TestV051ScriptContracts()
    {
        string repoRoot = FindV050RepoRoot();
        string publishPath = Path.Combine(repoRoot, "scripts", "publish-rules.ps1");
        string newPackagePath = Path.Combine(repoRoot, "scripts", "new-rule-package.ps1");
        string publishText = File.ReadAllText(publishPath);
        string newPackageText = File.ReadAllText(newPackagePath);

        bool contractOk = true;
        foreach (string text in new[] { publishText, newPackageText })
        {
            contractOk &= text.Contains("[ValidateSet(1, 2, 3)][int]$SchemaVersion = 2", StringComparison.Ordinal) &&
                          text.Contains("[string]$VerifiedSteamBinariesJsonPath", StringComparison.Ordinal) &&
                          text.Contains("[string]$KnownLocalCaHintsJsonPath", StringComparison.Ordinal) &&
                          text.Contains("$SchemaVersion -lt 3", StringComparison.Ordinal) &&
                          text.Contains("[Version]'0.5.1'", StringComparison.Ordinal) &&
                          text.Contains("[Math]::Min($SchemaVersion, 2)", StringComparison.Ordinal) &&
                          text.Contains("verifiedSteamBinaryHashes", StringComparison.Ordinal) &&
                          text.Contains("knownLocalCaHints", StringComparison.Ordinal);
        }

        bool syntaxOk = false;
        try
        {
            string escapedA = publishPath.Replace("'", "''");
            string escapedB = newPackagePath.Replace("'", "''");
            using Process? ps = Process.Start(new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe"),
                Arguments = $"-NoProfile -NonInteractive -Command \"$bad=0; foreach ($p in @('{escapedA}','{escapedB}')) {{ $errs=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$errs); if ($errs.Count -gt 0) {{ $bad++ }} }}; exit $bad\"",
                CreateNoWindow = true,
                UseShellExecute = false
            });
            if (ps is not null)
            {
                syntaxOk = ps.WaitForExit(20_000) && ps.ExitCode == 0;
            }
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            syntaxOk = false;
        }

        Check("V051 规则发布脚本支持 Schema 3、v2 拒绝 v3 输入、最低引擎 0.5.1 且语法有效", contractOk && syntaxOk);
    }
}
