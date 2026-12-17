using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SteamSentinel.Core.Models;

/// <summary>兼容字符串（"1"/"2"/"3"）与整数（1/2/3）格式规则架构版本号的 JSON 转换器。</summary>
public sealed class RuleSchemaVersionStringConverter : JsonConverter<string>
{
    public override string Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        reader.TokenType switch
        {
            JsonTokenType.String => reader.GetString() ?? throw new JsonException("规则架构版本不能为空。"),
            JsonTokenType.Number when reader.TryGetInt32(out int numeric) => numeric.ToString(CultureInfo.InvariantCulture),
            _ => throw new JsonException("规则架构版本格式无效。")
        };

    public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options) =>
        writer.WriteStringValue(value);
}

/// <summary>兼容整数（1/2）与字符串（"1"/"2"）格式规则架构版本号的 JSON 转换器。</summary>
public sealed class RuleSchemaVersionIntConverter : JsonConverter<int>
{
    public override int Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Number)
        {
            if (!reader.TryGetInt32(out int number))
                throw new JsonException("规则架构版本整数格式无效。");
            return number;
        }

        if (reader.TokenType == JsonTokenType.String)
        {
            string? text = reader.GetString();
            if (string.IsNullOrEmpty(text) ||
                !text.All(char.IsAsciiDigit) ||
                (text.Length > 1 && text[0] == '0') ||
                !int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int parsed))
            {
                throw new JsonException("规则架构版本字符串格式无效。");
            }
            return parsed;
        }

        throw new JsonException("规则架构版本类型无效。");
    }

    public override void Write(Utf8JsonWriter writer, int value, JsonSerializerOptions options) =>
        writer.WriteNumberValue(value);
}

public sealed class RuleSet
{
    [JsonConverter(typeof(RuleSchemaVersionStringConverter))]
    public string SchemaVersion { get; init; } = "1";
    public string Version { get; init; } = string.Empty;
    public DateTimeOffset PublishedAtUtc { get; init; }
    public List<HashRule> KnownHashes { get; init; } = [];
    public List<string> KnownDomains { get; init; } = [];
    public List<string> KnownProcessNames { get; init; } = [];
    public List<string> KnownRunValueNames { get; init; } = [];
    public List<string> KnownTaskNames { get; init; } = [];
    public List<string> KnownPathTemplates { get; init; } = [];
    public List<StringRule> SuspiciousStrings { get; init; } = [];
    public List<string> SteamInjectionNames { get; init; } = [];
    public List<string> DangerousExtensions { get; init; } = [];
    public List<string> ArchiveExtensions { get; init; } = [];
    /// <summary>由签名规则包显式撤回的误报规则或声明式家族标识集合（Schema v2）。</summary>
    public List<string> RevokedRuleIds { get; init; } = [];
    /// <summary>声明式恶意家族拓扑定义列表（Schema v2）。</summary>
    public List<DeclarativeFamilyDefinition> Families { get; init; } = [];
    /// <summary>经人工核验的 Steam 官方二进制哈希白名单（Schema v3），仅用于降低已知官方文件的误报，不得覆盖恶意哈希。</summary>
    public List<VerifiedSteamBinaryRule> VerifiedSteamBinaryHashes { get; init; } = [];
    /// <summary>已知合法本地根证书主题提示列表（Schema v3），仅用于诊断展示归因，不改变证书风险判定。</summary>
    public List<KnownLocalCaHintRule> KnownLocalCaHints { get; init; } = [];
}

/// <summary>Steam 安装目录内经核验的官方二进制精确哈希条目（Schema v3）。</summary>
public sealed class VerifiedSteamBinaryRule
{
    public string Id { get; init; } = string.Empty;
    /// <summary>相对 Steam 根目录的路径（禁止通配符、绝对路径、.. 段及 steam.exe）。</summary>
    public string RelativePath { get; init; } = string.Empty;
    public string Sha256 { get; init; } = string.Empty;
    public string Label { get; init; } = string.Empty;
}

/// <summary>已知合法本地 CA 证书主题子串提示条目（Schema v3）。</summary>
public sealed class KnownLocalCaHintRule
{
    public string Id { get; init; } = string.Empty;
    /// <summary>证书主题需包含的子串（长度 4..128，禁止过泛子串）。</summary>
    public string SubjectContains { get; init; } = string.Empty;
    public string DisplayName { get; init; } = string.Empty;
    public string Category { get; init; } = string.Empty;
}

/// <summary>声明式恶意家族拓扑清单（Schema v2），用于在不升级二进制的前提下扩展家族目录、备份后缀、守护词元与角色映射。</summary>
public sealed partial class DeclarativeFamilyDefinition
{
    public string FamilyId { get; init; } = string.Empty;
    public List<string> ResidentDirectoryTemplates { get; init; } = [];
    public List<string> UpdaterDirectoryTemplates { get; init; } = [];
    public List<string> BackupExtensions { get; init; } = [];
    public List<string> WatchdogRequiredTokens { get; init; } = [];
    public Dictionary<string, string> RoleMappings { get; init; } = new(StringComparer.OrdinalIgnoreCase);
}

public sealed partial class HashRule
{
    public string Id { get; init; } = string.Empty;
    public string Sha256 { get; init; } = string.Empty;
    public string Label { get; init; } = string.Empty;
    public FindingSeverity Severity { get; init; } = FindingSeverity.Critical;
    public bool Malware { get; init; } = true;
    public bool Remediable { get; init; }
    public string? Evidence { get; init; }
}

public sealed partial class StringRule
{
    public string Id { get; init; } = string.Empty;
    public string Value { get; init; } = string.Empty;
    public int Score { get; init; }
    public string Label { get; init; } = string.Empty;
}

/// <summary>当前生效规则集的来源与摘要元数据。</summary>
public sealed record RuleSetMetadata(
    string Version,
    DateTimeOffset PublishedAtUtc,
    string Source,
    int HashRuleCount,
    int DomainCount,
    string? Notice = null);

/// <summary>包含完整规则集及其来源元数据的只读快照。</summary>
public sealed record ActiveRuleSnapshot(RuleSet Rules, RuleSetMetadata Metadata);

/// <summary>离线签名规则包的明文载荷，支持 Schema v1 增量规则、Schema v2 墓碑撤回及声明式家族定义、Schema v3 官方二进制白名单与本地 CA 提示。</summary>
public sealed record RulePackagePayload(
    [property: JsonConverter(typeof(RuleSchemaVersionIntConverter))] int SchemaVersion,
    string Product,
    string Version,
    DateTimeOffset PublishedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    string MinimumEngineVersion,
    List<HashRule>? KnownHashes = null,
    List<string>? KnownDomains = null,
    List<string>? KnownProcessNames = null,
    List<string>? KnownRunValueNames = null,
    List<string>? KnownTaskNames = null,
    List<string>? KnownPathTemplates = null,
    List<StringRule>? SuspiciousStrings = null,
    List<string>? SteamInjectionNames = null,
    List<string>? RevokedRuleIds = null,
    List<DeclarativeFamilyDefinition>? Families = null,
    List<VerifiedSteamBinaryRule>? VerifiedSteamBinaryHashes = null,
    List<KnownLocalCaHintRule>? KnownLocalCaHints = null);

/// <summary>离线签名规则包及在线更新清单外层信封（绑定固定 KeyId 与 RSA-PSS/SHA-256 签名）。</summary>
public sealed record RulePackageEnvelope(
    [property: JsonConverter(typeof(RuleSchemaVersionIntConverter))] int SchemaVersion,
    string KeyId,
    string PayloadBase64,
    string SignatureBase64);

/// <summary>带签名信封的在线更新清单明文载荷契约（Schema v2）。</summary>
public sealed record RemoteUpdateManifest(
    [property: JsonConverter(typeof(RuleSchemaVersionIntConverter))] int SchemaVersion,
    DateTimeOffset PublishedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    string LatestRuleVersion,
    string RulePackageUrl,
    string RulePackageSha256,
    string LatestAppVersion,
    string MinimumSupportedAppVersion,
    List<string> AppDownloadUrls,
    string AppInstallerSha256,
    string ReleaseNotesZh,
    string ReleaseNotesEn);
