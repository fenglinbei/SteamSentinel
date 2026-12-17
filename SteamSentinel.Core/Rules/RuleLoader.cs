using SteamSentinel.Core.Reporting;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Steam;

namespace SteamSentinel.Core.Rules;

public static class RuleLoader
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private static readonly string[] AllowedDirectoryTemplatePrefixes =
    [
        @"%LOCALAPPDATA%\",
        @"%APPDATA%\",
        @"%PROGRAMDATA%\"
    ];

    private static readonly HashSet<string> ReservedWindowsNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    /// <summary>加载当前生效规则快照（内置规则与本地已验签增量规则包的只读合并视图）。</summary>
    public static ActiveRuleSnapshot LoadActive(string? directory = null) => RulePackageManager.LoadActive(directory);

    public static RuleSet LoadEmbedded()
    {
        Assembly assembly = typeof(RuleLoader).Assembly;
        string resourceName = assembly.GetManifestResourceNames()
            .Single(name => name.EndsWith("default-rules.json", StringComparison.Ordinal));

        using Stream stream = assembly.GetManifestResourceStream(resourceName)
            ?? throw MessageExceptions.Create(MessageText.Create("Backend.Core.RuleLoader.LoadEmbedded.01"), sourceText => new InvalidOperationException(sourceText));

        RuleSet rules = JsonSerializer.Deserialize<RuleSet>(stream, JsonOptions)
            ?? throw MessageExceptions.Create(MessageText.Create("Backend.Core.RuleLoader.LoadEmbedded.02"), sourceText => new InvalidOperationException(sourceText));
        Validate(rules);
        return rules;
    }

    public static void Validate(RuleSet rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        if (rules.SchemaVersion is not ("1" or "2" or "3"))
        {
            throw MessageExceptions.Create(MessageText.Create("Backend.Core.RuleLoader.Validate.01", (rules.SchemaVersion)), sourceText => new InvalidDataException(sourceText));
        }

        if (string.IsNullOrWhiteSpace(rules.Version) || rules.Version.Length > 128)
            throw MessageExceptions.Create(MessageText.Create("Backend.Core.RuleLoader.Validate.02"), sourceText => new InvalidDataException(sourceText));
        RequireCollection(rules.KnownHashes, nameof(rules.KnownHashes));
        RequireCollection(rules.KnownDomains, nameof(rules.KnownDomains));
        RequireCollection(rules.KnownProcessNames, nameof(rules.KnownProcessNames));
        RequireCollection(rules.KnownRunValueNames, nameof(rules.KnownRunValueNames));
        RequireCollection(rules.KnownTaskNames, nameof(rules.KnownTaskNames));
        RequireCollection(rules.KnownPathTemplates, nameof(rules.KnownPathTemplates));
        RequireCollection(rules.SuspiciousStrings, nameof(rules.SuspiciousStrings));
        RequireCollection(rules.SteamInjectionNames, nameof(rules.SteamInjectionNames));
        RequireCollection(rules.DangerousExtensions, nameof(rules.DangerousExtensions));
        RequireCollection(rules.ArchiveExtensions, nameof(rules.ArchiveExtensions));
        RequireCollection(rules.RevokedRuleIds, nameof(rules.RevokedRuleIds));
        RequireCollection(rules.Families, nameof(rules.Families));
        RequireCollection(rules.VerifiedSteamBinaryHashes, nameof(rules.VerifiedSteamBinaryHashes));
        RequireCollection(rules.KnownLocalCaHints, nameof(rules.KnownLocalCaHints));

        // Schema v1/v2 规则集不得携带 v3 专属白名单与 CA 提示（fail-closed）
        if (rules.SchemaVersion is not "3" &&
            (rules.VerifiedSteamBinaryHashes.Count > 0 || rules.KnownLocalCaHints.Count > 0))
        {
            throw MessageExceptions.Create(MessageText.Create("Backend.Core.RuleLoader.Validate.01", (rules.SchemaVersion)), sourceText => new InvalidDataException(sourceText));
        }

        HashSet<string> ids = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> hashes = new(StringComparer.OrdinalIgnoreCase);
        long displayCharacters = 0;
        foreach (HashRule rule in rules.KnownHashes)
        {
            if (rule is null || !ValidText(rule.Id, 128) || !ids.Add(rule.Id) ||
                !hashes.Add(rule.Sha256) || !Utilities.Validation.IsHexSha256(rule.Sha256) ||
                !ValidText(rule.Label, 512) || !Enum.IsDefined(rule.Severity) ||
                rule.Evidence is { Length: > 4096 })
            {
                throw MessageExceptions.Create(MessageText.Create("Backend.Core.RuleLoader.Validate.03", (rule?.Id ?? "<null>")), sourceText => new InvalidDataException(sourceText));
            }
            displayCharacters += (rule.LabelMessage?.Validate() ?? 0) + (rule.EvidenceMessage?.Validate() ?? 0);
        }

        HashSet<string> domains = new(StringComparer.OrdinalIgnoreCase);
        foreach (string domain in rules.KnownDomains)
        {
            if (!ValidText(domain, 253) || !domains.Add(domain) || !Utilities.Validation.IsSafeDomain(domain))
            {
                throw MessageExceptions.Create(MessageText.Create("Backend.Core.RuleLoader.Validate.04", (domain)), sourceText => new InvalidDataException(sourceText));
            }
        }

        foreach (StringRule rule in rules.SuspiciousStrings)
        {
            if (rule is null || !ValidText(rule.Id, 128) || !ids.Add(rule.Id) ||
                !ValidText(rule.Value, 4096) || !ValidText(rule.Label, 512) || rule.Score is < 1 or > 100)
                throw MessageExceptions.Create(MessageText.Create("Backend.Core.RuleLoader.Validate.05", (rule?.Id ?? "<null>")), sourceText => new InvalidDataException(sourceText));
            displayCharacters += rule.LabelMessage?.Validate() ?? 0;
        }

        if (displayCharacters > 8 * 1024 * 1024) throw new InvalidDataException("Rule display message limit exceeded.");

        ValidateTextList(rules.KnownProcessNames, nameof(rules.KnownProcessNames), 260);
        ValidateTextList(rules.KnownRunValueNames, nameof(rules.KnownRunValueNames), 512);
        ValidateTextList(rules.KnownTaskNames, nameof(rules.KnownTaskNames), 512);
        ValidateTextList(rules.KnownPathTemplates, nameof(rules.KnownPathTemplates), 1024);
        ValidateTextList(rules.SteamInjectionNames, nameof(rules.SteamInjectionNames), 260);
        ValidateExtensions(rules.DangerousExtensions, nameof(rules.DangerousExtensions));
        ValidateExtensions(rules.ArchiveExtensions, nameof(rules.ArchiveExtensions));

        // 校验显式墓碑撤回列表：不允许空值/重复/内置关键自保护撤回，也不能与当前活跃规则 ID 冲突
        ValidateRevokedRuleIds(rules.RevokedRuleIds, ids);
        // 校验声明式家族拓扑清单与路径模板安全边界
        HashSet<string> revokedSet = new(rules.RevokedRuleIds, StringComparer.OrdinalIgnoreCase);
        ValidateFamilies(rules.Families, ids, revokedSet);
        // 校验 Schema v3 官方二进制白名单与本地 CA 提示
        HashSet<string> malwareHashes = new(
            rules.KnownHashes.Where(rule => rule.Malware).Select(rule => rule.Sha256),
            StringComparer.OrdinalIgnoreCase);
        ValidateVerifiedSteamBinaries(rules.VerifiedSteamBinaryHashes, ids, revokedSet, malwareHashes);
        ValidateKnownLocalCaHints(rules.KnownLocalCaHints, ids, revokedSet);
    }

    /// <summary>禁止作为本地 CA 提示的过泛证书主题子串（忽略大小写与前后空白）。</summary>
    private static readonly HashSet<string> OverlyBroadCaSubjectFragments = new(StringComparer.OrdinalIgnoreCase)
    {
        "CA", "Root", "CN=", "O=", "OU=", "Trust", "mitmproxy", ".steampowered.com",
        "Root CA", "Local CA", "Certificate", "Authority", "localhost", "Proxy",
        "Steam", "Valve", "steampowered", "steamcommunity", ".steamcommunity.com",
        "Microsoft", "Windows", "DigiCert", "GlobalSign", "Sectigo", "ISRG"
    };

    /// <summary>判定证书主题子串是否过泛（空白、长度不在 4..128 或命中禁止列表）。</summary>
    public static bool IsOverlyBroadCaSubjectFragment(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return true;
        string trimmed = value.Trim();
        return trimmed.Length is < 4 or > 128 || OverlyBroadCaSubjectFragments.Contains(trimmed);
    }

    /// <summary>判定白名单相对路径是否安全：可归一化、无通配符且任一段均不是 steam.exe。</summary>
    public static bool IsValidVerifiedSteamBinaryPath(string? relativePath)
    {
        if (string.IsNullOrWhiteSpace(relativePath) || relativePath.Length > 260 ||
            relativePath.IndexOfAny(['*', '?']) >= 0 ||
            !relativePath.Equals(relativePath.Trim(), StringComparison.Ordinal) ||
            !SteamPackageCatalog.TryNormalizeRelativePath(relativePath, out string normalized))
        {
            return false;
        }
        foreach (string segment in normalized.Split('/'))
        {
            if (segment.Equals("steam.exe", StringComparison.OrdinalIgnoreCase) ||
                segment.EndsWith('.') || segment.EndsWith(' '))
            {
                return false;
            }
        }
        return true;
    }

    private static void ValidateVerifiedSteamBinaries(IReadOnlyList<VerifiedSteamBinaryRule> rules, HashSet<string> ids,
        IReadOnlySet<string> revokedIds, IReadOnlySet<string> malwareHashes)
    {
        HashSet<string> pathHashPairs = new(StringComparer.OrdinalIgnoreCase);
        foreach (VerifiedSteamBinaryRule rule in rules)
        {
            if (rule is not null && revokedIds.Contains(rule.Id))
            {
                throw MessageExceptions.Create(
                    MessageText.Create("V050.Rules.ConflictingRevokedRule", rule.Id),
                    text => new InvalidDataException(text));
            }
            if (rule is null || !ValidText(rule.Id, 128) || rule.Id.Any(char.IsControl) || !ids.Add(rule.Id) ||
                rule.Sha256 is null || !Utilities.Validation.IsHexSha256(rule.Sha256) ||
                malwareHashes.Contains(rule.Sha256) ||
                !IsValidVerifiedSteamBinaryPath(rule.RelativePath) ||
                !OptionalText(rule.Label, 512) ||
                !pathHashPairs.Add(rule.RelativePath.Replace('\\', '/') + "|" + rule.Sha256))
            {
                throw MessageExceptions.Create(
                    MessageText.Create("Backend.Core.RuleLoader.ValidateTextList.01",
                        $"{nameof(RuleSet.VerifiedSteamBinaryHashes)}:{rule?.Id ?? "<null>"}"),
                    text => new InvalidDataException(text));
            }
        }
    }

    private static void ValidateKnownLocalCaHints(IReadOnlyList<KnownLocalCaHintRule> rules, HashSet<string> ids,
        IReadOnlySet<string> revokedIds)
    {
        HashSet<string> subjects = new(StringComparer.OrdinalIgnoreCase);
        foreach (KnownLocalCaHintRule rule in rules)
        {
            if (rule is not null && revokedIds.Contains(rule.Id))
            {
                throw MessageExceptions.Create(
                    MessageText.Create("V050.Rules.ConflictingRevokedRule", rule.Id),
                    text => new InvalidDataException(text));
            }
            if (rule is null || !ValidText(rule.Id, 128) || rule.Id.Any(char.IsControl) || !ids.Add(rule.Id) ||
                rule.SubjectContains is null || rule.SubjectContains.Any(char.IsControl) ||
                IsOverlyBroadCaSubjectFragment(rule.SubjectContains) ||
                !subjects.Add(rule.SubjectContains.Trim()) ||
                !OptionalText(rule.DisplayName, 256) ||
                !OptionalText(rule.Category, 128))
            {
                throw MessageExceptions.Create(
                    MessageText.Create("Backend.Core.RuleLoader.ValidateTextList.01",
                        $"{nameof(RuleSet.KnownLocalCaHints)}:{rule?.Id ?? "<null>"}"),
                    text => new InvalidDataException(text));
            }
        }
    }

    private static bool OptionalText(string? value, int maximumLength) =>
        value is not null && value.Length <= maximumLength && !value.Any(char.IsControl);

    /// <summary>判定规则或家族 ID 是否属于内置关键自保护规则（不可被签名规则包误撤回）。</summary>
    public static bool IsProtectedBuiltInRuleId(string? ruleId)
    {
        if (string.IsNullOrWhiteSpace(ruleId)) return false;
        return ruleId.StartsWith("STEAMALERT-", StringComparison.OrdinalIgnoreCase) ||
               ruleId.Equals("SteamAlert", StringComparison.OrdinalIgnoreCase) ||
               ruleId.Equals("DeskMateHost", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>校验声明式家族目录模板：仅允许 %LOCALAPPDATA%\、%APPDATA%\、%PROGRAMDATA%\ 下的非空安全子目录。</summary>
    public static bool IsValidSafeDirectoryTemplate(string? template)
    {
        if (string.IsNullOrWhiteSpace(template) || template.Length > 260 || template.Any(char.IsControl))
            return false;
        if (template.Contains('/') || template.StartsWith(@"\\", StringComparison.Ordinal))
            return false;

        string? matchedPrefix = null;
        foreach (string prefix in AllowedDirectoryTemplatePrefixes)
        {
            if (template.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                matchedPrefix = prefix;
                break;
            }
        }
        if (matchedPrefix is null) return false;

        string suffix = template[matchedPrefix.Length..];
        if (suffix.Length == 0 || suffix.Contains('%') || suffix.Contains(':'))
            return false;

        string[] segments = suffix.Split('\\');
        if (segments.Length == 0) return false;

        char[] invalidChars = Path.GetInvalidFileNameChars();
        foreach (string segment in segments)
        {
            if (segment.Length == 0 || segment is "." or ".." ||
                segment.EndsWith('.') || segment.EndsWith(' ') ||
                segment.IndexOfAny(invalidChars) >= 0)
            {
                return false;
            }
            string stem = segment.Split('.')[0];
            if (ReservedWindowsNames.Contains(stem)) return false;
        }

        // 禁止指向本产品受保护状态目录及常见系统共享/系统级目录
        string first = segments[0];
        if (first.Equals("SteamSentinel", StringComparison.OrdinalIgnoreCase) ||
            first.Equals("Microsoft", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        if (matchedPrefix.Equals(@"%LOCALAPPDATA%\", StringComparison.OrdinalIgnoreCase) &&
            (first.Equals("Temp", StringComparison.OrdinalIgnoreCase) ||
             (segments.Length == 1 && (first.Equals("Programs", StringComparison.OrdinalIgnoreCase) ||
                                       first.Equals("Packages", StringComparison.OrdinalIgnoreCase)))))
        {
            return false;
        }
        if (matchedPrefix.Equals(@"%PROGRAMDATA%\", StringComparison.OrdinalIgnoreCase) &&
            segments.Length == 1 && first.Equals("Package Cache", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return true;
    }

    /// <summary>校验声明式家族备份扩展名格式（如 .bak、.old、.new.exe、.exe.bak）。</summary>
    public static bool IsValidBackupExtension(string? extension)
    {
        if (!ValidText(extension, 32) || extension![0] != '.' || extension.EndsWith('.') ||
            extension.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }
        for (int i = 1; i < extension.Length; i++)
        {
            char c = extension[i];
            if (!char.IsAsciiLetterOrDigit(c) && c != '.') return false;
        }
        return true;
    }

    internal static void ValidateRevokedRuleIds(IEnumerable<string> revokedIds, IReadOnlySet<string>? activeIds = null)
    {
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (string id in revokedIds)
        {
            if (!ValidText(id, 128) || id.Any(char.IsControl) || !seen.Add(id))
            {
                throw MessageExceptions.Create(
                    MessageText.Create("V050.Rules.InvalidRevokedRule", id ?? "<null>"),
                    text => new InvalidDataException(text));
            }
            if (IsProtectedBuiltInRuleId(id))
            {
                throw MessageExceptions.Create(
                    MessageText.Create("V050.Rules.ProtectedRuleCannotBeRevoked", id),
                    text => new InvalidDataException(text));
            }
            if (activeIds is not null && activeIds.Contains(id))
            {
                throw MessageExceptions.Create(
                    MessageText.Create("V050.Rules.ConflictingRevokedRule", id),
                    text => new InvalidDataException(text));
            }
        }
    }

    private static void ValidateFamilies(IReadOnlyList<DeclarativeFamilyDefinition> families, HashSet<string> ids,
        IReadOnlySet<string> revokedIds)
    {
        if (families.Count > 256)
            throw MessageExceptions.Create(MessageText.Create("Backend.Core.RuleLoader.RequireCollection.01", nameof(RuleSet.Families)), text => new InvalidDataException(text));

        foreach (DeclarativeFamilyDefinition family in families)
        {
            if (family is null || !ValidText(family.FamilyId, 128) || family.FamilyId.Any(char.IsControl) ||
                !ids.Add(family.FamilyId) || revokedIds.Contains(family.FamilyId))
            {
                throw MessageExceptions.Create(
                    MessageText.Create("V050.Rules.InvalidDeclarativeFamily", family?.FamilyId ?? "<null>"),
                    text => new InvalidDataException(text));
            }

            if (family.ResidentDirectoryTemplates is null || family.UpdaterDirectoryTemplates is null ||
                family.BackupExtensions is null || family.WatchdogRequiredTokens is null || family.RoleMappings is null ||
                family.ResidentDirectoryTemplates.Count > 32 || family.UpdaterDirectoryTemplates.Count > 32 ||
                family.BackupExtensions.Count > 32 || family.WatchdogRequiredTokens.Count > 64 ||
                family.RoleMappings.Count > 256)
            {
                throw MessageExceptions.Create(
                    MessageText.Create("V050.Rules.InvalidDeclarativeFamily", family.FamilyId),
                    text => new InvalidDataException(text));
            }

            if (family.ResidentDirectoryTemplates.Count == 0 &&
                family.UpdaterDirectoryTemplates.Count == 0 &&
                family.RoleMappings.Count == 0)
            {
                throw MessageExceptions.Create(
                    MessageText.Create("V050.Rules.InvalidDeclarativeFamily", family.FamilyId),
                    text => new InvalidDataException(text));
            }

            HashSet<string> residentSet = new(StringComparer.OrdinalIgnoreCase);
            foreach (string template in family.ResidentDirectoryTemplates)
            {
                if (!IsValidSafeDirectoryTemplate(template) || !residentSet.Add(template))
                {
                    throw MessageExceptions.Create(
                        MessageText.Create("V050.Rules.UnsafeFamilyPathTemplate", family.FamilyId, template ?? "<null>"),
                        text => new InvalidDataException(text));
                }
            }

            HashSet<string> updaterSet = new(StringComparer.OrdinalIgnoreCase);
            foreach (string template in family.UpdaterDirectoryTemplates)
            {
                if (!IsValidSafeDirectoryTemplate(template) || !updaterSet.Add(template))
                {
                    throw MessageExceptions.Create(
                        MessageText.Create("V050.Rules.UnsafeFamilyPathTemplate", family.FamilyId, template ?? "<null>"),
                        text => new InvalidDataException(text));
                }
            }

            HashSet<string> backupSet = new(StringComparer.OrdinalIgnoreCase);
            foreach (string extension in family.BackupExtensions)
            {
                if (!IsValidBackupExtension(extension) || !backupSet.Add(extension))
                {
                    throw MessageExceptions.Create(
                        MessageText.Create("V050.Rules.InvalidDeclarativeFamily", family.FamilyId),
                        text => new InvalidDataException(text));
                }
            }

            ValidateTextList(family.WatchdogRequiredTokens, $"{family.FamilyId}.{nameof(family.WatchdogRequiredTokens)}", 256);

            HashSet<string> mappedRuleIds = new(StringComparer.OrdinalIgnoreCase);
            foreach ((string ruleId, string role) in family.RoleMappings)
            {
                if (!ValidText(ruleId, 128) || ruleId.Any(char.IsControl) || !mappedRuleIds.Add(ruleId) ||
                    SteamAlertInstallation.NormalizeRole(role) is null)
                {
                    throw MessageExceptions.Create(
                        MessageText.Create("V050.Rules.InvalidDeclarativeFamily", family.FamilyId),
                        text => new InvalidDataException(text));
                }
            }
        }
    }

    private static void RequireCollection<T>(ICollection<T>? collection, string name)
    {
        if (collection is null || collection.Count > 100_000)
            throw MessageExceptions.Create(MessageText.Create("Backend.Core.RuleLoader.RequireCollection.01", (name)), sourceText => new InvalidDataException(sourceText));
    }

    private static void ValidateTextList(IEnumerable<string> values, string name, int maximumLength)
    {
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (string value in values)
            if (!ValidText(value, maximumLength) || value.Any(char.IsControl) || !seen.Add(value))
                throw MessageExceptions.Create(MessageText.Create("Backend.Core.RuleLoader.ValidateTextList.01", (name)), sourceText => new InvalidDataException(sourceText));
    }

    private static void ValidateExtensions(IEnumerable<string> values, string name)
    {
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (string value in values)
            if (!ValidText(value, 32) || value[0] != '.' ||
                value.Skip(1).Any(character => !char.IsAsciiLetterOrDigit(character)) || !seen.Add(value))
                throw MessageExceptions.Create(MessageText.Create("Backend.Core.RuleLoader.ValidateExtensions.01", (name)), sourceText => new InvalidDataException(sourceText));
    }

    private static bool ValidText(string? value, int maximumLength) =>
        !string.IsNullOrWhiteSpace(value) && value.Length <= maximumLength;
}
