using SteamSentinel.Core.Models;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Rules;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.Core.Scanning;

public static class SteamAlertInstallation
{
    public const string LoaderRule = "STEAMALERT-MOD-LOADER";
    public const string ResidentRule = "STEAMALERT-RESIDENT";
    public const string UpdatedResidentRule = "STEAMALERT-RESIDENT-20261117";
    public const string DeskMateResidentRule = "STEAMALERT-RESIDENT-20261201";
    public const string DeskMateResident20261213Rule = "STEAMALERT-RESIDENT-20261213";
    public const string DeskMateWatchdogRule = "STEAMALERT-WATCHDOG-20261201";
    public const string DeskMateWatchdogNoBomRule = "STEAMALERT-WATCHDOG-20261201-NOBOM";
    public const string DeskMateWatchdog20261213Rule = "STEAMALERT-WATCHDOG-20261213";
    public const string DeskMateWatchdog20261213NoBomRule = "STEAMALERT-WATCHDOG-20261213-NOBOM";
    public const string LnkSetupRule = "STEAMALERT-LNKSETUP-20261201";
    public const string IfeoSetupRule = "STEAMALERT-IFEO-SETUP-20261201";
    public const string IfeoLoaderRule = "STEAMALERT-IFEO-LOADER-20261201";
    public const string RimWorldLoaderRule = "STEAMALERT-MOD-LOADER-20261203";
    public const string ApplicationFrameHostRule = "STEAMALERT-RESIDENT-20261203";
    public static string ResidentDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SteamAlertDemo");
    public static string DeskMateDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DeskMateHost");
    public static string CachesDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "Windows", "Caches");
    public static string UpdaterDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SteamAlertUpdater");

    internal static readonly string[] FamilyRoles = [LoaderRule, ResidentRule,
        SteamAlertWatchdog.WatchdogRole, SteamAlertWatchdog.UpdaterRole, SteamAlertWatchdog.LauncherRole];

    /// <summary>将声明式或内置家族角色名称规范化为内置常量角色标识；未知角色返回 null。</summary>
    public static string? NormalizeRole(string? role)
    {
        if (string.IsNullOrWhiteSpace(role)) return null;
        return role.Trim().ToUpperInvariant() switch
        {
            "LOADER" or "MODLOADER" or "MOD-LOADER" or LoaderRule => LoaderRule,
            "RESIDENT" or "PAYLOAD" or ResidentRule => ResidentRule,
            "WATCHDOG" or SteamAlertWatchdog.WatchdogRole => SteamAlertWatchdog.WatchdogRole,
            "UPDATER" or SteamAlertWatchdog.UpdaterRole => SteamAlertWatchdog.UpdaterRole,
            "LAUNCHER" or SteamAlertWatchdog.LauncherRole => SteamAlertWatchdog.LauncherRole,
            _ => null
        };
    }

    internal static string? FamilyRole(string ruleId) => ruleId switch
    {
        LoaderRule or RimWorldLoaderRule => LoaderRule,
        ResidentRule or UpdatedResidentRule or DeskMateResidentRule or DeskMateResident20261213Rule or ApplicationFrameHostRule or LnkSetupRule or IfeoSetupRule or IfeoLoaderRule or SteamAlertEmbeddedEvidence.RuleId => ResidentRule,
        SteamAlertWatchdog.WatchdogRole or "STEAMALERT-WATCHDOG-NOBOM" or DeskMateWatchdogRule or DeskMateWatchdogNoBomRule or DeskMateWatchdog20261213Rule or DeskMateWatchdog20261213NoBomRule => SteamAlertWatchdog.WatchdogRole,
        SteamAlertWatchdog.UpdaterRole or "STEAMALERT-UPDATER-NOBOM" => SteamAlertWatchdog.UpdaterRole,
        SteamAlertWatchdog.LauncherRole or "STEAMALERT-LAUNCHER-NOBOM" => SteamAlertWatchdog.LauncherRole,
        _ => null
    };

    /// <summary>结合内置角色表与 Schema v2 声明式家族 RoleMappings 查找规则对应的家族角色。</summary>
    internal static string? FamilyRole(string? ruleId, RuleSet? rules)
    {
        if (string.IsNullOrWhiteSpace(ruleId)) return null;
        if (FamilyRole(ruleId) is { } builtIn) return builtIn;
        if (rules?.Families is null || rules.Families.Count == 0) return null;
        foreach (DeclarativeFamilyDefinition family in rules.Families)
        {
            if (family?.RoleMappings is null) continue;
            foreach ((string mappedRuleId, string mappedRole) in family.RoleMappings)
            {
                if (mappedRuleId.Equals(ruleId, StringComparison.OrdinalIgnoreCase))
                    return NormalizeRole(mappedRole);
            }
        }
        return null;
    }

    /// <summary>根据内置家族哈希与规则集声明式角色映射判定文件哈希所属家族角色。</summary>
    public static string? RoleForHash(string? hash, RuleSet? rules)
    {
        if (SteamAlertWatchdog.RoleForHash(hash) is { } builtIn) return builtIn;
        if (rules is null || string.IsNullOrWhiteSpace(hash) || !Validation.IsHexSha256(hash)) return null;
        foreach (HashRule rule in rules.KnownHashes)
        {
            if (rule.Malware && rule.Sha256.Equals(hash, StringComparison.OrdinalIgnoreCase))
                return FamilyRole(rule.Id, rules);
        }
        return null;
    }

    public static bool IsScriptHash(string? hash, RuleSet? rules) =>
        RoleForHash(hash, rules) is SteamAlertWatchdog.WatchdogRole or SteamAlertWatchdog.UpdaterRole or SteamAlertWatchdog.LauncherRole;

    public static bool IsFamilyHash(string? hash, RuleSet? rules) =>
        RoleForHash(hash, rules) is not null;

    private static bool TryResolveSafeTemplatePath(string? template, IReadOnlyDictionary<string, string>? folderOverrides,
        bool rejectReparsePoints, out string expandedPath)
    {
        expandedPath = string.Empty;
        if (!RuleLoader.IsValidSafeDirectoryTemplate(template)) return false;

        string rootToken;
        Environment.SpecialFolder specialFolder;
        if (template!.StartsWith(@"%LOCALAPPDATA%\", StringComparison.OrdinalIgnoreCase))
        {
            rootToken = "%LOCALAPPDATA%";
            specialFolder = Environment.SpecialFolder.LocalApplicationData;
        }
        else if (template.StartsWith(@"%APPDATA%\", StringComparison.OrdinalIgnoreCase))
        {
            rootToken = "%APPDATA%";
            specialFolder = Environment.SpecialFolder.ApplicationData;
        }
        else if (template.StartsWith(@"%PROGRAMDATA%\", StringComparison.OrdinalIgnoreCase))
        {
            rootToken = "%PROGRAMDATA%";
            specialFolder = Environment.SpecialFolder.CommonApplicationData;
        }
        else
        {
            return false;
        }

        string? baseRoot = ResolveTemplateRoot(rootToken, specialFolder, folderOverrides);
        if (string.IsNullOrWhiteSpace(baseRoot) || !Path.IsPathFullyQualified(baseRoot))
            return false;

        string relative = template[(rootToken.Length + 1)..];
        try
        {
            string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.Combine(baseRoot, relative)));
            if (rejectReparsePoints && (!ContentDiscovery.IsLocalSafePath(full) || Validation.ContainsReparsePoint(full)))
                return false;
            expandedPath = full;
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    /// <summary>将已校验的声明式目录模板展开为绝对安全路径；遇非法模板、非本地驱动器或重解析点时严格拒绝。</summary>
    internal static bool TryExpandSafeDirectoryTemplate(string? template,
        IReadOnlyDictionary<string, string>? folderOverrides, out string expandedPath) =>
        TryResolveSafeTemplatePath(template, folderOverrides, rejectReparsePoints: true, out expandedPath);

    /// <summary>供 Broker 闭合检查解析声明式目录候选，保留潜在重解析点路径以便由闭合枚举严格失败关闭。</summary>
    public static IReadOnlyList<string> DeclarativeClosureDirectories(RuleSet? rules, bool updater,
        string residentDirectory, string? updaterDirectory = null, IReadOnlyDictionary<string, string>? folderOverrides = null)
    {
        if (rules?.Families is null || rules.Families.Count == 0 ||
            !ShouldExpandHostDeclarativePaths(residentDirectory, updaterDirectory, folderOverrides))
            return [];

        List<string> results = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (DeclarativeFamilyDefinition family in rules.Families)
        {
            if (family is null) continue;
            if (updater && family.UpdaterDirectoryTemplates is not null)
            {
                foreach (string template in family.UpdaterDirectoryTemplates)
                {
                    if (TryResolveSafeTemplatePath(template, folderOverrides, rejectReparsePoints: false, out string expanded) &&
                        seen.Add(expanded))
                        results.Add(expanded);
                }
            }
            if (family.ResidentDirectoryTemplates is not null)
            {
                foreach (string template in family.ResidentDirectoryTemplates)
                {
                    if (!TryResolveSafeTemplatePath(template, folderOverrides, rejectReparsePoints: false, out string expandedResident))
                        continue;
                    string candidate = updater ? Path.Combine(expandedResident, "Updater") : expandedResident;
                    if (seen.Add(candidate)) results.Add(candidate);
                }
            }
        }
        return results;
    }

    private static string? ResolveTemplateRoot(string rootToken, Environment.SpecialFolder specialFolder,
        IReadOnlyDictionary<string, string>? folderOverrides)
    {
        if (folderOverrides is not null)
        {
            string bareName = rootToken.Trim('%');
            foreach ((string key, string value) in folderOverrides)
            {
                if (key.Equals(rootToken, StringComparison.OrdinalIgnoreCase) ||
                    key.Equals(bareName, StringComparison.OrdinalIgnoreCase))
                    return value;
            }
            return null;
        }
        return Environment.GetFolderPath(specialFolder);
    }

    // 仅在显式提供测试目录映射或处于生产默认驻留/更新根目录时展开声明式宿主机目录，确保隔离测试不受宿主机污染。
    private static bool ShouldExpandHostDeclarativePaths(string residentDirectory, string? updaterDirectory,
        IReadOnlyDictionary<string, string>? folderOverrides) =>
        folderOverrides is not null ||
        ((updaterDirectory is null || RelatedArtifactRelations.SamePath(updaterDirectory, UpdaterDirectory)) &&
         RelatedArtifactRelations.SamePath(residentDirectory, ResidentDirectory));

    /// <summary>收集声明式家族展开后的驻留目录（仅限通过安全边界与重解析点校验的目录）。</summary>
    internal static IReadOnlyList<string> DeclarativeResidentDirectories(RuleSet? rules, string residentDirectory,
        string? updaterDirectory = null, IReadOnlyDictionary<string, string>? folderOverrides = null)
    {
        if (rules?.Families is null || rules.Families.Count == 0 ||
            !ShouldExpandHostDeclarativePaths(residentDirectory, updaterDirectory, folderOverrides))
            return [];

        List<string> results = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (DeclarativeFamilyDefinition family in rules.Families)
        {
            if (family?.ResidentDirectoryTemplates is null) continue;
            foreach (string template in family.ResidentDirectoryTemplates)
            {
                if (TryExpandSafeDirectoryTemplate(template, folderOverrides, out string expanded) && seen.Add(expanded))
                    results.Add(expanded);
            }
        }
        return results;
    }

    /// <summary>收集声明式家族展开后的更新器目录及其驻留 Updater 子目录。</summary>
    internal static IReadOnlyList<string> DeclarativeUpdaterDirectories(RuleSet? rules, string residentDirectory,
        string? updaterDirectory = null, IReadOnlyDictionary<string, string>? folderOverrides = null)
    {
        if (rules?.Families is null || rules.Families.Count == 0 ||
            !ShouldExpandHostDeclarativePaths(residentDirectory, updaterDirectory, folderOverrides))
            return [];

        List<string> results = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (DeclarativeFamilyDefinition family in rules.Families)
        {
            if (family?.UpdaterDirectoryTemplates is not null)
            {
                foreach (string template in family.UpdaterDirectoryTemplates)
                {
                    if (TryExpandSafeDirectoryTemplate(template, folderOverrides, out string expanded) && seen.Add(expanded))
                        results.Add(expanded);
                }
            }
            if (family?.ResidentDirectoryTemplates is not null)
            {
                foreach (string template in family.ResidentDirectoryTemplates)
                {
                    if (TryExpandSafeDirectoryTemplate(template, folderOverrides, out string expandedResident))
                    {
                        string nestedUpdater = Path.Combine(expandedResident, "Updater");
                        if (ContentDiscovery.IsLocalSafePath(nestedUpdater) && !Validation.ContainsReparsePoint(nestedUpdater) && seen.Add(nestedUpdater))
                            results.Add(nestedUpdater);
                    }
                }
            }
        }
        return results;
    }

    /// <summary>收集声明式家族定义的合法备份文件后缀。</summary>
    internal static IReadOnlyList<string> DeclarativeBackupExtensions(RuleSet? rules)
    {
        if (rules?.Families is null || rules.Families.Count == 0) return [];
        List<string> extensions = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (DeclarativeFamilyDefinition family in rules.Families)
        {
            if (family?.BackupExtensions is null) continue;
            foreach (string ext in family.BackupExtensions)
            {
                if (RuleLoader.IsValidBackupExtension(ext) && seen.Add(ext))
                    extensions.Add(ext);
            }
        }
        return extensions;
    }

    /// <summary>判定脚本正文是否满足任一声明式家族定义的全部守护关键特征词元。</summary>
    public static bool MatchesWatchdogTokens(string? content, RuleSet? rules)
    {
        if (string.IsNullOrEmpty(content) || rules?.Families is null || rules.Families.Count == 0) return false;
        foreach (DeclarativeFamilyDefinition family in rules.Families)
        {
            if (family?.WatchdogRequiredTokens is null || family.WatchdogRequiredTokens.Count == 0) continue;
            if (family.WatchdogRequiredTokens.All(token => !string.IsNullOrEmpty(token) &&
                content.Contains(token, StringComparison.OrdinalIgnoreCase)))
                return true;
        }
        return false;
    }

    /// <summary>解析是否应纳入 DeskMateHost 目录：仅在显式提供或处于生产默认驻留目录时返回，确保隔离测试不受宿主机影响。</summary>
    internal static string? ResolveDeskMateDirectory(string residentDirectory, string? updaterDirectory = null, string? deskMateDirectory = null)
    {
        if (!string.IsNullOrWhiteSpace(deskMateDirectory)) return deskMateDirectory;
        return updaterDirectory is null && RelatedArtifactRelations.SamePath(residentDirectory, ResidentDirectory)
            ? DeskMateDirectory : null;
    }

    /// <summary>解析是否应纳入 Windows\Caches 复活缓存目录：仅在显式提供或处于生产默认驻留目录时返回，确保隔离测试不受宿主机影响。</summary>
    internal static string? ResolveCachesDirectory(string residentDirectory, string? updaterDirectory = null, string? cachesDirectory = null)
    {
        if (!string.IsNullOrWhiteSpace(cachesDirectory)) return cachesDirectory;
        return updaterDirectory is null && RelatedArtifactRelations.SamePath(residentDirectory, ResidentDirectory)
            ? CachesDirectory : null;
    }

    /// <summary>非递归枚举 Windows\Caches 顶层 cs_* 复活缓存文件（跳过目录、重解析点与 .part，最多返回 16 个）。</summary>
    internal static IReadOnlyList<string> DiscoverResurrectionCachePaths(string residentDirectory,
        string? updaterDirectory = null, string? cachesDirectory = null)
    {
        string? caches = ResolveCachesDirectory(residentDirectory, updaterDirectory, cachesDirectory);
        return string.IsNullOrWhiteSpace(caches) ? [] : RelatedArtifactScanner.DiscoverResurrectionCacheCandidates(caches);
    }

    /// <summary>校验路径是否位于已解析的 Windows\Caches 目录顶层且文件名以 cs_ 开头（允许无扩展名）。</summary>
    public static bool IsResurrectionCachePath(string path, string residentDirectory,
        string? updaterDirectory = null, string? cachesDirectory = null)
    {
        if (!ContentDiscovery.IsLocalSafePath(path)) return false;
        string? caches = ResolveCachesDirectory(residentDirectory, updaterDirectory, cachesDirectory);
        if (string.IsNullOrWhiteSpace(caches) || !ContentDiscovery.IsLocalSafePath(caches)) return false;
        string full = Path.GetFullPath(path);
        if (!Path.GetFileName(full).StartsWith("cs_", StringComparison.OrdinalIgnoreCase)) return false;
        string? parent = Path.GetDirectoryName(full);
        return !string.IsNullOrEmpty(parent) &&
            RelatedArtifactRelations.SamePath(parent, Path.TrimEndingDirectorySeparator(Path.GetFullPath(caches)));
    }

    public static IEnumerable<string> ResidentDirectories(string residentDirectory, string? updaterDirectory = null, string? deskMateDirectory = null)
    {
        yield return residentDirectory;
        if (ResolveDeskMateDirectory(residentDirectory, updaterDirectory, deskMateDirectory) is { } deskMate &&
            !RelatedArtifactRelations.SamePath(deskMate, residentDirectory))
            yield return deskMate;
    }

    public static IEnumerable<string> UpdaterDirectories(string residentDirectory, string? updaterDirectory = null, string? deskMateDirectory = null)
    {
        yield return updaterDirectory ?? UpdaterDirectory;
        yield return Path.Combine(residentDirectory, "Updater");
        if (ResolveDeskMateDirectory(residentDirectory, updaterDirectory, deskMateDirectory) is { } deskMate &&
            !RelatedArtifactRelations.SamePath(deskMate, residentDirectory))
            yield return deskMate;
    }

    // Match a physical file, never the identity of a member inside an archive.
    internal static bool IsFamilyFile(Finding finding, IReadOnlyDictionary<string, HashRule> known, RuleSet? rules = null)
    {
        bool knownFamily = FamilyRole(finding.RuleId, rules) is not null && finding.Sha256 is { } knownHash &&
            known.TryGetValue(knownHash, out HashRule? rule) && rule.Malware && rule.Id == finding.RuleId;
        bool embedded = finding.RuleId == SteamAlertEmbeddedEvidence.RuleId && finding.ReasonCode == SteamAlertEmbeddedEvidence.ReasonCode &&
            Validation.IsHexSha256(finding.Sha256);
        return (knownFamily || embedded) &&
            finding.Category == FindingCategory.File && finding.RelatedFilePath is null &&
            finding.Sha256 is { } hash && finding.CanRemediate &&
            (finding.TargetSha256 is null || hash.Equals(finding.TargetSha256, StringComparison.OrdinalIgnoreCase)) &&
            (finding.ContentPath is null || RelatedArtifactRelations.SamePath(finding.Target, finding.ContentPath)) &&
            ContentDiscovery.IsLocalSafePath(finding.Target) && File.Exists(finding.Target);
    }

    internal static IEnumerable<Finding> InstalledPeers(IEnumerable<Finding> findings, IReadOnlyDictionary<string, HashRule> known,
        SteamLayout layout, string residentDirectory, string? updaterDirectory = null, string? deskMateDirectory = null,
        string? cachesDirectory = null, RuleSet? rules = null, IReadOnlyDictionary<string, string>? folderOverrides = null) =>
        findings.Where(f => IsFamilyFile(f, known, rules) && IsInstalled(f.RuleId, f.Target, layout, residentDirectory, updaterDirectory, deskMateDirectory, cachesDirectory, rules, folderOverrides));

    // The system-only phase may finish before Workshop scanning. These paths are probes:
    // only a verified family component identity can add an action to the preview.
    public static IEnumerable<string> ProbePaths(string targetRole, SteamLayout layout, string residentDirectory,
        string? updaterDirectory = null, string? deskMateDirectory = null)
    {
        if (targetRole == ResidentRule)
        {
            yield return Path.Combine(residentDirectory, "Application Frame Host.exe");
            yield return Path.Combine(residentDirectory, "361.exe");
            yield return Path.Combine(residentDirectory, "Application Frame Host.new.exe");
            yield return Path.Combine(residentDirectory, "Application Frame Host.exe.old");
            yield return Path.Combine(residentDirectory, "Application Frame Host.exe.bak");
            yield return Path.Combine(residentDirectory, "SteamAlertResident.exe");
            yield return Path.Combine(residentDirectory, "DeskMateResident.exe");
            yield return Path.Combine(residentDirectory, "DeskMate.exe");
            yield return Path.Combine(residentDirectory, "SteamIfeoLoader.exe");
            yield return Path.Combine(residentDirectory, "SA_Setup.exe");
            yield return Path.Combine(residentDirectory, "LnkSetup.exe");
            if (ResolveDeskMateDirectory(residentDirectory, updaterDirectory, deskMateDirectory) is { } deskMate &&
                !RelatedArtifactRelations.SamePath(deskMate, residentDirectory))
            {
                yield return Path.Combine(deskMate, "DeskMateResident.exe");
                yield return Path.Combine(deskMate, "DeskMateResident.new.exe");
                yield return Path.Combine(deskMate, "DeskMateResident.exe.old");
                yield return Path.Combine(deskMate, "DeskMateResident.exe.bak");
                yield return Path.Combine(deskMate, "DeskMate.exe");
                yield return Path.Combine(deskMate, "DeskMate.new.exe");
                yield return Path.Combine(deskMate, "DeskMate.exe.old");
                yield return Path.Combine(deskMate, "DeskMate.exe.bak");
                yield return Path.Combine(deskMate, "SteamIfeoLoader.exe");
                yield return Path.Combine(deskMate, "SA_Setup.exe");
                yield return Path.Combine(deskMate, "LnkSetup.exe");
            }
            foreach (string directory in UpdaterDirectories(residentDirectory, updaterDirectory, deskMateDirectory))
                yield return Path.Combine(directory, "cache", "new.exe");
        }
        else if (targetRole == LoaderRule)
        {
            var roots = layout.WorkshopRoots.Concat(layout.ContentRoots.Where(root => root.Kind == "mod").Select(root => root.Path));
            foreach (string root in roots.Distinct(StringComparer.OrdinalIgnoreCase).Take(256))
            {
                yield return Path.Combine(root, "3835179592", "PWLoader.dll");
                yield return Path.Combine(root, "3835252991", "PWLoader.dll");
                yield return Path.Combine(root, "3849926760", "Assemblies", "DuskHaven.dll");
            }
        }
        else
        {
            string[] names = targetRole switch
            {
                SteamAlertWatchdog.WatchdogRole => ["sa_watch.ps1", "watchdog.ps1"],
                SteamAlertWatchdog.UpdaterRole => ["sa_updater.ps1", "update.ps1"],
                SteamAlertWatchdog.LauncherRole => ["sa_launch.ps1"],
                _ => []
            };
            foreach (string directory in UpdaterDirectories(residentDirectory, updaterDirectory, deskMateDirectory))
                foreach (string name in names) yield return Path.Combine(directory, name);
        }
    }

    internal static string? InstalledSeedRole(Finding finding, IReadOnlyDictionary<string, HashRule> known, RuleSet? rules = null)
    {
        if (IsFamilyFile(finding, known, rules)) return FamilyRole(finding.RuleId, rules);
        if (finding.Category is not (FindingCategory.Persistence or FindingCategory.Process) ||
            !RemediationEvidencePolicy.CanRemediate(finding)) return null;
        bool directProcess = finding.Category == FindingCategory.Process && FamilyRole(finding.RuleId, rules) is not null &&
            finding.ProcessId is not null && finding.RelatedFilePath is null;
        string? hash = directProcess ? finding.Sha256 : finding.RelatedFileSha256;
        string? path = directProcess ? finding.Target : finding.RelatedFilePath;
        if (finding.ReasonCode == SteamAlertEmbeddedEvidence.ReasonCode && path is not null && Validation.IsHexSha256(hash) &&
            ContentDiscovery.IsLocalSafePath(path)) return ResidentRule;
        return path is not null && hash is not null && known.TryGetValue(hash, out HashRule? rule) &&
            rule.Malware && ContentDiscovery.IsLocalSafePath(path) ? FamilyRole(rule.Id, rules) : null;
    }

    /// <summary>
    /// 判定文件是否位于本家族安装范围。内嵌核心宿主（STEAMALERT-EMBEDDED-CORE-HOST）额外覆盖驻留目录顶层
    /// .exe.bak/.exe.old/.new.exe 回滚副本与更新器 cache\new.exe；该判定仅界定范围，绝不替代逐字节内嵌证据。
    /// </summary>
    public static bool IsInstalled(string ruleId, string path, SteamLayout layout, string residentDirectory,
        string? updaterDirectory = null, string? deskMateDirectory = null, string? cachesDirectory = null) =>
        IsInstalled(ruleId, path, layout, residentDirectory, updaterDirectory, deskMateDirectory, cachesDirectory, rules: null, folderOverrides: null);

    /// <summary>判定文件是否位于内置或 Schema v2 声明式家族安装范围内。</summary>
    public static bool IsInstalled(string ruleId, string path, SteamLayout layout, string residentDirectory,
        string? updaterDirectory, string? deskMateDirectory, string? cachesDirectory,
        RuleSet? rules, IReadOnlyDictionary<string, string>? folderOverrides = null) => ruleId == SteamAlertEmbeddedEvidence.RuleId
        ? IsInstalledResidentPayloadPath(path, residentDirectory, ResolveDeskMateDirectory(residentDirectory, updaterDirectory, deskMateDirectory), updaterDirectory, rules, folderOverrides) ||
          IsResurrectionCachePath(path, residentDirectory, updaterDirectory, cachesDirectory)
        : FamilyRole(ruleId, rules) switch
        {
            ResidentRule => IsInstalledResidentPayloadPath(path, residentDirectory, ResolveDeskMateDirectory(residentDirectory, updaterDirectory, deskMateDirectory), updaterDirectory, rules, folderOverrides) ||
                IsResurrectionCachePath(path, residentDirectory, updaterDirectory, cachesDirectory) ||
                ProbePaths(ResidentRule, layout, residentDirectory, updaterDirectory, deskMateDirectory).Any(probe => RelatedArtifactRelations.SamePath(path, probe)),
            SteamAlertWatchdog.WatchdogRole or SteamAlertWatchdog.UpdaterRole or SteamAlertWatchdog.LauncherRole =>
                ContentDiscovery.IsLocalSafePath(path) && Path.GetExtension(path).Equals(".ps1", StringComparison.OrdinalIgnoreCase) &&
                UpdaterDirectories(residentDirectory, updaterDirectory, deskMateDirectory)
                    .Concat(DeclarativeUpdaterDirectories(rules, residentDirectory, updaterDirectory, folderOverrides))
                    .Any(directory => RelatedArtifactRelations.SamePath(Path.GetDirectoryName(Path.GetFullPath(path))!, directory)),
            LoaderRule => layout.ContentRoots.Any(root => root.Kind == "mod" && ContentDiscovery.IsWithin(path, root.Path)) ||
                ContentDiscovery.IsWorkshopContentPath(path) && layout.WorkshopRoots.Any(root => ContentDiscovery.IsWithin(path, root)),
            _ => false
        };

    /// <summary>
    /// 判定 .exe 路径是否满足内嵌核心宿主绑定 Run/进程处置的安全路径边界；
    /// 仅作为路径与自保护范围约束，绝不替代独立字节证明。
    /// </summary>
    public static bool IsEmbeddedBoundTargetPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) ||
            !ContentDiscovery.IsLocalSafePath(path) ||
            !Validation.IsSafeExactTarget(path))
            return false;
        try
        {
            string full = Path.GetFullPath(path);
            if (!Path.GetExtension(full).Equals(".exe", StringComparison.OrdinalIgnoreCase))
                return false;
            FileScopeSafetyResult safety = FileScopeSafety.EvaluatePath(full);
            if (!safety.Allowed || safety.Sensitive)
                return false;
            return !FileScopeSafety.IsWithin(full, AppContext.BaseDirectory) &&
                   !FileScopeSafety.IsWithin(full, AppPaths.MachineStateRoot) &&
                   !FileScopeSafety.IsWithin(full, AppPaths.UserStateRoot);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    public static bool IsInstalledResidentPath(string path, string residentDirectory, string? deskMateDirectory = null) =>
        IsInstalledResidentPath(path, residentDirectory, deskMateDirectory, rules: null, folderOverrides: null);

    /// <summary>判定 .exe 路径是否位于内置或声明式家族的驻留根目录。</summary>
    public static bool IsInstalledResidentPath(string path, string residentDirectory, string? deskMateDirectory,
        RuleSet? rules, IReadOnlyDictionary<string, string>? folderOverrides = null)
    {
        if (!ContentDiscovery.IsLocalSafePath(path) ||
            !Path.GetExtension(path).Equals(".exe", StringComparison.OrdinalIgnoreCase)) return false;
        string? parent = Path.GetDirectoryName(Path.GetFullPath(path));
        if (string.IsNullOrEmpty(parent)) return false;
        if (SameDirectory(parent, residentDirectory)) return true;
        string? deskMate = ResolveDeskMateDirectory(residentDirectory, null, deskMateDirectory);
        if (deskMate is not null && SameDirectory(parent, deskMate)) return true;
        return DeclarativeResidentDirectories(rules, residentDirectory, updaterDirectory: null, folderOverrides)
            .Any(dir => SameDirectory(parent, dir));
    }

    private static readonly string[] ResidentPayloadSuffixes = [".exe", ".exe.bak", ".exe.old", ".new.exe"];

    internal static bool IsResidentPayloadName(string name, RuleSet? rules) =>
        ResidentPayloadSuffixes.Concat(DeclarativeBackupExtensions(rules))
            .Any(suffix => name.Length > suffix.Length && name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// 判定路径是否为驻留目录（SteamAlertDemo/DeskMateHost）顶层的宿主载荷或其更新/回滚副本
    /// （*.exe、*.exe.bak、*.exe.old、*.new.exe），或任一更新器目录下的 cache\new.exe。
    /// 仅用于筛选需独立内嵌证据复核的候选；Run 键与进程绑定仍须使用仅限 .exe 的 <see cref="IsInstalledResidentPath"/>。
    /// </summary>
    /// <param name="updaterDirectory">可选更新器目录；为空时使用生产 ProgramData\SteamAlertUpdater。</param>
    public static bool IsInstalledResidentPayloadPath(string path, string residentDirectory, string? deskMateDirectory = null,
        string? updaterDirectory = null) =>
        IsInstalledResidentPayloadPath(path, residentDirectory, deskMateDirectory, updaterDirectory, rules: null, folderOverrides: null);

    /// <summary>扩展判定是否命中内置或声明式家族的驻留宿主/备份副本或更新器 cache\new.exe 路径。</summary>
    public static bool IsInstalledResidentPayloadPath(string path, string residentDirectory, string? deskMateDirectory,
        string? updaterDirectory, RuleSet? rules, IReadOnlyDictionary<string, string>? folderOverrides = null)
    {
        if (!ContentDiscovery.IsLocalSafePath(path)) return false;
        string full = Path.GetFullPath(path);
        string? parent = Path.GetDirectoryName(full);
        if (string.IsNullOrEmpty(parent)) return false;
        string name = Path.GetFileName(full);
        if (IsResidentPayloadName(name, rules))
        {
            string? deskMate = ResolveDeskMateDirectory(residentDirectory, updaterDirectory, deskMateDirectory);
            if (SameDirectory(parent, residentDirectory) ||
                (deskMate is not null && SameDirectory(parent, deskMate)) ||
                DeclarativeResidentDirectories(rules, residentDirectory, updaterDirectory, folderOverrides).Any(dir => SameDirectory(parent, dir)))
                return true;
        }
        return UpdaterDirectories(residentDirectory, updaterDirectory, deskMateDirectory)
            .Concat(DeclarativeUpdaterDirectories(rules, residentDirectory, updaterDirectory, folderOverrides))
            .Any(directory => RelatedArtifactRelations.SamePath(full, Path.Combine(directory, "cache", "new.exe")));
    }

    /// <summary>非递归枚举驻留目录顶层可能为重编译内嵌核心宿主或其回滚副本的候选文件（跳过目录与重解析点，最多 32 个）；仅作内容复核输入。</summary>
    internal static IReadOnlyList<string> DiscoverResidentPayloadPaths(string residentDirectory, string? updaterDirectory = null,
        string? deskMateDirectory = null, RuleSet? rules = null, IReadOnlyDictionary<string, string>? folderOverrides = null)
    {
        const int maximum = 32;
        List<string> results = [];
        HashSet<string> seenFiles = new(StringComparer.OrdinalIgnoreCase);
        foreach (string directory in ResidentDirectories(residentDirectory, updaterDirectory, deskMateDirectory)
            .Concat(DeclarativeResidentDirectories(rules, residentDirectory, updaterDirectory, folderOverrides)))
        {
            try
            {
                if (!ContentDiscovery.IsLocalSafePath(directory) || Validation.ContainsReparsePoint(directory) || !Directory.Exists(directory)) continue;
                int visited = 0;
                foreach (string entry in Directory.EnumerateFiles(directory, "*", SearchOption.TopDirectoryOnly))
                {
                    if (++visited > 256 || results.Count >= maximum) break;
                    try
                    {
                        if ((File.GetAttributes(entry) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0 ||
                            !IsInstalledResidentPayloadPath(entry, residentDirectory, deskMateDirectory, updaterDirectory, rules, folderOverrides)) continue;
                        string fullEntry = Path.GetFullPath(entry);
                        if (seenFiles.Add(fullEntry)) results.Add(fullEntry);
                    }
                    catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { }
                }
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { }
        }
        return results;
    }

    private static bool SameDirectory(string parent, string directory) =>
        string.Equals(parent, Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory)), StringComparison.OrdinalIgnoreCase);
}
