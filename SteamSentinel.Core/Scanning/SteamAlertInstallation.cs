using SteamSentinel.Core.Models;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.Core.Scanning;

public static class SteamAlertInstallation
{
    public const string LoaderRule = "STEAMALERT-MOD-LOADER";
    public const string ResidentRule = "STEAMALERT-RESIDENT";
    public const string UpdatedResidentRule = "STEAMALERT-RESIDENT-20261117";
    public const string DeskMateResidentRule = "STEAMALERT-RESIDENT-20261201";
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

    internal static string? FamilyRole(string ruleId) => ruleId switch
    {
        LoaderRule or RimWorldLoaderRule => LoaderRule,
        ResidentRule or UpdatedResidentRule or DeskMateResidentRule or ApplicationFrameHostRule or LnkSetupRule or IfeoSetupRule or IfeoLoaderRule or SteamAlertEmbeddedEvidence.RuleId => ResidentRule,
        SteamAlertWatchdog.WatchdogRole or "STEAMALERT-WATCHDOG-NOBOM" or DeskMateWatchdogRule or DeskMateWatchdogNoBomRule or DeskMateWatchdog20261213Rule or DeskMateWatchdog20261213NoBomRule => SteamAlertWatchdog.WatchdogRole,
        SteamAlertWatchdog.UpdaterRole or "STEAMALERT-UPDATER-NOBOM" => SteamAlertWatchdog.UpdaterRole,
        SteamAlertWatchdog.LauncherRole or "STEAMALERT-LAUNCHER-NOBOM" => SteamAlertWatchdog.LauncherRole,
        _ => null
    };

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
    internal static bool IsFamilyFile(Finding finding, IReadOnlyDictionary<string, HashRule> known)
    {
        bool knownFamily = FamilyRole(finding.RuleId) is not null && finding.Sha256 is { } knownHash &&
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
        string? cachesDirectory = null) =>
        findings.Where(f => IsFamilyFile(f, known) && IsInstalled(f.RuleId, f.Target, layout, residentDirectory, updaterDirectory, deskMateDirectory, cachesDirectory));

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

    internal static string? InstalledSeedRole(Finding finding, IReadOnlyDictionary<string, HashRule> known)
    {
        if (IsFamilyFile(finding, known)) return FamilyRole(finding.RuleId);
        if (finding.Category is not (FindingCategory.Persistence or FindingCategory.Process) ||
            !RemediationEvidencePolicy.CanRemediate(finding)) return null;
        bool directProcess = finding.Category == FindingCategory.Process && FamilyRole(finding.RuleId) is not null &&
            finding.ProcessId is not null && finding.RelatedFilePath is null;
        string? hash = directProcess ? finding.Sha256 : finding.RelatedFileSha256;
        string? path = directProcess ? finding.Target : finding.RelatedFilePath;
        if (finding.ReasonCode == SteamAlertEmbeddedEvidence.ReasonCode && path is not null && Validation.IsHexSha256(hash) &&
            ContentDiscovery.IsLocalSafePath(path)) return ResidentRule;
        return path is not null && hash is not null && known.TryGetValue(hash, out HashRule? rule) &&
            rule.Malware && ContentDiscovery.IsLocalSafePath(path) ? FamilyRole(rule.Id) : null;
    }

    /// <summary>
    /// 判定文件是否位于本家族安装范围。内嵌核心宿主（STEAMALERT-EMBEDDED-CORE-HOST）额外覆盖驻留目录顶层
    /// .exe.bak/.exe.old/.new.exe 回滚副本与更新器 cache\new.exe；该判定仅界定范围，绝不替代逐字节内嵌证据。
    /// </summary>
    public static bool IsInstalled(string ruleId, string path, SteamLayout layout, string residentDirectory,
        string? updaterDirectory = null, string? deskMateDirectory = null, string? cachesDirectory = null) => ruleId == SteamAlertEmbeddedEvidence.RuleId
        ? IsInstalledResidentPayloadPath(path, residentDirectory, ResolveDeskMateDirectory(residentDirectory, updaterDirectory, deskMateDirectory), updaterDirectory) ||
          IsResurrectionCachePath(path, residentDirectory, updaterDirectory, cachesDirectory)
        : FamilyRole(ruleId) switch
        {
            ResidentRule => IsInstalledResidentPath(path, residentDirectory, ResolveDeskMateDirectory(residentDirectory, updaterDirectory, deskMateDirectory)) ||
                IsResurrectionCachePath(path, residentDirectory, updaterDirectory, cachesDirectory) ||
                ProbePaths(ResidentRule, layout, residentDirectory, updaterDirectory, deskMateDirectory).Any(probe => RelatedArtifactRelations.SamePath(path, probe)),
            SteamAlertWatchdog.WatchdogRole or SteamAlertWatchdog.UpdaterRole or SteamAlertWatchdog.LauncherRole =>
                ContentDiscovery.IsLocalSafePath(path) && Path.GetExtension(path).Equals(".ps1", StringComparison.OrdinalIgnoreCase) &&
                UpdaterDirectories(residentDirectory, updaterDirectory, deskMateDirectory).Any(directory =>
                    RelatedArtifactRelations.SamePath(Path.GetDirectoryName(Path.GetFullPath(path))!, directory)),
            LoaderRule => layout.ContentRoots.Any(root => root.Kind == "mod" && ContentDiscovery.IsWithin(path, root.Path)) ||
                ContentDiscovery.IsWorkshopContentPath(path) && layout.WorkshopRoots.Any(root => ContentDiscovery.IsWithin(path, root)),
            _ => false
        };

    public static bool IsInstalledResidentPath(string path, string residentDirectory, string? deskMateDirectory = null)
    {
        if (!ContentDiscovery.IsLocalSafePath(path) ||
            !Path.GetExtension(path).Equals(".exe", StringComparison.OrdinalIgnoreCase)) return false;
        string? parent = Path.GetDirectoryName(Path.GetFullPath(path));
        if (string.IsNullOrEmpty(parent)) return false;
        if (string.Equals(parent, Path.GetFullPath(residentDirectory), StringComparison.OrdinalIgnoreCase)) return true;
        string? deskMate = ResolveDeskMateDirectory(residentDirectory, null, deskMateDirectory);
        return deskMate is not null && string.Equals(parent, Path.GetFullPath(deskMate), StringComparison.OrdinalIgnoreCase);
    }

    private static readonly string[] ResidentPayloadSuffixes = [".exe", ".exe.bak", ".exe.old", ".new.exe"];

    /// <summary>
    /// 判定路径是否为驻留目录（SteamAlertDemo/DeskMateHost）顶层的宿主载荷或其更新/回滚副本
    /// （*.exe、*.exe.bak、*.exe.old、*.new.exe），或任一更新器目录下的 cache\new.exe。
    /// 仅用于筛选需独立内嵌证据复核的候选；Run 键与进程绑定仍须使用仅限 .exe 的 <see cref="IsInstalledResidentPath"/>。
    /// </summary>
    /// <param name="updaterDirectory">可选更新器目录；为空时使用生产 ProgramData\SteamAlertUpdater。</param>
    public static bool IsInstalledResidentPayloadPath(string path, string residentDirectory, string? deskMateDirectory = null,
        string? updaterDirectory = null)
    {
        if (!ContentDiscovery.IsLocalSafePath(path)) return false;
        string full = Path.GetFullPath(path);
        string? parent = Path.GetDirectoryName(full);
        if (string.IsNullOrEmpty(parent)) return false;
        string name = Path.GetFileName(full);
        if (ResidentPayloadSuffixes.Any(suffix => name.Length > suffix.Length && name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)))
        {
            string? deskMate = ResolveDeskMateDirectory(residentDirectory, null, deskMateDirectory);
            if (SameDirectory(parent, residentDirectory) || deskMate is not null && SameDirectory(parent, deskMate)) return true;
        }
        return UpdaterDirectories(residentDirectory, updaterDirectory, deskMateDirectory).Any(directory =>
            RelatedArtifactRelations.SamePath(full, Path.Combine(directory, "cache", "new.exe")));
    }

    /// <summary>非递归枚举驻留目录顶层可能为重编译内嵌核心宿主或其回滚副本的候选文件（跳过目录与重解析点，最多 32 个）；仅作内容复核输入。</summary>
    internal static IReadOnlyList<string> DiscoverResidentPayloadPaths(string residentDirectory, string? updaterDirectory = null,
        string? deskMateDirectory = null)
    {
        const int maximum = 32;
        List<string> results = [];
        foreach (string directory in ResidentDirectories(residentDirectory, updaterDirectory, deskMateDirectory))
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
                            !IsInstalledResidentPayloadPath(entry, residentDirectory, deskMateDirectory, updaterDirectory)) continue;
                        results.Add(Path.GetFullPath(entry));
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
