using System.ComponentModel;
using System.Security;
using System.Security.Cryptography;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.Core.Remediation;

public sealed class ClosurePreflightEnvironment
{
    public string? ResidentDirectory { get; init; }
    public string? UpdaterDirectory { get; init; }
    public string? DeskMateDirectory { get; init; }
    public string? CachesDirectory { get; init; }
    public string? System32Directory { get; init; }
    public RuleSet? EmbeddedEvidenceRules { get; init; }
    public IReadOnlyDictionary<string, string>? DeclarativeFolderOverrides { get; init; }
    public IReadOnlyList<(string Hive, string View, string Key, string Name, string Command)>? RunEntries { get; init; }
    public IReadOnlyList<(string Path, bool IsRunning)>? ProcessOverrides { get; init; }
    public bool SkipLiveProcessProbe { get; init; }
    public bool ScheduledTasksAccessDenied { get; init; }
    public DateTimeOffset? ClockUtc { get; init; }
}

public static class SteamAlertClosurePreflight
{
    public const string BenignClearedRulePrefix = "BENIGN-CLEARED-";

    public static ClosurePreflightSnapshot Evaluate(ScanReport report, RuleSet rules, SteamLayout layout, ClosurePreflightEnvironment? testEnvironment = null)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(layout);

        Collector collector = new(report, rules, testEnvironment);
        string resident = testEnvironment?.ResidentDirectory ?? SteamAlertInstallation.ResidentDirectory;
        string updater = testEnvironment?.UpdaterDirectory ?? SteamAlertInstallation.UpdaterDirectory;
        string? deskMate = testEnvironment is null ? SteamAlertInstallation.DeskMateDirectory : testEnvironment.DeskMateDirectory;
        string? caches = testEnvironment is null ? SteamAlertInstallation.CachesDirectory : testEnvironment.CachesDirectory;
        var folders = testEnvironment?.DeclarativeFolderOverrides;
        Dictionary<string, string> expected = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> embedded = new(StringComparer.OrdinalIgnoreCase);
        bool installed = testEnvironment is not null;
        foreach (Finding finding in report.Findings)
        {
            string path = finding.RelatedFilePath ?? finding.Target;
            string? hash = RelatedArtifactRelations.FileHash(finding);
            if (!Validation.IsHexSha256(hash) || !FileScopeSafety.IsLocalFilePath(path)) continue;
            string? role = SteamAlertInstallation.RoleForHash(hash, rules);
            bool rawProof = finding.RuleId == SteamAlertEmbeddedEvidence.RuleId || finding.ReasonCode == SteamAlertEmbeddedEvidence.ReasonCode;
            // 仅把物理宿主本身视为需要宿主证明的闭合输入；归档容器内仅 ReviewOnly 的成员不得误锁外层压缩包。
            bool proof = rawProof &&
                finding.CanRemediate &&
                (finding.ContentPath is null || RelatedArtifactRelations.SamePath(finding.ContentPath, finding.Target)) &&
                (finding.TargetSha256 is null || finding.TargetSha256.Equals(hash, StringComparison.OrdinalIgnoreCase));
            bool inScope = SteamAlertInstallation.IsInstalled(role ?? SteamAlertEmbeddedEvidence.RuleId,
                path, layout, resident, updater, deskMate, caches, rules, folders);
            if (!inScope && role is null && !proof) continue;
            installed |= inScope && (role is not null || proof);
            path = Path.GetFullPath(path);
            if (expected.TryGetValue(path, out string? prior) && !prior.Equals(hash, StringComparison.OrdinalIgnoreCase))
                collector.Block(path, ClosureBlockReason.FileChanged, "closure.claim_hash_mismatch");
            expected[path] = hash!;
            if (proof) embedded.Add(path);
        }

        long bytes = 0;
        if (installed)
        {
            var paths = collector.InstalledPaths(layout, resident, updater, deskMate, folders);
            foreach (string path in paths)
            {
                bool claimed = expected.Remove(path, out string? hash);
                collector.Inspect(path, ref bytes, hash, required: claimed, requireEmbedded: embedded.Contains(path));
            }
            if (!string.IsNullOrWhiteSpace(caches))
                foreach (string path in collector.Enumerate(caches, "cs_*", 16))
                {
                    expected.Remove(path, out string? hash);
                    collector.Inspect(path, ref bytes, hash, required: true, requireEmbedded: embedded.Contains(path), cache: true);
                }
        }
        foreach (var (path, hash) in expected)
            if (embedded.Contains(path) || SteamAlertInstallation.IsFamilyHash(hash, rules))
                collector.Inspect(path, ref bytes, hash, required: true, requireEmbedded: embedded.Contains(path));
        return collector.Snapshot();
    }

    public static bool IsBenignClearedHash(string? sha256, RuleSet? rules) =>
        rules is not null && Validation.IsHexSha256(sha256) && !SteamAlertWatchdog.IsFamilyHash(sha256) &&
        rules.KnownHashes.Any(r => !r.Malware && r.Id.StartsWith(BenignClearedRulePrefix, StringComparison.OrdinalIgnoreCase) &&
            r.Id.Length > BenignClearedRulePrefix.Length && r.Sha256.Equals(sha256, StringComparison.OrdinalIgnoreCase) &&
            !rules.RevokedRuleIds.Contains(r.Id, StringComparer.OrdinalIgnoreCase)) &&
        !rules.KnownHashes.Any(r => r.Malware && r.Sha256.Equals(sha256, StringComparison.OrdinalIgnoreCase));

    public static string SanitizeDisplayFileName(string? rawName) =>
        new((rawName ?? "").Where(c => !char.IsControl(c) &&
            c is not ('\u061c' or '\u200e' or '\u200f' or >= '\u202a' and <= '\u202e' or >= '\u2066' and <= '\u2069')).ToArray());

    public static string FormatMaskedDisplayPath(string? rawPath)
    {
        string path = SanitizeDisplayFileName(rawPath).Replace('/', '\\');
        foreach (var (folder, token) in new[]
        {
            (Environment.SpecialFolder.LocalApplicationData, "%LOCALAPPDATA%"),
            (Environment.SpecialFolder.ApplicationData, "%APPDATA%"),
            (Environment.SpecialFolder.UserProfile, "%USERPROFILE%")
        })
        {
            string root = Environment.GetFolderPath(folder).Replace('/', '\\').TrimEnd('\\');
            if (root.Length > 0 && (path.Equals(root, StringComparison.OrdinalIgnoreCase) ||
                path.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase)))
                return MaskUserNameSegments(token + path[root.Length..]);
        }
        // Also mask profiles from imported reports and other user sessions.
        int users = path.IndexOf(@"\Users\", StringComparison.OrdinalIgnoreCase);
        if (users >= 0)
        {
            int end = path.IndexOf('\\', users + 7);
            string tail = end < 0 ? "" : path[end..];
            foreach (var (suffix, token) in new[] { (@"\AppData\Local", "%LOCALAPPDATA%"), (@"\AppData\Roaming", "%APPDATA%") })
                if (tail.Equals(suffix, StringComparison.OrdinalIgnoreCase) || tail.StartsWith(suffix + "\\", StringComparison.OrdinalIgnoreCase))
                    return MaskUserNameSegments(token + tail[suffix.Length..]);
            return MaskUserNameSegments("%USERPROFILE%" + tail);
        }
        return MaskUserNameSegments(path);
    }

    private static string MaskUserNameSegments(string path) =>
        string.IsNullOrWhiteSpace(Environment.UserName) || Environment.UserName.Length < 2
            ? path
            : string.Join('\\', path.Split('\\').Select(part =>
                part.Equals(Environment.UserName, StringComparison.OrdinalIgnoreCase) ? "[USER]" : part));

    public static string BucketFileSize(long byteCount) => byteCount switch
    {
        < 16 * 1024 => "<16KB",
        < 64 * 1024 => "16KB-64KB",
        < 256 * 1024 => "64KB-256KB",
        < 1024 * 1024 => "256KB-1MB",
        <= 4 * 1024 * 1024 => "1MB-4MB",
        _ => ">4MB"
    };

    // The Broker feeds its independently verified plan bindings through this same bounded
    // reader. A blocker never creates an authorization, even when diagnostics are incomplete.
    public sealed class Collector(ScanReport report, RuleSet rules, ClosurePreflightEnvironment? testEnvironment = null)
    {
        private const long MaximumBytes = 64L * 1024 * 1024;
        private readonly Dictionary<string, ClosureBlockerItem> _blockers = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _enumerated = new(StringComparer.OrdinalIgnoreCase);
        private readonly List<string> _placeholders = [];
        private readonly HashSet<string> _incomplete = testEnvironment?.ScheduledTasksAccessDenied == true
            ? ["closure.scheduled_tasks_access_denied"] : [];
        private readonly ClosureReferenceProbe _references = new(report, testEnvironment);
        public bool IsBlocked => _blockers.Count != 0;

        public ClosurePreflightSnapshot Snapshot() => new(_blockers.Count != 0, _blockers.Values.FirstOrDefault()?.ErrorCode,
            _blockers.Values.ToArray(), _placeholders.ToArray(), _incomplete.ToArray(), testEnvironment?.ClockUtc ?? DateTimeOffset.UtcNow);

        public void Block(string path, ClosureBlockReason reason, string code, bool running = false) =>
            Add(path, reason, code, running, false, false, 0, null, null);

        private void Add(string path, ClosureBlockReason reason, string code, bool running, bool autostart, bool signed,
            long length, string? hash, byte[]? content)
        {
            if (_blockers.ContainsKey(path)) return;
            _blockers[path] = new(FormatMaskedDisplayPath(path), path, SanitizeDisplayFileName(Path.GetFileName(path)),
                reason, code, running, autostart, signed, length, hash,
                ClosureFileFingerprint.Describe(content, reason, length));
        }

        public IReadOnlyList<string> Enumerate(string directory, string pattern, int maximum)
        {
            bool existedAsDirectory = false;
            string? beforeIdentity = null;
            try
            {
                if (!SafePath(directory)) return [];
                FileAttributes beforeAttrs = File.GetAttributes(directory);
                if ((beforeAttrs & FileAttributes.Directory) == 0)
                {
                    Block(directory, ClosureBlockReason.FileChanged, "closure.script_limit_or_path");
                    return [];
                }
                existedAsDirectory = true;
                try { beforeIdentity = FileScopeSafety.CaptureIdentity(directory, directory: true); }
                catch (Exception idEx) when (idEx is UnauthorizedAccessException or Win32Exception or IOException)
                {
                    RecordFailure(directory, idEx);
                    return [];
                }
                string[] paths = Directory.EnumerateFiles(directory, pattern, SearchOption.TopDirectoryOnly)
                    .Take(maximum + 1).ToArray();
                // 枚举结束后复核父目录属性、重解析点与 FileId 身份，防止同名普通目录替换竞态。
                if (!SafePath(directory)) return [];
                FileAttributes afterAttrs = File.GetAttributes(directory);
                if ((afterAttrs & FileAttributes.Directory) == 0)
                {
                    Block(directory, ClosureBlockReason.FileChanged, "closure.file_changed");
                    return [];
                }
                if (beforeIdentity is not null)
                {
                    string afterIdentity = FileScopeSafety.CaptureIdentity(directory, directory: true);
                    if (!string.Equals(beforeIdentity, afterIdentity, StringComparison.OrdinalIgnoreCase))
                    {
                        Block(directory, ClosureBlockReason.FileChanged, "closure.file_changed");
                        return [];
                    }
                }
                if (paths.Length > maximum) Block(directory, ClosureBlockReason.Other, "closure.script_limit_or_path");
                return paths.Take(maximum).ToArray();
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
                if (existedAsDirectory) Block(directory, ClosureBlockReason.FileChanged, "closure.file_changed");
                return [];
            }
            catch (Exception ex) when (ReadFailure(ex)) { RecordFailure(directory, ex); return []; }
        }

        public IReadOnlyList<string> InstalledPaths(SteamLayout layout, string resident, string updater, string? deskMate,
            IReadOnlyDictionary<string, string>? folders, Func<string, IReadOnlyList<string>>? enumerateScripts = null,
            Func<string, IReadOnlyList<string>>? enumerateResidents = null)
        {
            const int fileLimit = 128, scriptLimit = 32;
            HashSet<string> paths = new(StringComparer.OrdinalIgnoreCase);
            foreach (string role in new[] { SteamAlertInstallation.ResidentRule, SteamAlertWatchdog.WatchdogRole,
                SteamAlertWatchdog.UpdaterRole, SteamAlertWatchdog.LauncherRole })
                paths.UnionWith(SteamAlertInstallation.ProbePaths(role, layout, resident, updater, deskMate));

            foreach (string directory in SteamAlertInstallation.ResidentDirectories(resident, updater, deskMate)
                .Concat(SteamAlertInstallation.DeclarativeClosureDirectories(rules, false, resident, updater, folders))
                .Distinct(StringComparer.OrdinalIgnoreCase))
            {
                foreach (string path in enumerateResidents?.Invoke(directory) ?? Enumerate(directory, "*", fileLimit))
                {
                    // Filter by leaf first. A safety check that silently drops links or access errors
                    // here would make them invisible to the collector.
                    if (!SteamAlertInstallation.IsResidentPayloadName(Path.GetFileName(path), rules)) continue;
                    AddChild(directory, path);
                }
            }
            int count = 0;
            foreach (string directory in SteamAlertInstallation.UpdaterDirectories(resident, updater, deskMate)
                .Concat(SteamAlertInstallation.DeclarativeClosureDirectories(rules, true, resident, updater, folders))
                .Distinct(StringComparer.OrdinalIgnoreCase))
            {
                paths.Add(Path.Combine(directory, "cache", "new.exe"));
                foreach (string path in enumerateScripts?.Invoke(directory) ?? Enumerate(directory, "*.ps1", scriptLimit))
                {
                    if (++count > scriptLimit || !Path.GetExtension(path).Equals(".ps1", StringComparison.OrdinalIgnoreCase))
                    {
                        Block(directory, ClosureBlockReason.Other, "closure.script_limit_or_path");
                        break;
                    }
                    AddChild(directory, path);
                }
            }
            if (paths.Count > fileLimit) Block(resident, ClosureBlockReason.Other, "closure.script_limit_or_path");
            return paths.Take(fileLimit).ToArray();

            void AddChild(string parent, string path)
            {
                string full = Path.GetFullPath(path);
                if (!string.Equals(Path.GetDirectoryName(full), Path.TrimEndingDirectorySeparator(Path.GetFullPath(parent)), StringComparison.OrdinalIgnoreCase))
                    Block(parent, ClosureBlockReason.Other, "closure.script_limit_or_path");
                else if (paths.Count <= fileLimit)
                {
                    _enumerated.Add(full);
                    paths.Add(full);
                }
            }
        }

        public bool SafePath(string path)
        {
            if (!FileScopeSafety.IsLocalFilePath(path) || new DriveInfo(Path.GetPathRoot(path)!).DriveType == DriveType.Network)
            {
                Block(path, ClosureBlockReason.Other, "closure.script_limit_or_path");
                return false;
            }
            if (FirstReparsePoint(path) is not { } link) return true;
            Block(link, ClosureBlockReason.ReparsePointRejected, "closure.reparse_point_rejected");
            return false;
        }

        // Walk from the drive down so even a dangling link is rejected before opening a child.
        internal static string? FirstReparsePoint(string path)
        {
            string full = Path.GetFullPath(path);
            string current = Path.GetPathRoot(full)!;
            foreach (string part in full[current.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
            {
                current = Path.Combine(current, part);
                try { if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0) return current; }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { break; }
            }
            return null;
        }

        public void RecordFailure(string path, Exception error)
        {
            if (error is UnauthorizedAccessException or SecurityException or Win32Exception { NativeErrorCode: 5 })
                Block(path, ClosureBlockReason.AccessDenied, "closure.access_denied");
            else if (error is IOException or Win32Exception)
                Block(path, ClosureBlockReason.FileChanged, "closure.file_changed");
            else Block(path, ClosureBlockReason.Other, "closure.script_limit_or_path");
        }

        // Returns a positive family identity only. Unrelated shared Windows cache files
        // are outside the exclusive resident scope and never authorize a cleanup action.
        public string? Inspect(string path, ref long bytes, string? expected = null, bool required = false,
            bool requireEmbedded = false, bool cache = false, Func<string, string?>? hashOverride = null)
        {
            try
            {
                if (!SafePath(path)) return null;
                using FileStream input = new(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                FileScopeSafety.ValidateHandlePath(input.SafeFileHandle, path);
                long length = input.Length;
                if (length > 16 * 1024 * 1024 || length > MaximumBytes - bytes)
                {
                    Block(path, ClosureBlockReason.Other, "closure.script_limit_or_path");
                    return null;
                }
                bytes += length;
                byte[]? content = null;
                if (length <= SteamAlertEmbeddedEvidence.MaximumBytes)
                {
                    content = new byte[checked((int)length)];
                    input.ReadExactly(content);
                }
                string actual = Convert.ToHexString(content is null ? SHA256.HashData(input) : SHA256.HashData(content));
                string hash = hashOverride?.Invoke(Path.GetFullPath(path)) is { } substitute && Validation.IsHexSha256(substitute)
                    ? substitute : actual;
                FileScopeSafety.ValidateHandlePath(input.SafeFileHandle, path);
                if (input.Length != length || (expected is not null && !expected.Equals(hash, StringComparison.OrdinalIgnoreCase)))
                {
                    Add(path, ClosureBlockReason.FileChanged, "closure.claim_hash_mismatch", false, false, false, length, hash, content);
                    return null;
                }
                string? role = SteamAlertInstallation.RoleForHash(hash, rules);
                if (role is not null && (!cache || role == SteamAlertWatchdog.PayloadRole)) return hash;
                if (content is [0x4D, 0x5A, ..] && (cache || requireEmbedded || SteamAlertInstallation.IsResidentPayloadName(Path.GetFileName(path), rules)))
                {
                    using MemoryStream stream = new(content, writable: false);
                    if (SteamAlertEmbeddedEvidence.Inspect(stream, testEnvironment?.EmbeddedEvidenceRules ?? rules) is not null) return hash;
                }
                bool isSystray = !cache && Path.GetFileName(path).Equals("systray.exe", StringComparison.OrdinalIgnoreCase);
                // 家族目录中的 systray.exe 必须优先执行占位三条件校验，严禁借通用 BENIGN-CLEARED 跳过运行/自启/System32 比对。
                if (!requireEmbedded && !isSystray && (cache || IsBenignClearedHash(actual, rules))) return null;

                var state = _references.Inspect(path, _incomplete);
                bool matchesSystemTray = !requireEmbedded && isSystray && !state.Running && !state.Unreadable && !state.Autostart &&
                    !rules.KnownHashes.Any(r => r.Malware && r.Sha256.Equals(actual, StringComparison.OrdinalIgnoreCase)) &&
                    _references.MatchesSystemTray(actual);
                if (matchesSystemTray)
                {
                    if (_incomplete.Count == 0)
                    {
                        _placeholders.Add("closure.systray_system_copy");
                        return null;
                    }
                    // 普通权限下计划任务/Run 受限导致的未完成核查必须按 AccessDenied/Other 分流，绝不误标为 UnknownPayload。
                    string? permCode = _incomplete.Contains("closure.scheduled_tasks_access_denied")
                        ? "closure.scheduled_tasks_access_denied"
                        : _incomplete.Contains("closure.run_unreadable")
                            ? "closure.run_unreadable"
                            : null;
                    if (permCode is not null)
                        Add(path, ClosureBlockReason.AccessDenied, permCode, false, false, false, length, hash, content);
                    else
                        Add(path, ClosureBlockReason.Other, _incomplete.First(), false, false, false, length, hash, content);
                    return null;
                }

                bool signed = content is [0x4D, 0x5A, ..] && AuthenticodeVerifier.VerifyOffline(path, input.SafeFileHandle).Status == SignatureStatus.Valid;
                Add(path, state.Unreadable ? ClosureBlockReason.LiveProcessUnreadable : ClosureBlockReason.UnknownPayload,
                    requireEmbedded ? "closure.embedded_proof_failed" : state.Unreadable ? "closure.live_process_unreadable" : "closure.resident_unknown_payload",
                    state.Running, state.Autostart, signed, length, hash, content);
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
                if (required) Block(path, ClosureBlockReason.FileChanged, "closure.claim_missing");
                else if (_enumerated.Contains(path)) Block(path, ClosureBlockReason.FileChanged, "closure.file_changed");
            }
            catch (Exception ex) when (ReadFailure(ex)) { RecordFailure(path, ex); }
            return null;
        }
    }

    internal static bool ReadFailure(Exception ex) => ex is IOException or UnauthorizedAccessException or SecurityException or
        Win32Exception or ArgumentException or InvalidOperationException or NotSupportedException or InvalidDataException;
}
