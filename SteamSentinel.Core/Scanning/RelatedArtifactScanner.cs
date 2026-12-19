using SteamSentinel.Core.Reporting;
using System.Diagnostics;
using System.ComponentModel;
using System.Xml;
using System.Xml.Linq;
using Microsoft.Win32;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.Core.Scanning;

public sealed partial class RelatedArtifactScanner(RuleSet rules)
{
    public const long MaximumVerificationBytes = 4L * 1024 * 1024 * 1024;
    private readonly Dictionary<string, HashRule> _known = rules.KnownHashes.Where(rule => rule.Malware)
        .ToDictionary(rule => rule.Sha256, StringComparer.OrdinalIgnoreCase);
    private long _relatedBytesHashed;
    private int _relatedFilesHashed;
    private long _verificationByteLimit = MaximumVerificationBytes;
    private readonly Dictionary<string, (FileStream Stream, string Hash)> _lockedIdentities = new(StringComparer.OrdinalIgnoreCase);
    internal long VerificationBytesRead => _relatedBytesHashed;

    private async Task CollectCoreAsync(SteamLayout layout, ScanReport report, ScanOptions options, CancellationToken token)
    {
        // Discovery only. A directory name never authorizes quarantining its contents.
        AddCandidate(SteamAlertInstallation.ResidentDirectory, report);
        AddCandidate(SteamAlertInstallation.DeskMateDirectory, report);
        foreach (string declResident in SteamAlertInstallation.DeclarativeResidentDirectories(rules, _residentDirectory, _updaterDirectory))
            AddCandidate(declResident, report);
        foreach (string path in DiscoverUpdaterScripts(report)) AddCandidate(path, report);
        foreach (string path in DiscoverHandoffCandidates(_handoffDirectory, report)) AddCandidate(path, report);
        foreach (string path in DiscoverTempPayloadCandidates(_handoffDirectory)) AddCandidate(path, report);
        foreach (string path in DiscoverResurrectionCacheCandidates(SteamAlertInstallation.CachesDirectory)) AddCandidate(path, report);
        foreach (string path in SteamAlertInstallation.ProbePaths(SteamAlertInstallation.ResidentRule,
            layout, _residentDirectory, _updaterDirectory, _deskMateDirectory)) AddCandidate(path, report);
        foreach (string template in rules.KnownPathTemplates)
        {
            string path = Environment.ExpandEnvironmentVariables(template);
            if (Directory.Exists(path)) AddCandidate(path, report);
        }
        string programs = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs");
        MessageTextCollection notes = [];
        foreach (string directory in ContentDiscovery.Children(programs, true, notes, 1024))
        {
            token.ThrowIfCancellationRequested();
            bool loader = File.Exists(Path.Combine(directory, "lib", "library.zip")) &&
                (File.Exists(Path.Combine(directory, "payload.bin")) || Directory.Exists(Path.Combine(directory, "data")) ||
                 Directory.Exists(Path.Combine(directory, "lib", "pymem")));
            if (loader) AddCandidate(directory, report);
        }
        await CollectRunAsync(report, token);
        await CollectTasksAsync(report, token);
        await CollectServicesAsync(report, token);
        foreach (string startup in new[] { Environment.GetFolderPath(Environment.SpecialFolder.Startup), Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup) })
            foreach (string file in ContentDiscovery.Children(startup, false, notes, 512))
            {
                try
                {
                    token.ThrowIfCancellationRequested();
                    if (!file.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase)) { AddCandidate(file, report); continue; }
                    byte[] bytes;
                    await using (FileStream stream = RelatedArtifactReader.Open(file))
                    {
                        if (stream.Length > 1024 * 1024 || stream.Length > MaximumVerificationBytes - _relatedBytesHashed)
                        { Note(report, MessageText.Create("Backend.Core.RelatedArtifactScanner.CollectCoreAsync.01") + file); continue; }
                        bytes = new byte[checked((int)stream.Length)];
                        await stream.ReadExactlyAsync(bytes, token);
                    }
                    _relatedBytesHashed += bytes.Length;
                    report.Metrics.BytesHashed += bytes.Length;
                    ShortcutInspection shortcut = ShortcutInspector.Inspect(bytes);
                    string command = shortcut.Target + " " + shortcut.Arguments;
                    foreach (string target in CommandTargets.Extract(command)) AddCandidate(target, report);
                    var bound = await MatchCoreAsync(command, report, token);
                    if (bound is null) continue;
                    string hash = Hashing.Sha256Bytes(bytes);
                    report.Findings.Add(new Finding
                    {
                        RuleId = "PERSISTENCE-STARTUP-LINK",
                        Category = FindingCategory.Persistence,
                        Severity = FindingSeverity.Critical,
                        Score = 95,
                        TitleText = MessageText.Create("Backend.Core.RelatedArtifactScanner.CollectCoreAsync.02"),
                        DescriptionText = MessageText.Create("Backend.Core.RelatedArtifactScanner.CollectCoreAsync.03"),
                        Target = file,
                        Sha256 = hash,
                        RelatedFilePath = bound.Value.Path,
                        RelatedFileSha256 = bound.Value.Hash,
                        EvidenceText = ScriptSignals.Redact(command),
                        CanRemediate = true,
                        SuggestedActions = [SuggestedActionKind.QuarantineFile]
                    });
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception)
                { notes.AddText(MessageText.Create("Backend.Core.RelatedArtifactScanner.CollectCoreAsync.04") + file); }
            }
        await CollectProcessesAsync(layout, report, token);
        if (options.IncludeExecutionHistory) CollectHistory(report);
        foreach (MessageText note in notes.Texts) { report.AddCoverageNote(note); report.Coverage = ScanCoverage.Partial; }
    }

    private async Task<(string Path, string Hash)?> MatchCoreAsync(string command, ScanReport report, CancellationToken token)
    {
        string[] paths = CommandTargets.Extract(command).Where(path => !_closureOnly || _proofs.ContainsKey(Path.GetFullPath(path))).ToArray();
        foreach (string path in paths)
        {
            AddCandidate(path, report);
            if (IsCandidate(path)) AddCandidate(Path.GetDirectoryName(path)!, report);
        }
        foreach (string path in paths)
        {
            string? hash = await HashAsync(path, report, token);
            if (hash is null && _closureOnly && _proofs.ContainsKey(path)) _liveAssociationChecksComplete = false;
            if (hash is not null && !_known.ContainsKey(hash) && !MatchesProof(path, hash) &&
                SteamAlertInstallation.IsEmbeddedBoundTargetPath(path))
                RegisterVerifiedFileFinding(path, hash, null);
            if (hash is not null && (_known.ContainsKey(hash) || MatchesProof(path, hash))) return (path, hash);
        }
        return null;
    }

    private async Task CollectRunAsync(ScanReport report, CancellationToken token)
    {
        foreach ((RegistryHive hive, RegistryView view) in new[] { (RegistryHive.CurrentUser, RegistryView.Default),
            (RegistryHive.LocalMachine, RegistryView.Registry64), (RegistryHive.LocalMachine, RegistryView.Registry32) })
            foreach (string keyPath in new[] { @"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce" })
            {
                try
                {
                    using RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, view);
                    using RegistryKey? key = baseKey.OpenSubKey(keyPath);
                    if (key is null) continue;
                    string[] names = key.GetValueNames();
                    if (names.Length > 1024) { _liveAssociationChecksComplete = false; report.Coverage = ScanCoverage.Partial; }
                    foreach (string name in names.Take(1024))
                    {
                        token.ThrowIfCancellationRequested();
                        string command = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString() ?? "";
                        var match = await MatchCoreAsync(command, report, token);
                        if (match is null) continue;
                        bool allowed = CanCloseEntry(match.Value.Path, match.Value.Hash, command, allowPatcher: true,
                            allowEmbedded: hive == RegistryHive.CurrentUser && keyPath == @"Software\Microsoft\Windows\CurrentVersion\Run");
                        AddCurrent(new Finding
                        {
                            RuleId = "PERSISTENCE-RUN-BOUND",
                            Category = FindingCategory.Persistence,
                            Severity = FindingSeverity.Critical,
                            Score = ProofScore(match.Value.Path, match.Value.Hash),
                            TitleText = MessageText.Create("Backend.Core.RelatedArtifactScanner.CollectRunAsync.01"),
                            DescriptionText = MessageText.Create("Backend.Core.RelatedArtifactScanner.CollectRunAsync.02"),
                            Target = command,
                            RegistryHive = hive == RegistryHive.CurrentUser ? "HKCU" : "HKLM",
                            RegistryView = view.ToString(),
                            RegistryKey = keyPath,
                            RegistryValueName = name,
                            RelatedFilePath = match.Value.Path,
                            RelatedFileSha256 = match.Value.Hash,
                            ConfigurationSnapshot = command,
                            ReasonCode = BoundReason(match.Value.Path, match.Value.Hash),
                            EvidenceText = ScriptSignals.Redact(command),
                            IsKnownMalware = _known.ContainsKey(match.Value.Hash),
                            CanRemediate = allowed,
                            SuggestedActions = allowed ? [SuggestedActionKind.RemoveRegistryValue] : [SuggestedActionKind.ReviewOnly]
                        }, report);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
                { _liveAssociationChecksComplete = false; Note(report, MessageText.Create("Backend.Core.RelatedArtifactScanner.CollectRunAsync.03") + MessageExceptions.Describe(ex)); }
            }
    }

    private async Task CollectTasksAsync(ScanReport report, CancellationToken token)
    {
        string root = RelatedTaskSnapshotReader.TaskRoot;
        MessageTextCollection notes = [];
        try { _ = File.GetAttributes(root); }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { return; }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            _liveAssociationChecksComplete = false;
            Note(report, MessageText.Create("Backend.Core.RelatedArtifactScanner.CollectTasksAsync.04", root, MessageExceptions.Describe(ex)));
            return;
        }
        long xmlBytes = 0;
        List<DiscoveryReadNote> reads = [];
        foreach (string path in ContentDiscovery.Files(root, notes, 4096, 8, token, reads))
        {
            try
            {
                if (xmlBytes >= 64L * 1024 * 1024) { _liveAssociationChecksComplete = false; notes.AddText(MessageText.Create("Backend.Core.RelatedArtifactScanner.CollectTasksAsync.01")); break; }
                string task = "\\" + Path.GetRelativePath(root, path);
                RelatedTaskSnapshot snapshot = await RelatedTaskSnapshotReader.ReadUnderRootAsync(task, root, token,
                    count => xmlBytes += count, (int)Math.Min(RelatedTaskSnapshotReader.MaximumBytes, 64L * 1024 * 1024 - xmlBytes));
                foreach (string command in snapshot.Invocations)
                {
                    var match = await MatchCoreAsync(command, report, token);
                    if (match is null) continue;
                    bool allowed = CanCloseEntry(match.Value.Path, match.Value.Hash, command, allowPatcher: true);
                    AddCurrent(new Finding
                    {
                        RuleId = "PERSISTENCE-TASK-BOUND",
                        Category = FindingCategory.Persistence,
                        Severity = FindingSeverity.Critical,
                        Score = ProofScore(match.Value.Path, match.Value.Hash),
                        TitleText = MessageText.Create("Backend.Core.RelatedArtifactScanner.CollectTasksAsync.02"),
                        DescriptionText = MessageText.Create("Backend.Core.RelatedArtifactScanner.CollectTasksAsync.03"),
                        Target = task,
                        Sha256 = snapshot.Sha256,
                        RelatedFilePath = match.Value.Path,
                        RelatedFileSha256 = match.Value.Hash,
                        ConfigurationSnapshot = string.Join("\n", snapshot.Invocations),
                        EvidenceText = ScriptSignals.Redact(command),
                        IsKnownMalware = _known.ContainsKey(match.Value.Hash),
                        CanRemediate = allowed,
                        SuggestedActions = allowed ? [SuggestedActionKind.RemoveScheduledTask] : [SuggestedActionKind.ReviewOnly]
                    }, report);
                    break;
                }
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or XmlException or Win32Exception)
            { notes.AddText(MessageText.Create("Backend.Core.RelatedArtifactScanner.CollectTasksAsync.04", (path), (MessageExceptions.Describe(ex)))); }
        }
        if (reads.Any(read => read.Status == DiagnosticReadStatus.LimitReached)) _liveAssociationChecksComplete = false;
        foreach (MessageText note in notes.Texts) { report.AddCoverageNote(note); report.Coverage = ScanCoverage.Partial; }
    }

    private async Task CollectServicesAsync(ScanReport report, CancellationToken token)
    {
        try
        {
            using RegistryKey? root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (root is null) return;
            string[] names = root.GetSubKeyNames();
            if (names.Length > 4096) { _liveAssociationChecksComplete = false; report.Coverage = ScanCoverage.Partial; }
            foreach (string name in names.Take(4096))
            {
                token.ThrowIfCancellationRequested();
                using RegistryKey? service = root.OpenSubKey(name);
                int type = service?.GetValue("Type") is int serviceType ? serviceType : 0;
                if ((type & 0x30) == 0 || (type & 3) != 0) continue; // Never propose driver actions.
                string command = service?.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString() ?? "";
                var match = await MatchCoreAsync(command, report, token);
                if (match is null) continue;
                int start = service?.GetValue("Start") is int serviceStart ? serviceStart : -1;
                if (start is < 2 or > 4) continue;
                bool allowed = CanCloseEntry(match.Value.Path, match.Value.Hash, command, allowPatcher: false);
                AddCurrent(new Finding
                {
                    RuleId = "PERSISTENCE-SERVICE-BOUND",
                    Category = FindingCategory.Persistence,
                    Severity = FindingSeverity.Critical,
                    Score = ProofScore(match.Value.Path, match.Value.Hash),
                    TitleText = MessageText.Create("Backend.Core.RelatedArtifactScanner.CollectServicesAsync.01"),
                    DescriptionText = MessageText.Create("Backend.Core.RelatedArtifactScanner.CollectServicesAsync.02"),
                    Target = name,
                    ConfigurationSnapshot = command,
                    ConfigurationKind = start.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    RelatedFilePath = match.Value.Path,
                    RelatedFileSha256 = match.Value.Hash,
                    EvidenceText = ScriptSignals.Redact(command),
                    IsKnownMalware = _known.ContainsKey(match.Value.Hash),
                    CanRemediate = allowed,
                    SuggestedActions = allowed ? [SuggestedActionKind.DisableService] : [SuggestedActionKind.ReviewOnly]
                }, report);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        { _liveAssociationChecksComplete = false; Note(report, MessageText.Create("Backend.Core.RelatedArtifactScanner.CollectServicesAsync.03") + MessageExceptions.Describe(ex)); }
    }

    private static void CollectHistory(ScanReport report)
    {
        using RegistryKey? key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU");
        if (key is null) return;
        foreach (string name in key.GetValueNames().Where(name => name.Length == 1).Take(26))
        {
            string value = key.GetValue(name)?.ToString() ?? "";
            Finding? finding = CreateHistoryFinding(name, value);
            if (finding is not null) report.Findings.Add(finding);
        }
    }

    internal static Finding? CreateHistoryFinding(string name, string value)
    {
        IReadOnlyList<MessageText> signals = ScriptSignals.AnalyzeMessages(value);
        if (signals.Count == 0) return null;
        return new Finding
        {
            RuleId = "HISTORY-CLICKFIX",
            Category = FindingCategory.Persistence,
            Severity = FindingSeverity.Medium,
            Score = 40,
            ReasonCode = RemediationEvidencePolicy.ReviewOnlyReasonCode,
            TitleText = MessageText.Create("Backend.Core.RelatedArtifactScanner.CollectHistory.01"),
            DescriptionText = MessageText.Create("Backend.Core.RelatedArtifactScanner.CollectHistory.02"),
            Target = "RunMRU/" + name,
            EvidenceText = MessageText.Join("，", signals),
            CanRemediate = false,
            HandlingReason = FindingHandlingReason.InsufficientEvidence,
            HandlingDetailsText = MessageText.Create(RemediationEvidencePolicy.ReviewOnlyMessageId, "HISTORY-CLICKFIX"),
            SuggestedActions = [SuggestedActionKind.ReviewOnly]
        };
    }

    private async Task<string?> HashAsync(string path, ScanReport report, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!ContentDiscovery.IsLocalSafePath(path) || !File.Exists(path)) return null;
        if (RelatedArtifactReader.IsProtected(path) && !MayReadExplicitFile(path)) return null;
        path = Path.GetFullPath(path);
        try
        {
            if (_lockedIdentities.TryGetValue(path, out var identity))
            {
                RelatedArtifactReader.ValidatePath(identity.Stream.SafeFileHandle, path);
                return identity.Hash;
            }
            if (_relatedFilesHashed >= 2048 || _relatedBytesHashed >= _verificationByteLimit)
            {
                Note(report, (_verificationByteLimit == MaximumVerificationBytes ? MessageText.Create("Backend.Core.RelatedArtifactScanner.HashAsync.01") :
                MessageText.Create("Backend.Core.RelatedArtifactScanner.HashAsync.02", (_verificationByteLimit))) + path); return null;
            }
            FileStream stream = RelatedArtifactReader.Open(path);
            bool retained = false;
            try
            {
                if (stream.Length > 256L * 1024 * 1024)
                { Note(report, MessageText.Create("Backend.Core.RelatedArtifactScanner.HashAsync.03") + path); return null; }
                if (stream.Length > _verificationByteLimit - _relatedBytesHashed)
                {
                    Note(report, (_verificationByteLimit == MaximumVerificationBytes ? MessageText.Create("Backend.Core.RelatedArtifactScanner.HashAsync.04") :
                    MessageText.Create("Backend.Core.RelatedArtifactScanner.HashAsync.05") + _verificationByteLimit + MessageText.Create("Backend.Core.RelatedArtifactScanner.HashAsync.06")) + path); return null;
                }
                _relatedFilesHashed++;
                string hash = await Hashing.Sha256StreamAsync(stream, token, size => { _relatedBytesHashed += size; report.Metrics.BytesHashed += size; });
                // Only one preparation expansion owns these deny-write/delete leases. Never cache across calls or execution.
                if (_closureOnly && _lockedIdentities.Count < 64)
                { _lockedIdentities.Add(path, (stream, hash)); retained = true; }
                return hash;
            }
            finally { if (!retained) await stream.DisposeAsync(); }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception)
        { Note(report, MessageText.Create("Backend.Core.RelatedArtifactScanner.HashAsync.07") + path); return null; }
    }

    private static bool IsCandidate(string path) =>
        ContentDiscovery.IsLocalSafePath(path) && !ContentDiscovery.IsWithin(path, Environment.GetFolderPath(Environment.SpecialFolder.Windows)) &&
        (ContentDiscovery.IsWorkshopContentPath(path) || path.Contains("\\millennium\\", StringComparison.OrdinalIgnoreCase) ||
         path.Contains("\\ServiceApp\\", StringComparison.OrdinalIgnoreCase) ||
         File.Exists(Path.Combine(Path.GetDirectoryName(path) ?? "", "lib", "library.zip")));

    private static bool IsDirect(string command, string target) => CommandTargets.Extract(command).Contains(target, StringComparer.OrdinalIgnoreCase);

    private static void AddCandidate(string path, ScanReport report)
    {
        if (!ContentDiscovery.IsLocalSafePath(path) || RelatedArtifactReader.IsProtected(path) || !File.Exists(path) && !Directory.Exists(path)) return;
        path = Path.GetFullPath(path);
        if (report.CandidateRoots.Contains(path, StringComparer.OrdinalIgnoreCase)) return;
        if (report.CandidateRoots.Count >= 128)
        {
            Note(report, MessageText.Create("Backend.Core.RelatedArtifactScanner.AddCandidate.01"));
            int directoryIndex = report.CandidateRoots.FindLastIndex(Directory.Exists);
            if (!File.Exists(path) || directoryIndex < 0) return;
            report.CandidateRoots.RemoveAt(directoryIndex);
        }
        // Exact command targets precede optional structural directory candidates.
        if (File.Exists(path)) report.CandidateRoots.Insert(report.CandidateRoots.FindIndex(Directory.Exists) is var index && index >= 0 ? index : report.CandidateRoots.Count, path);
        else report.CandidateRoots.Add(path);
    }
}
