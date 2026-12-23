using System.Text.Json.Serialization;
using SteamSentinel.Core.Reporting;
using System.ComponentModel;
using System.Diagnostics;
using System.Xml;
using Microsoft.Win32;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.Core.Scanning;

/// <summary>控制关联展开阶段的实时宿主机枚举模式；生产公开入口固定为完整宿主机探测。</summary>
internal enum LiveAssociationProbeMode
{
    /// <summary>生产默认：完整扫描真实宿主机 Run/Tasks/Services/Processes。</summary>
    HostLive = 0,
    /// <summary>仅限内部测试：跳过真实宿主机实时枚举（模拟干净无活动关联宿主机），保留全部文件哈希锁定与规则展开。</summary>
    InertEmptyHost = 1
}

public sealed record RelatedArtifactExpansion(IReadOnlyList<Finding> Findings, IReadOnlyList<string> CandidatePaths, IReadOnlyList<string> Notes)
{
    public long VerificationBytesRead { get; init; }
    public bool LiveAssociationChecksComplete { get; init; }
    public IReadOnlyList<string> ObservedProgramImages { get; init; } = [];
    public IReadOnlyList<string> ScopeNotes { get; init; } = [];
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public Dictionary<int, DisplayMessage>? NoteMessages { get => SteamSentinel.Core.Models.DisplayMessageMap.Bound(Notes, field); init => field = value; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public Dictionary<int, DisplayMessage>? ScopeNoteMessages { get => SteamSentinel.Core.Models.DisplayMessageMap.Bound(ScopeNotes, field); init => field = value; }
    [JsonIgnore] public IEnumerable<MessageText> NoteTexts => DisplayMessageMap.Read(Notes, NoteMessages);
    [JsonIgnore] public IEnumerable<MessageText> ScopeTexts => DisplayMessageMap.Read(ScopeNotes, ScopeNoteMessages);
}

public sealed partial class RelatedArtifactScanner
{
    private readonly LiveAssociationProbeMode _liveProbeMode;

    internal RelatedArtifactScanner(RuleSet rules, LiveAssociationProbeMode liveProbeMode) : this(rules) =>
        _liveProbeMode = liveProbeMode;

    private readonly Dictionary<string, Finding> _proofs = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, Finding> _observations = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _blockedPaths = new(StringComparer.OrdinalIgnoreCase);
    private Finding[] _previous = [];
    private bool _closureOnly;
    private bool _liveAssociationChecksComplete = true;
    private readonly HashSet<string> _observedProgramImages = new(StringComparer.OrdinalIgnoreCase);
    private string _residentDirectory = SteamAlertInstallation.ResidentDirectory;
    private string _updaterDirectory = SteamAlertInstallation.UpdaterDirectory;
    private string? _deskMateDirectory = SteamAlertInstallation.DeskMateDirectory;
    private string? _cachesDirectory = SteamAlertInstallation.CachesDirectory;
    private bool _installedFamilyScope;
    private IReadOnlyDictionary<string, string>? _folderOverrides;
    private readonly HashSet<string> _explicitFileTargets = new(StringComparer.OrdinalIgnoreCase);

    private bool MayReadExplicitFile(string path) => ContentDiscovery.IsLocalSafePath(path) &&
        _explicitFileTargets.Contains(Path.GetFullPath(path)) && FileScopeSafety.EvaluatePath(path).Allowed;

    // Sessions are independent: concurrent callers cannot share budgets or stale cached hashes.
    public Task CollectAsync(SteamLayout layout, ScanReport report, ScanOptions options, CancellationToken token) =>
        new RelatedArtifactScanner(rules, _liveProbeMode).CollectCoreAsync(layout, report, options, token);

    public Task<(string Path, string Hash)?> MatchCommandAsync(string command, ScanReport report, CancellationToken token) =>
        new RelatedArtifactScanner(rules, _liveProbeMode).MatchCoreAsync(command, report, token);

    /// <summary>Read-only snapshot validation. CandidatePaths must be checked by the UI's Low Worker before a second expansion.</summary>
    public Task<RelatedArtifactExpansion> ExpandAsync(IEnumerable<Finding> selectedFindings, ScanReport report, CancellationToken token = default,
        long maximumVerificationBytes = MaximumVerificationBytes, bool requestExplicitFileTargets = false) =>
        ExpandLocalAsync(selectedFindings, report, token, maximumVerificationBytes, requestExplicitFileTargets, null,
            SteamAlertInstallation.ResidentDirectory);

    internal async Task<RelatedArtifactExpansion> ExpandLocalAsync(IEnumerable<Finding> selectedFindings, ScanReport report, CancellationToken token,
        long maximumVerificationBytes, bool requestExplicitFileTargets, SteamLayout? layout, string residentDirectory,
        string? updaterDirectory = null, string? handoffDirectory = null, string? deskMateDirectory = null, string? cachesDirectory = null,
        IReadOnlyDictionary<string, string>? folderOverrides = null, IReadOnlySet<string>? excludedResidents = null)
    {
        RelatedArtifactScanner session = new(rules, _liveProbeMode)
        {
            _verificationByteLimit = Math.Clamp(maximumVerificationBytes, 0, MaximumVerificationBytes),
            _residentDirectory = residentDirectory,
            _folderOverrides = folderOverrides,
            _updaterDirectory = updaterDirectory ?? SteamAlertInstallation.UpdaterDirectory,
            _deskMateDirectory = SteamAlertInstallation.ResolveDeskMateDirectory(residentDirectory, updaterDirectory, deskMateDirectory),
            _cachesDirectory = SteamAlertInstallation.ResolveCachesDirectory(residentDirectory, updaterDirectory, cachesDirectory),
            _handoffDirectory = handoffDirectory ?? Path.GetTempPath()
        };
        Finding[] selected = selectedFindings.Take(257).ToArray();
        session._blockedPaths.UnionWith(excludedResidents ??
            RelatedArtifactRelations.UnselectedResidents(selected, report.Findings.Take(20000), rules));
        if (requestExplicitFileTargets)
            foreach (Finding finding in selected.Where(f => RemediationEvidencePolicy.CanRemediate(f) &&
                f.SuggestedActions.Contains(SuggestedActionKind.QuarantineFile) && ContentDiscovery.IsLocalSafePath(f.Target)))
                session._explicitFileTargets.Add(Path.GetFullPath(finding.Target));
        try { return await session.ExpandCoreAsync(selected, report, token, layout, residentDirectory); }
        finally
        {
            foreach (var identity in session._lockedIdentities.Values) await identity.Stream.DisposeAsync();
            session._lockedIdentities.Clear();
        }
    }

    public Task<RelatedArtifactExpansion> ExpandAsync(ScanReport report, CancellationToken token = default) =>
        ExpandAsync(report.Findings, report, token);

    public async Task<IReadOnlyList<string>> GetCandidatePathsAsync(Finding finding, CancellationToken token = default)
    {
        ScanReport scratch = new();
        return await GetCandidatePathsCoreAsync(finding, scratch, token);
    }

    private async Task<IReadOnlyList<string>> GetCandidatePathsCoreAsync(Finding finding, ScanReport report, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        List<string> paths = FindingReviewTargets.Get(finding);
        if (IsTask(finding))
        {
            // Never parse the finding's Evidence as XML or treat a task name as a filesystem path.
            paths.Clear();
            try
            {
                RelatedTaskSnapshot snapshot = await RelatedTaskSnapshotReader.ReadAsync(finding.Target, token);
                if (finding.Sha256 is { } expected && !expected.Equals(snapshot.Sha256, StringComparison.OrdinalIgnoreCase))
                { Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.GetCandidatePathsCoreAsync.01") + finding.Target); return []; }
                if (finding.ConfigurationSnapshot is { } command && !snapshot.Commands.Contains(command, StringComparer.Ordinal) &&
                    !string.Equals(command, string.Join("\n", snapshot.Commands), StringComparison.Ordinal) &&
                    !snapshot.Invocations.Contains(command, StringComparer.Ordinal) && !string.Equals(command, string.Join("\n", snapshot.Invocations), StringComparison.Ordinal))
                { Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.GetCandidatePathsCoreAsync.02") + finding.Target); return []; }
                paths.AddRange(snapshot.Commands.SelectMany(CommandTargets.Extract));
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or Win32Exception or XmlException)
            { Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.GetCandidatePathsCoreAsync.03") + finding.Target); return []; }
        }
        foreach (string directory in paths.Where(Directory.Exists).ToArray())
        {
            if (finding.RuleId is not ("STRUCT-RANDOM-PYTHON-STEALER" or "KNOWN-DROP-PATH") ||
                !Validation.IsSafeExactTarget(directory) || RelatedArtifactReader.IsProtected(directory)) continue;
            MessageTextCollection notes = [];
            paths.AddRange(ContentDiscovery.Files(directory, notes, 128, 2, token));
            foreach (MessageText note in notes.Texts) Note(report, note);
        }
        if (paths.Count > 64) Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.GetCandidatePathsCoreAsync.04"));
        return paths.Where(p => ContentDiscovery.IsLocalSafePath(p) && (!RelatedArtifactReader.IsProtected(p) || MayReadExplicitFile(p)) && File.Exists(p))
            .Select(Path.GetFullPath).Distinct(StringComparer.OrdinalIgnoreCase).Take(64).ToArray();
    }

    private async Task<RelatedArtifactExpansion> ExpandCoreAsync(IEnumerable<Finding> selectedFindings, ScanReport input, CancellationToken token,
        SteamLayout? layout, string residentDirectory)
    {
        token.ThrowIfCancellationRequested();
        ScanReport report = new();
        Finding[] selected = selectedFindings.Take(257).ToArray();
        if (selected.Length > 256) { selected = selected[..256]; Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.01")); }
        _previous = input.Findings.Take(20000).Concat(selected).DistinctBy(f => f.Id).ToArray();
        if (input.Findings.Count > 20000) Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.02"));
        _closureOnly = true;
        HashSet<string> candidates = new(StringComparer.OrdinalIgnoreCase);
        SteamLayout? familyLayout = null;
        foreach (Finding finding in selected)
        {
            token.ThrowIfCancellationRequested();
            foreach (string path in await GetCandidatePathsCoreAsync(finding, report, token))
            {
                if (candidates.Count < 64) candidates.Add(path);
                else if (!candidates.Contains(path)) Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.03"));
            }
            // Preserve informational findings; they never become evidence just because the name matches.
            if (!RemediationEvidencePolicy.CanRemediate(finding)) report.Findings.Add(finding);
            else if (finding.RuleId == "PERSISTENCE-STARTUP-LINK" && finding.SuggestedActions.Contains(SuggestedActionKind.QuarantineFile))
            {
                string? expected = finding.TargetSha256 ?? finding.Sha256;
                if (finding.Target.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) && Validation.IsHexSha256(expected) &&
                    string.Equals(await HashAsync(finding.Target, report, token), expected, StringComparison.OrdinalIgnoreCase))
                {
                    report.Findings.Add(finding);
                    Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.04") + finding.Target);
                }
                else Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.05") + finding.Target);
            }
            else if (finding.SuggestedActions.Contains(SuggestedActionKind.QuarantineDirectory))
            {
                try
                {
                    if (!Validation.IsSafeExactTarget(finding.Target) || !ContentDiscovery.IsLocalSafePath(finding.Target) ||
                        RelatedArtifactReader.IsProtected(finding.Target) || !Directory.Exists(finding.Target))
                        throw MessageExceptions.Create(MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.06"), sourceText => new InvalidDataException(sourceText));
                    string? expected = finding.TargetSha256 ?? finding.Sha256;
                    if (expected is not null && (!Validation.IsHexSha256(expected) ||
                        !expected.Equals(await RelatedDirectoryIdentity.ComputeAsync(finding.Target, token), StringComparison.OrdinalIgnoreCase)))
                        throw MessageExceptions.Create(MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.07"), sourceText => new InvalidDataException(sourceText));
                    report.Findings.Add(finding);
                    Note(report, expected is null ? MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.08") + finding.Target :
                        MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.09") + finding.Target);
                }
                catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or Win32Exception)
                { Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.10") + finding.Target + "，" + MessageExceptions.Describe(ex)); }
            }
            else if (!IsRelation(finding) && !finding.SuggestedActions.Contains(SuggestedActionKind.QuarantineFile) &&
                     !finding.SuggestedActions.Contains(SuggestedActionKind.QuarantineDirectory)) report.Findings.Add(finding);
        }

        // Validate selected identity first. A newer report is not permission to silently adopt a changed selected snapshot.
        foreach (Finding finding in selected)
        {
            string? path = RelatedArtifactRelations.FilePath(finding);
            string? expected = RelatedArtifactRelations.FileHash(finding);
            if (path is null || !candidates.Contains(path)) continue;
            if (expected is null && RemediationEvidencePolicy.CanRemediate(finding) && finding.SuggestedActions.Contains(SuggestedActionKind.QuarantineFile))
            { _blockedPaths.Add(path); Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.11") + path); }
            else if (expected is not null)
            {
                string? actual = await HashAsync(path, report, token);
                if (actual is null) { _blockedPaths.Add(path); Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.12") + path); }
                else if (!actual.Equals(expected, StringComparison.OrdinalIgnoreCase))
                { _blockedPaths.Add(path); Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.13") + path); }
            }
        }

        if (SteamSecurityScanner.IsCurrentUserReport(input))
        {
            if (report.Findings.Any(finding =>
                finding.ConfigurationKind is SteamConfigurationRepair.UiFile or SteamConfigurationRepair.PackageRestore ||
                finding.RuleId is "STEAM-UI-LOOPBACK-SCRIPT" or "STEAM-UI-EXTERNAL-SCRIPT" or "STEAM-UI-SEMANTIC-TAMPERING" or "STEAM-UI-CSS-SUPPRESSION" or "STEAM-CLIENT-BINARY-TAMPERED"))
            {
                _installedFamilyScope = true;
                familyLayout ??= layout ?? SteamLocator.Discover();
                await AddInstalledFamilyPeersAsync(candidates, familyLayout, residentDirectory, report, token);
            }
            foreach (Finding seed in selected)
            {
                string? role = SteamAlertInstallation.InstalledSeedRole(seed, _known, rules);
                if (role is null) continue;
                string seedPath = Path.GetFullPath(seed.RelatedFilePath ?? seed.Target);
                if (_blockedPaths.Contains(seedPath) || !_lockedIdentities.TryGetValue(seedPath, out var identity) ||
                    !identity.Hash.Equals(RelatedArtifactRelations.FileHash(seed), StringComparison.OrdinalIgnoreCase)) continue;
                bool embeddedSeed = IsEmbeddedSeed(seed);
                if (embeddedSeed && ReadEmbeddedProof(seedPath, identity.Hash) is null) continue;
                familyLayout ??= layout ?? SteamLocator.Discover();
                // 已通过内嵌证据复核的宿主按内嵌规则界定安装范围，以覆盖驻留目录顶层 .exe.bak/.exe.old/.new.exe 与 cache\new.exe。
                if (!SteamAlertInstallation.IsInstalled(embeddedSeed ? SteamAlertEmbeddedEvidence.RuleId : role, seedPath, familyLayout,
                    residentDirectory, _updaterDirectory, _deskMateDirectory, _cachesDirectory, rules, _folderOverrides)) continue;
                _installedFamilyScope = true;
                await AddInstalledFamilyPeersAsync(candidates, familyLayout, residentDirectory, report, token);
                await AddInstalledScriptPeersAsync(candidates, report, token);
                report.AddScopeNote(MessageText.Create("SteamAlert.Plan.ModSources"));
                break;
            }
        }

        foreach (string path in candidates)
        {
            token.ThrowIfCancellationRequested();
            if (_blockedPaths.Contains(path)) continue;
            Finding[] sources = _previous.Where(f => HasFileIdentity(f) &&
                RelatedArtifactRelations.SamePath(f.Target, path)).ToArray();
            string? hash = await HashAsync(path, report, token);
            if (hash is null) continue;
            // Conflicting prior actionable snapshots require a fresh user selection, not cherry-picking the latest match.
            if (sources.Where(RelatedArtifactRelations.IsFileEvidence).Any(f =>
                !string.Equals(RelatedArtifactRelations.FileHash(f), hash, StringComparison.OrdinalIgnoreCase)))
            { _blockedPaths.Add(path); Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.14") + path); continue; }
            Finding? source = sources.Where(f => string.Equals(RelatedArtifactRelations.FileHash(f), hash, StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(IsActionableFileSource).ThenByDescending(f => f.Score).FirstOrDefault();
            if (source is null && !_known.ContainsKey(hash) &&
                !(IsEmbeddedProofCandidatePath(path) && ReadEmbeddedProof(path, hash) is not null))
            { Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.15") + path); continue; }
            Finding? current = RegisterVerifiedFileFinding(path, hash, source);
            if (current is not null && (RemediationEvidencePolicy.CanRemediate(current) || !report.Findings.Any(f => f.Id == source?.Id)))
                report.Findings.Add(current);
        }

        await CollectUpdateHandoffFilesAsync(candidates, report, token);

        if (familyLayout is not null && SteamSecurityScanner.IsCurrentUserReport(input) &&
            _proofs.Values.Any(f => SteamAlertInstallation.IsFamilyFile(f, _known, rules) &&
                SteamAlertInstallation.IsInstalled(f.RuleId, f.Target, familyLayout, residentDirectory, _updaterDirectory, _deskMateDirectory, _cachesDirectory, rules, _folderOverrides)))
        {
            ScanReport scripts = new();
            foreach (string steamRoot in familyLayout.SteamRoots)
                await new SteamSecurityScanner(rules).ScanSteamUiAsync(steamRoot, scripts, token);
            foreach (Finding repair in scripts.Findings.Where(f =>
                (f.ConfigurationKind is SteamConfigurationRepair.UiFile or SteamConfigurationRepair.PackageRestore ||
                 f.RuleId is "STEAM-UI-EXTERNAL-SCRIPT" or "STEAM-UI-SEMANTIC-TAMPERING" or "STEAM-UI-CSS-SUPPRESSION") &&
                !_blockedPaths.Contains(Path.GetFullPath(f.Target))))
                if (!report.Findings.Any(f =>
                    (f.ConfigurationKind is SteamConfigurationRepair.UiFile or SteamConfigurationRepair.PackageRestore ||
                     f.RuleId is "STEAM-UI-EXTERNAL-SCRIPT" or "STEAM-UI-SEMANTIC-TAMPERING" or "STEAM-UI-CSS-SUPPRESSION") &&
                    RelatedArtifactRelations.SamePath(f.Target, repair.Target)))
                    report.Findings.Add(repair);
            foreach (MessageText note in scripts.CoverageTexts)
            {
                // 正常完成的 UI 语义统计信息归入 ScopeNotes，避免污染覆盖缺口说明与 preparationNotes。
                if (scripts.Coverage == ScanCoverage.Complete &&
                    note.Message?.MessageId == "Backend.Core.SteamSecurityScanner.ScanSteamUiAsync.15")
                    report.AddScopeNote(note);
                else
                    Note(report, note);
            }
        }

        if (familyLayout is not null && _proofs.Values.Any(f => SteamAlertInstallation.FamilyRole(f.RuleId, rules) == SteamAlertInstallation.ResidentRule &&
            SteamAlertInstallation.IsInstalled(f.RuleId, f.Target, familyLayout, residentDirectory, _updaterDirectory, _deskMateDirectory, _cachesDirectory, rules, _folderOverrides)))
            foreach (string patch in _previous.Where(f => f.RuleId == "STEAM-UI-LOOPBACK-SCRIPT" && f.ReasonCode == "SteamAlertResidentCorrelated" &&
                f.Category == FindingCategory.Steam && ContentDiscovery.IsLocalSafePath(f.Target) &&
                familyLayout.SteamRoots.Any(root => ContentDiscovery.IsWithin(f.Target, Path.Combine(root, "steamui")) ||
                    ContentDiscovery.IsWithin(f.Target, Path.Combine(root, "clientui")))).Select(f => f.Target)
                .Distinct(StringComparer.OrdinalIgnoreCase).Take(8))
                report.AddScopeNote(MessageText.Create("SteamAlert.Plan.ClientPatch", patch));

        if (_liveProbeMode == LiveAssociationProbeMode.HostLive)
        {
            if (_proofs.Count > 0)
            {
                await CollectRunAsync(report, token);
                await CollectTasksAsync(report, token);
                await CollectServicesAsync(report, token);
            }
            if (_proofs.Count > 0 || _observations.Count > 0) await CollectProcessesAsync(null, report, token);
        }
        foreach (Finding finding in selected.Where(f => RemediationEvidencePolicy.CanRemediate(f) && IsRelation(f)))
            if (!report.Findings.Any(f => RemediationEvidencePolicy.CanRemediate(f) && (f.Id == finding.Id || SameEntry(f, finding))))
            {
                if (!await PreserveOrphanEntryAsync(finding, report, token))
                    Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.19") + finding.Target);
            }
        report.Findings.RemoveAll(finding =>
            (finding.ConfigurationKind is SteamConfigurationRepair.UiFile or SteamConfigurationRepair.PackageRestore ||
             finding.RuleId is "STEAM-UI-EXTERNAL-SCRIPT" or "STEAM-UI-SEMANTIC-TAMPERING" or "STEAM-UI-CSS-SUPPRESSION" or "STEAM-CLIENT-BINARY-TAMPERED") &&
            _blockedPaths.Contains(Path.GetFullPath(finding.Target)));
        report.AddScopeNote(MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.20"));
        candidates.ExceptWith(_blockedPaths);
        return new(report.Findings.DistinctBy(f => f.Id).ToArray(), candidates.ToArray(), report.CoverageNotes.Distinct().ToArray())
        {
            VerificationBytesRead = _relatedBytesHashed,
            LiveAssociationChecksComplete = _proofs.Count > 0 && _liveAssociationChecksComplete,
            ObservedProgramImages = _observedProgramImages.ToArray(),
            ScopeNotes = report.ScopeNotes.ToArray(),
            ScopeNoteMessages = report.ScopeNoteMessages,
            NoteMessages = DisplayMessageMap.FromTexts(report.CoverageTexts.DistinctBy(text => text.OriginalText))
        };
    }

    private bool MatchesProof(string path, string hash) => _proofs.TryGetValue(Path.GetFullPath(path), out Finding? finding) &&
        string.Equals(RelatedArtifactRelations.FileHash(finding), hash, StringComparison.OrdinalIgnoreCase);

    private static bool IsTokenCooccurrenceOnly(Finding finding) => RemediationEvidencePolicy.IsReviewOnlyEvidence(finding);

    private static bool IsActionableFileSource(Finding finding) =>
        RelatedArtifactRelations.IsFileEvidence(finding) && !IsTokenCooccurrenceOnly(finding);

    private static bool HasFileIdentity(Finding finding) =>
        finding.Category is FindingCategory.File or FindingCategory.Archive or FindingCategory.Steam &&
        !IsRelation(finding) && Validation.IsHexSha256(RelatedArtifactRelations.FileHash(finding));

    // The caller has rehashed a locked file. Identity alone does not promote a review observation
    // into an executable proof, including legacy reports that gave token cooccurrence 90 points.
    internal Finding? RegisterVerifiedFileFinding(string path, string hash, Finding? source)
    {
        if (!Validation.IsHexSha256(hash) || source is not null &&
            (!HasFileIdentity(source) || !RelatedArtifactRelations.SamePath(source.Target, path) ||
             !string.Equals(RelatedArtifactRelations.FileHash(source), hash, StringComparison.OrdinalIgnoreCase))) return null;
        bool known = _known.TryGetValue(hash, out HashRule? knownRule);
        bool requestsEmbedded = !known && (source?.RuleId == SteamAlertEmbeddedEvidence.RuleId ||
            source is null && IsEmbeddedProofCandidatePath(path));
        bool requestsStandaloneCore = !known && !requestsEmbedded &&
            source?.RuleId == SteamAlertEmbeddedEvidence.StandaloneCoreRuleId;
        SteamAlertEmbeddedProof? embedded = requestsEmbedded ? ReadEmbeddedProof(path, hash) : null;
        SteamAlertEmbeddedProof? standaloneCore = requestsStandaloneCore ? ReadStandaloneCoreProof(path, hash) : null;
        if (requestsEmbedded && embedded is null || requestsStandaloneCore && standaloneCore is null ||
            source is null && !known && embedded is null) return null;
        bool actionable = known || embedded is not null || standaloneCore is not null || source is not null && IsActionableFileSource(source);
        bool tokenOnly = !known && source is not null && IsTokenCooccurrenceOnly(source) &&
            !RemediationEvidencePolicy.IsBehaviorObservation(source.RuleId);
        Finding current = new()
        {
            // A fresh exact-hash match is independent evidence, not a revival of a retired
            // token-only rule or its historical reason code.
            RuleId = known ? (string.IsNullOrEmpty(knownRule!.Id) ? "RELATION-KNOWN-HASH" : knownRule.Id)
                : embedded is not null ? SteamAlertEmbeddedEvidence.RuleId
                : standaloneCore is not null ? SteamAlertEmbeddedEvidence.StandaloneCoreRuleId
                : source!.RuleId,
            Category = FindingCategory.File,
            Severity = known || embedded is not null || standaloneCore is not null ? FindingSeverity.Critical : tokenOnly ? FindingSeverity.Medium : source!.Severity,
            Score = known || embedded is not null || standaloneCore is not null ? 100 : tokenOnly ? Math.Min(source!.Score, 45) : source!.Score,
            TitleText = known ? MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.16")
                : embedded is not null ? MessageText.Create("Scan.ManagedEmbedded.Host.Title")
                : standaloneCore is not null ? MessageText.Create("Scan.ManagedEmbedded.Core.Title")
                : source!.TitleText,
            DescriptionText = actionable ? MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.17") : source!.DescriptionText,
            ReasonCode = known ? null
                : embedded is not null ? SteamAlertEmbeddedEvidence.ReasonCode
                : standaloneCore is not null ? SteamAlertEmbeddedEvidence.StandaloneCoreReasonCode
                : tokenOnly ? "ScriptTokenCooccurrenceOnly" : source?.ReasonCode,
            Target = path,
            Sha256 = hash,
            TargetSha256 = hash,
            ContentPath = known || embedded is not null || standaloneCore is not null ? path : source?.ContentPath,
            EvidenceText = known ? MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.18")
                : embedded is not null ? MessageText.Create("Scan.ManagedEmbedded.Host.Evidence", embedded.ResourceName, embedded.PayloadSha256)
                : standaloneCore is not null ? MessageText.Create("Scan.ManagedEmbedded.Core.Evidence", standaloneCore.PayloadSha256)
                : source!.EvidenceText,
            IsKnownMalware = known,
            CanRemediate = actionable,
            SuggestedActions = actionable ? [SuggestedActionKind.QuarantineFile] : [SuggestedActionKind.ReviewOnly]
        };
        string fullPath = Path.GetFullPath(path);
        if (actionable) { _proofs[fullPath] = current; _observations.Remove(fullPath); }
        else { _observations[fullPath] = current; _proofs.Remove(fullPath); }
        return current;
    }

    private bool MatchesObservation(string path, string hash) => _observations.TryGetValue(Path.GetFullPath(path), out Finding? finding) &&
        string.Equals(RelatedArtifactRelations.FileHash(finding), hash, StringComparison.OrdinalIgnoreCase);
    private int ProofScore(string path, string hash) => _known.ContainsKey(hash) ? 100 : _proofs.GetValueOrDefault(Path.GetFullPath(path))?.Score ?? 0;
    private string? BoundReason(string path, string hash) => MatchesProof(path, hash) &&
        _proofs[Path.GetFullPath(path)].RuleId == SteamAlertEmbeddedEvidence.RuleId ? SteamAlertEmbeddedEvidence.ReasonCode : null;
    private bool CanCloseEntry(string path, string hash, string command, bool allowPatcher, bool allowEmbedded = false) =>
        _known.ContainsKey(hash) && (!SteamAlertInstallation.IsScriptHash(hash, rules) || IsDirectScriptCommand(command, path)) ||
        allowPatcher && _proofs.TryGetValue(Path.GetFullPath(path), out Finding? proof) &&
        (RelatedArtifactRelations.SupportsHeuristicEntry(proof) || allowEmbedded && RelatedArtifactRelations.SupportsBoundEntry(proof, _residentDirectory, _deskMateDirectory)) &&
        BoundContentEvidence.IsDirectInvocation(Environment.ExpandEnvironmentVariables(command), path);

    /// <summary>仅在内置或声明式驻留目录顶层宿主载荷（含 .exe.bak/.exe.old/.new.exe）、更新器 cache\new.exe 或 Caches\cs_* 上尝试内嵌核心证据；位置只是前提，仍须通过逐字节复核。</summary>
    private bool IsEmbeddedProofCandidatePath(string path) =>
        SteamAlertInstallation.IsInstalledResidentPayloadPath(path, _residentDirectory, _deskMateDirectory, _updaterDirectory, rules, _folderOverrides) ||
        SteamAlertInstallation.IsResurrectionCachePath(path, _residentDirectory, _updaterDirectory, _cachesDirectory);

    /// <summary>判定发现项是否以内嵌核心宿主证据作为家族种子（文件本身或其绑定的自启动/进程关联）。</summary>
    private static bool IsEmbeddedSeed(Finding finding) =>
        finding.RuleId == SteamAlertEmbeddedEvidence.RuleId || finding.ReasonCode == SteamAlertEmbeddedEvidence.ReasonCode;

    private async Task AddInstalledFamilyPeersAsync(HashSet<string> candidates, SteamLayout familyLayout,
        string residentDirectory, ScanReport report, CancellationToken token)
    {
        foreach (string targetRole in SteamAlertInstallation.FamilyRoles)
            foreach (string peer in SteamAlertInstallation.ProbePaths(targetRole, familyLayout, residentDirectory, _updaterDirectory, _deskMateDirectory))
            {
                token.ThrowIfCancellationRequested();
                if (candidates.Contains(peer) || !File.Exists(peer)) continue;
                if (candidates.Count >= 64)
                { Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.03")); break; }
                string? hash = await HashAsync(peer, report, token);
                if (hash is not null && MatchesFamilyRole(peer, hash, targetRole))
                    candidates.Add(peer);
            }
        // 重编译宿主可能改名：非递归复核内置与声明式驻留目录顶层 .exe/.exe.bak/.exe.old/.new.exe，仅已知哈希或独立内嵌证据通过者纳入，其余静默跳过。
        foreach (string payloadPeer in SteamAlertInstallation.DiscoverResidentPayloadPaths(residentDirectory, _updaterDirectory, _deskMateDirectory, rules, _folderOverrides))
        {
            token.ThrowIfCancellationRequested();
            if (candidates.Contains(payloadPeer) || _blockedPaths.Contains(payloadPeer) || !File.Exists(payloadPeer)) continue;
            if (candidates.Count >= 64)
            { Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.03")); break; }
            string? hash = await HashAsync(payloadPeer, report, token);
            if (hash is not null && MatchesFamilyRole(payloadPeer, hash, SteamAlertInstallation.ResidentRule))
                candidates.Add(payloadPeer);
        }
        foreach (string cachePeer in SteamAlertInstallation.DiscoverResurrectionCachePaths(residentDirectory, _updaterDirectory, _cachesDirectory))
        {
            token.ThrowIfCancellationRequested();
            string peer = Path.GetFullPath(cachePeer);
            if (candidates.Contains(peer) || !File.Exists(peer)) continue;
            if (candidates.Count >= 64)
            { Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.03")); break; }
            string? hash = await HashAsync(peer, report, token);
            if (hash is not null && MatchesFamilyRole(peer, hash, SteamAlertInstallation.ResidentRule))
                candidates.Add(peer);
        }
        foreach (Finding peer in SteamAlertInstallation.InstalledPeers(_previous, _known, familyLayout, residentDirectory, _updaterDirectory, _deskMateDirectory, _cachesDirectory, rules, _folderOverrides))
        {
            string peerPath = Path.GetFullPath(peer.Target);
            if (candidates.Count >= 64 && !candidates.Contains(peerPath))
            { Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.ExpandCoreAsync.03")); break; }
            candidates.Add(peerPath);
        }
    }

    private bool MatchesFamilyRole(string path, string hash, string role) =>
        _known.TryGetValue(hash, out HashRule? rule) && SteamAlertInstallation.FamilyRole(rule.Id, rules) == role ||
        role == SteamAlertInstallation.ResidentRule && IsEmbeddedProofCandidatePath(path) &&
        ReadEmbeddedProof(path, hash) is not null;

    private SteamAlertEmbeddedProof? ReadEmbeddedProof(string path, string hash)
    {
        try
        {
            if (_lockedIdentities.TryGetValue(Path.GetFullPath(path), out var locked))
                return locked.Hash.Equals(hash, StringComparison.OrdinalIgnoreCase) ? SteamAlertEmbeddedEvidence.Inspect(locked.Stream, rules) : null;
            using FileStream stream = RelatedArtifactReader.Open(path);
            if (stream.Length > SteamAlertEmbeddedEvidence.MaximumBytes || stream.Length > _verificationByteLimit - _relatedBytesHashed) return null;
            _relatedBytesHashed += stream.Length;
            string current = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(stream));
            if (!current.Equals(hash, StringComparison.OrdinalIgnoreCase)) return null;
            stream.Position = 0;
            return SteamAlertEmbeddedEvidence.Inspect(stream, rules);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or Win32Exception) { return null; }
    }

    private SteamAlertEmbeddedProof? ReadStandaloneCoreProof(string path, string hash)
    {
        try
        {
            if (_lockedIdentities.TryGetValue(Path.GetFullPath(path), out var locked))
                return locked.Hash.Equals(hash, StringComparison.OrdinalIgnoreCase)
                    ? SteamAlertEmbeddedEvidence.InspectStandaloneCore(locked.Stream, rules) : null;
            using FileStream stream = RelatedArtifactReader.Open(path);
            if (stream.Length > SteamAlertEmbeddedEvidence.MaximumBytes || stream.Length > _verificationByteLimit - _relatedBytesHashed) return null;
            _relatedBytesHashed += stream.Length;
            string current = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(stream));
            if (!current.Equals(hash, StringComparison.OrdinalIgnoreCase)) return null;
            stream.Position = 0;
            return SteamAlertEmbeddedEvidence.InspectStandaloneCore(stream, rules);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or Win32Exception) { return null; }
    }

    private static bool IsTask(Finding finding) => finding.SuggestedActions.Contains(SuggestedActionKind.RemoveScheduledTask) ||
        finding.RuleId.StartsWith("PERSISTENCE-TASK", StringComparison.Ordinal);
    private static bool IsRelation(Finding finding) => finding.RelatedFilePath is not null || finding.ProcessId is not null ||
        finding.RegistryKey is not null || IsTask(finding) || finding.RuleId.StartsWith("PERSISTENCE-SERVICE", StringComparison.Ordinal);

    private static bool SameEntry(Finding left, Finding right)
    {
        if (left.ProcessId is not null || right.ProcessId is not null) return left.ProcessId == right.ProcessId;
        if (left.RegistryKey is not null || right.RegistryKey is not null)
            return string.Equals(left.RegistryHive, right.RegistryHive, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(left.RegistryView, right.RegistryView, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(left.RegistryKey, right.RegistryKey, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(left.RegistryValueName, right.RegistryValueName, StringComparison.OrdinalIgnoreCase);
        if (IsTask(left) || IsTask(right)) return IsTask(left) && IsTask(right) &&
            Validation.TryNormalizeScheduledTaskName(left.Target, out string l) && Validation.TryNormalizeScheduledTaskName(right.Target, out string r) && l.Equals(r, StringComparison.OrdinalIgnoreCase);
        return left.RuleId.StartsWith("PERSISTENCE-SERVICE", StringComparison.Ordinal) &&
            right.RuleId.StartsWith("PERSISTENCE-SERVICE", StringComparison.Ordinal) && string.Equals(left.Target, right.Target, StringComparison.OrdinalIgnoreCase);
    }

    private void AddCurrent(Finding finding, ScanReport report)
    {
        foreach (Finding old in _previous.Where(old => SameEntry(old, finding)))
        {
            bool changed = old.RegistryKey is not null && !string.Equals(old.Target, finding.Target, StringComparison.Ordinal) ||
                old.Sha256 is not null && !string.Equals(old.Sha256, finding.Sha256, StringComparison.OrdinalIgnoreCase) ||
                !IsTask(old) && old.ConfigurationSnapshot is not null && !string.Equals(old.ConfigurationSnapshot, finding.ConfigurationSnapshot, StringComparison.Ordinal) ||
                old.ConfigurationKind is not null && !string.Equals(old.ConfigurationKind, finding.ConfigurationKind, StringComparison.Ordinal) ||
                old.RelatedFileSha256 is not null && !string.Equals(old.RelatedFileSha256, finding.RelatedFileSha256, StringComparison.OrdinalIgnoreCase) ||
                old.ProcessId is not null && (old.ProcessStartedAtUtc != finding.ProcessStartedAtUtc || !RelatedArtifactRelations.SamePath(old.Target, finding.Target));
            if (changed) { Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.AddCurrent.01") + finding.Target); return; }
        }
        report.Findings.Add(finding);
        if (!RemediationEvidencePolicy.CanRemediate(finding) && finding.ReasonCode != "RelatedFileObservationOnly")
            Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.AddCurrent.02") + finding.Target);
    }

    private async Task<bool> PreserveOrphanEntryAsync(Finding finding, ScanReport report, CancellationToken token)
    {
        // This is the existing explicit name allowlist, not a new content-based authority.
        // Never remove a supplied related-file binding just because its target changed or disappeared.
        if (finding.RelatedFilePath is not null) return false;
        try
        {
            Finding? fresh = null;
            if (IsTask(finding) && Validation.IsHexSha256(finding.Sha256))
            {
                RelatedTaskSnapshot snapshot = await RelatedTaskSnapshotReader.ReadAsync(finding.Target, token);
                fresh = new Finding { Target = snapshot.TaskName, Sha256 = snapshot.Sha256, RuleId = "PERSISTENCE-TASK-KNOWN" };
            }
            else if (finding.RegistryHive is "HKCU" or "HKLM" &&
                     finding.RegistryKey is @"Software\Microsoft\Windows\CurrentVersion\Run" or @"Software\Microsoft\Windows\CurrentVersion\RunOnce" &&
                     finding.RegistryView is "Default" or "Registry32" or "Registry64" && finding.RegistryValueName is { } name)
            {
                using RegistryKey baseKey = RegistryKey.OpenBaseKey(finding.RegistryHive == "HKCU" ? RegistryHive.CurrentUser : RegistryHive.LocalMachine,
                    Enum.Parse<RegistryView>(finding.RegistryView));
                using RegistryKey? key = baseKey.OpenSubKey(finding.RegistryKey);
                if (key?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string current)
                    fresh = new Finding
                    {
                        Target = current,
                        RegistryHive = finding.RegistryHive,
                        RegistryView = finding.RegistryView,
                        RegistryKey = finding.RegistryKey,
                        RegistryValueName = name
                    };
            }
            Finding? preserved = fresh is null ? null : PreserveAllowlistedSnapshot(finding, fresh);
            if (preserved is null) return false;
            report.Findings.Add(preserved);
            Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.PreserveOrphanEntryAsync.01") + finding.Target);
            return true;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or Win32Exception or XmlException or System.Security.SecurityException)
        { Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.PreserveOrphanEntryAsync.02") + finding.Target); return false; }
    }

    internal Finding? PreserveAllowlistedSnapshot(Finding previous, Finding fresh)
    {
        if (!RemediationEvidencePolicy.CanRemediate(previous) || previous.RelatedFilePath is not null || !SameEntry(previous, fresh)) return null;
        bool task = IsTask(previous);
        bool allowed = task
            ? Validation.IsHexSha256(previous.Sha256) && string.Equals(previous.Sha256, fresh.Sha256, StringComparison.OrdinalIgnoreCase) &&
              Validation.TryNormalizeScheduledTaskName(previous.Target, out string taskName) && rules.KnownTaskNames.Any(n =>
                  Validation.TryNormalizeScheduledTaskName(n, out string known) && taskName.Equals(known, StringComparison.OrdinalIgnoreCase))
            : previous.RegistryValueName is { } name && rules.KnownRunValueNames.Contains(name, StringComparer.OrdinalIgnoreCase) &&
              string.Equals(previous.Target, fresh.Target, StringComparison.Ordinal);
        if (!allowed) return null;
        return new Finding
        {
            RuleId = previous.RuleId,
            Category = FindingCategory.Persistence,
            Severity = previous.Severity,
            Score = previous.Score,
            TitleText = MessageText.Create("Backend.Core.RelatedArtifactExpansion.PreserveAllowlistedSnapshot.01"),
            DescriptionText = MessageText.Create("Backend.Core.RelatedArtifactExpansion.PreserveAllowlistedSnapshot.02"),
            Target = previous.Target,
            Sha256 = previous.Sha256,
            ConfigurationSnapshot = previous.ConfigurationSnapshot,
            RegistryHive = previous.RegistryHive,
            RegistryView = previous.RegistryView,
            RegistryKey = previous.RegistryKey,
            RegistryValueName = previous.RegistryValueName,
            IsKnownMalware = false,
            CanRemediate = true,
            SuggestedActions = [task ? SuggestedActionKind.RemoveScheduledTask : SuggestedActionKind.RemoveRegistryValue]
        };
    }

    private bool HasPotentialLoadedModuleTargets()
    {
        foreach (string path in _proofs.Keys.Concat(_observations.Keys).Distinct(StringComparer.OrdinalIgnoreCase))
            if (HasPeSignature(path)) return true;
        return false;
    }

    private bool HasPeSignature(string path)
    {
        try
        {
            string fullPath = Path.GetFullPath(path);
            Span<byte> header = stackalloc byte[2];
            if (_lockedIdentities.TryGetValue(fullPath, out var locked))
            {
                long previous = locked.Stream.Position;
                try
                {
                    locked.Stream.Position = 0;
                    int read = locked.Stream.Read(header);
                    return read == 2 && header[0] == 0x4D && header[1] == 0x5A;
                }
                finally { locked.Stream.Position = previous; }
            }
            using FileStream stream = RelatedArtifactReader.Open(fullPath);
            int count = stream.Read(header);
            return count == 2 && header[0] == 0x4D && header[1] == 0x5A;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception or ArgumentException or NotSupportedException)
        {
            return true;
        }
    }

    private async Task CollectProcessesAsync(SteamLayout? layout, ScanReport report, CancellationToken token)
    {
        // System PowerShell is handled only by the exact script-bound branch. The general
        // module scan below retains its Windows/protected-directory exclusion.
        await CollectScriptHostsAsync(report, token);
        await CollectHandoffHostsAsync(report, token);
        MessageText processScope = MessageText.Create("Backend.Core.RelatedArtifactExpansion.CollectProcessesAsync.01");
        if (!report.ScopeNotes.Contains(processScope)) report.AddScopeNote(processScope);
        bool needModuleScan = !_closureOnly || HasPotentialLoadedModuleTargets();
        Process[] processes = Process.GetProcesses();
        HashSet<string> targetProcessNames = _proofs.Keys.Where(path => path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            .Select(path => Path.GetFileNameWithoutExtension(path)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        HashSet<int> selectedProcessIds = _previous.Where(f => f.ProcessId.HasValue &&
            (_proofs.ContainsKey(f.Target) || f.RelatedFilePath is { } path && _proofs.ContainsKey(path)))
            .Select(f => f.ProcessId!.Value).ToHashSet();
        int inaccessible = 0, modules = 0;
        try
        {
            if (processes.Length > 4096)
            {
                _liveAssociationChecksComplete = false;
                Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.CollectProcessesAsync.02"));
            }
            for (int index = 0; index < Math.Min(processes.Length, 4096); index++)
            {
                Process process = processes[index];
                token.ThrowIfCancellationRequested();
                bool imageHint = selectedProcessIds.Contains(process.Id);
                bool relevant = _previous.Any(f => f.ProcessId == process.Id);
                try
                {
                    if (process.Id <= 4 || process.Id == Environment.ProcessId) continue;
                    string name = process.ProcessName;
                    imageHint |= targetProcessNames.Contains(name);
                    relevant |= imageHint || rules.KnownProcessNames.Contains(name + ".exe", StringComparer.OrdinalIgnoreCase) ||
                        name.Equals("steam", StringComparison.OrdinalIgnoreCase) || name.Equals("steamwebhelper", StringComparison.OrdinalIgnoreCase) ||
                        report.CandidateRoots.Any(p => Path.GetFileNameWithoutExtension(p).Equals(name, StringComparison.OrdinalIgnoreCase));
                    RelatedProcessRead processInfo = WindowsRelatedComponentDataSource.ReadProcess(process.Id);
                    if (processInfo.Status != DiagnosticReadStatus.Complete || string.IsNullOrEmpty(processInfo.ImagePath))
                    {
                        if (processInfo.Status == DiagnosticReadStatus.NotPresent || process.HasExited) continue;
                        if (relevant) inaccessible++;
                        if (imageHint) _liveAssociationChecksComplete = false;
                        continue;
                    }
                    string host = processInfo.ImagePath;
                    if (!ContentDiscovery.IsLocalSafePath(host))
                    {
                        if (imageHint) _liveAssociationChecksComplete = false;
                        continue;
                    }
                    string fullHost = Path.GetFullPath(host);
                    if (_closureOnly && _proofs.ContainsKey(fullHost)) _observedProgramImages.Add(host);
                    relevant |= _proofs.ContainsKey(fullHost) || layout is not null &&
                        (layout.SteamRoots.Any(root => ContentDiscovery.IsWithin(host, root)) ||
                        layout.Games.Any(g => ContentDiscovery.IsWithin(host, g.Directory)) || ContentDiscovery.IsWorkshopContentPath(host) ||
                        report.CandidateRoots.Any(root => RelatedArtifactRelations.SamePath(host, root) || ContentDiscovery.IsWithin(host, root)));
                    if (RelatedArtifactReader.IsProtected(host)) continue; // Expected scope exclusion, never a scan failure.
                    if (!_closureOnly && !relevant) continue;
                    DateTimeOffset start = processInfo.StartedAtUtc ?? process.StartTime.ToUniversalTime();
                    if (!needModuleScan)
                    {
                        if (!_proofs.ContainsKey(fullHost) && !_observations.ContainsKey(fullHost)) continue;
                        string? hostHash = await HashAsync(host, report, token);
                        if (hostHash is null || !(_known.ContainsKey(hostHash) || MatchesProof(host, hostHash) || MatchesObservation(host, hostHash))) continue;
                        RelatedProcessRead current = WindowsRelatedComponentDataSource.ReadProcess(process.Id);
                        if (current.Status != DiagnosticReadStatus.Complete || current.StartedAtUtc != start ||
                            !RelatedArtifactRelations.SamePath(current.ImagePath, host)) continue;
                        Finding? related = CreateProcessAssociation(host, hostHash, host, hostHash, process.Id, start);
                        if (related is not null) AddCurrent(related, report);
                        continue;
                    }
                    foreach (ProcessModule module in process.Modules)
                    {
                        token.ThrowIfCancellationRequested();
                        if (++modules > 16384)
                        {
                            Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.CollectProcessesAsync.03"));
                            // An outbound program rule applies to an image, not to every DLL in the machine.
                            // A matching or unreadable remaining image preserves containment even at the module cap.
                            if (RemainingProgramImagePossible(processes.Skip(index).Take(4096 - index), targetProcessNames, selectedProcessIds, token))
                                _liveAssociationChecksComplete = false;
                            return;
                        }
                        string path = module.FileName;
                        if (RelatedArtifactReader.IsProtected(path) || _closureOnly &&
                            !_proofs.ContainsKey(Path.GetFullPath(path)) && !_observations.ContainsKey(Path.GetFullPath(path))) continue;
                        string? hash = await HashAsync(path, report, token);
                        if (hash is null || !(_known.ContainsKey(hash) || MatchesProof(path, hash) || MatchesObservation(path, hash))) continue;
                        relevant = true;
                        string? hostHash = RelatedArtifactRelations.SamePath(host, path) ? hash : await HashAsync(host, report, token);
                        if (hostHash is null || process.HasExited || process.StartTime.ToUniversalTime() != start.UtcDateTime ||
                            !RelatedArtifactRelations.SamePath(process.MainModule?.FileName ?? "", host)) continue;
                        Finding? related = CreateProcessAssociation(host, hostHash, path, hash, process.Id, start);
                        if (related is not null) AddCurrent(related, report);
                    }
                }
                catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or IOException or UnauthorizedAccessException or NotSupportedException)
                {
                    if (relevant) inaccessible++;
                    if (imageHint) _liveAssociationChecksComplete = false;
                }
            }
        }
        finally
        {
            foreach (Process process in processes) process.Dispose();
            if (inaccessible > 0) Note(report, MessageText.Create("Backend.Core.RelatedArtifactExpansion.CollectProcessesAsync.08", (inaccessible)));
        }
    }

    private void NoteLiveAssociationGap(ScanReport report, MessageText detail)
    {
        _liveAssociationChecksComplete = false;
        Note(report, detail);
    }

    internal static bool RemainingProgramImagePossible(IEnumerable<Process> remaining, IReadOnlySet<string> targetNames,
        IReadOnlySet<int> associatedPids, CancellationToken token)
    {
        foreach (Process process in remaining)
        {
            token.ThrowIfCancellationRequested();
            try { if (associatedPids.Contains(process.Id) || targetNames.Contains(process.ProcessName)) return true; }
            catch (InvalidOperationException) { } // The process exited.
            catch (Exception ex) when (ex is Win32Exception or UnauthorizedAccessException or NotSupportedException) { return true; }
        }
        return false;
    }

    internal Finding? CreateProcessAssociation(string host, string hostHash, string path, string hash,
        int processId, DateTimeOffset startedAtUtc, string? residentDirectory = null)
    {
        bool known = _known.ContainsKey(hash);
        if (!Validation.IsHexSha256(hostHash) || !Validation.IsHexSha256(hash) ||
            !(known || MatchesProof(path, hash) || MatchesObservation(path, hash))) return null;
        bool direct = RelatedArtifactRelations.SamePath(host, path);
        if (direct && !hostHash.Equals(hash, StringComparison.OrdinalIgnoreCase)) return null;
        bool strong = known || _proofs.TryGetValue(Path.GetFullPath(path), out Finding? proof) &&
            RelatedArtifactRelations.SupportsBoundEntry(proof, residentDirectory ?? _residentDirectory, residentDirectory is null ? _deskMateDirectory : null);
        bool allowed = known || direct && strong;
        return new Finding
        {
            RuleId = known ? (direct ? "PROCESS-RELATED-IMAGE" : "PROCESS-LOADED-MALWARE") :
                strong ? (direct ? "PROCESS-RELATED-IMAGE" : "PROCESS-LOADED-COMPONENT") : "PROCESS-RELATED-OBSERVATION",
            Category = FindingCategory.Process,
            Severity = known ? FindingSeverity.Critical : strong ? FindingSeverity.High : FindingSeverity.Information,
            Score = strong ? ProofScore(path, hash) : 0,
            TitleText = direct ? MessageText.Create("Backend.Core.RelatedArtifactExpansion.CollectProcessesAsync.04") : MessageText.Create("Backend.Core.RelatedArtifactExpansion.CollectProcessesAsync.05"),
            DescriptionText = MessageText.Create("Backend.Core.RelatedArtifactExpansion.CollectProcessesAsync.06"),
            ReasonCode = strong ? BoundReason(path, hash) : "RelatedFileObservationOnly",
            Target = host,
            Sha256 = hostHash,
            ProcessId = processId,
            ProcessStartedAtUtc = startedAtUtc,
            RelatedFilePath = path,
            RelatedFileSha256 = hash,
            IsKnownMalware = known,
            CanRemediate = allowed,
            AssociationEvidenceTier = strong ? null : RelatedEvidenceTier.Observation,
            EvidenceText = MessageText.Create("Backend.Core.RelatedArtifactExpansion.CollectProcessesAsync.07", processId, host, path),
            SuggestedActions = allowed ? [direct ? SuggestedActionKind.StopProcess : SuggestedActionKind.StopHostProcess] : [SuggestedActionKind.ReviewOnly]
        };
    }

    private static void Note(ScanReport report, MessageText note)
    {
        if (report.CoverageNotes.Count < 256 && !report.CoverageNotes.Contains(note.OriginalText)) report.AddCoverageNote(note);
        report.Coverage = ScanCoverage.Partial;
    }
}
