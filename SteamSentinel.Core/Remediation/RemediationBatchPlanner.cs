using System.ComponentModel;
using System.Net.Http;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.Core.Remediation;

/// <summary>Preparation only. Every returned child plan still passes the unchanged Broker limits and identity checks.</summary>
public sealed class RemediationBatchPlanner(RuleSet rules)
{
    private readonly SteamLayout? _steamLayout;
    private readonly string _residentDirectory = SteamAlertInstallation.ResidentDirectory;
    private readonly LiveAssociationProbeMode _liveProbeMode;
    private readonly bool _allowPackageDownload = true;
    private readonly HttpMessageHandler? _packageHttpMessageHandler;
    private readonly Func<string, SafeFileHandle?, SignatureResult>? _verifyExecutableSignature;

    internal RemediationBatchPlanner(RuleSet rules, LiveAssociationProbeMode liveProbeMode) : this(rules) =>
        _liveProbeMode = liveProbeMode;

    internal RemediationBatchPlanner(RuleSet rules, SteamLayout layout, string residentDirectory,
        LiveAssociationProbeMode liveProbeMode = LiveAssociationProbeMode.HostLive) : this(rules)
    {
        _steamLayout = layout;
        _residentDirectory = residentDirectory;
        _liveProbeMode = liveProbeMode;
    }

    /// <summary>供主程序注入已知 Steam 布局、按需分包 CDN 开关与验签桩。</summary>
    public RemediationBatchPlanner(
        RuleSet rules,
        SteamLayout? layout,
        bool allowPackageDownload,
        HttpMessageHandler? packageHttpMessageHandler = null,
        Func<string, SafeFileHandle?, SignatureResult>? verifyExecutableSignature = null)
        : this(rules, layout, allowPackageDownload, packageHttpMessageHandler, verifyExecutableSignature, LiveAssociationProbeMode.HostLive)
    {
    }

    /// <summary>供内部与自测注入已知 Steam 布局、按需分包 CDN 开关、验签桩与关联探测模式。</summary>
    internal RemediationBatchPlanner(
        RuleSet rules,
        SteamLayout? layout,
        bool allowPackageDownload,
        HttpMessageHandler? packageHttpMessageHandler,
        Func<string, SafeFileHandle?, SignatureResult>? verifyExecutableSignature,
        LiveAssociationProbeMode liveProbeMode) : this(rules)
    {
        _steamLayout = layout;
        _liveProbeMode = liveProbeMode;
        _allowPackageDownload = allowPackageDownload;
        _packageHttpMessageHandler = packageHttpMessageHandler;
        _verifyExecutableSignature = verifyExecutableSignature;
    }

    public const int MaximumSelectedFindings = 20000;
    public const long PreparationBatchBytes = 512L * 1024 * 1024;

    public async Task<RemediationBatchSession> PrepareAsync(IEnumerable<Finding> selection, ScanReport original,
        bool blockDomains, Func<IReadOnlyList<string>, CancellationToken, Task<ScanReport>>? inspectCandidates = null,
        IProgress<ScanProgress>? progress = null, CancellationToken token = default,
        bool requestExplicitFileTargets = false,
        RemediationMode remediationMode = RemediationMode.Conservative)
    {
        if (!RemediationModePolicy.IsValid(remediationMode)) throw new ArgumentOutOfRangeException(nameof(remediationMode));
        requestExplicitFileTargets |= remediationMode == RemediationMode.Aggressive;
        Finding[] requested = selection.Take(MaximumSelectedFindings + 1)
            .Select(f => RemediationModePolicy.ProjectFinding(f, remediationMode)).ToArray();
        if (requested.Length > MaximumSelectedFindings) throw MessageExceptions.Create(MessageText.Create("Backend.Core.RemediationBatchPlanner.PrepareAsync.01"), sourceText => new InvalidDataException(sourceText));
        // Keep explicitly requested retired findings in the preview and account for their refusal.
        Finding[] selected = requested.Where(f => f.CanRemediate || RemediationEvidencePolicy.IsReviewOnlyEvidence(f)).ToArray();
        RemediationBatchSession session = new()
        {
            SelectedFindingCount = selected.Length,
            OriginalContentSettings = CloneOptions(original.ContentScanSettings),
            Targets = selected.GroupBy(GoalKey, StringComparer.OrdinalIgnoreCase).Select(g => new RemediationTargetOutcome
            {
                Key = g.Key,
                Target = g.First().Target,
                FindingIds = g.Select(f => f.Id).Distinct().ToList(),
                RequiredActions = g.SelectMany(RequiredActionKeys).Distinct(StringComparer.OrdinalIgnoreCase).ToList()
            }).ToList()
        };
        // Explicit risk choices and typed configuration repairs are independently recaptured by
        // the plan builder. They must not be converted into trusted malware by association scans.
        List<Finding> verified = selected.Where(f => f.UserSelectedRisk ||
            f.SuggestedActions.Contains(SuggestedActionKind.RepairSteamConfiguration)).ToList();
        HashSet<string> retainProgramContainment = new(StringComparer.OrdinalIgnoreCase);
        void RememberLiveAssociations(IEnumerable<Finding> findings)
        {
            foreach (Finding finding in findings.Where(f => f.Category is FindingCategory.Process or FindingCategory.Persistence))
            {
                RememberPath(finding.Target);
                RememberPath(finding.RelatedFilePath);
            }
        }
        void RememberPath(string? path)
        {
            if (path is null || !Path.IsPathFullyQualified(path)) return;
            try { retainProgramContainment.Add(Path.GetFullPath(path)); }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { }
        }
        RememberLiveAssociations(original.Findings.Take(MaximumSelectedFindings));
        MessageTextCollection notes = [];
        void Record(IEnumerable<Finding> findings, IEnumerable<MessageText> details, string reason)
        {
            MessageText[] captured = details.ToArray();
            foreach (MessageText detail in captured) notes.AddText(detail);
            foreach (Finding finding in findings)
                foreach (MessageText detail in captured.Take(5))
                    if (session.PreparationNotes.Count < 4096)
                        session.PreparationNotes.Add(new(finding.Target, reason, detail));
        }
        void RecordAttributed(IReadOnlyList<Finding> findings, IEnumerable<MessageText> details, string reason)
        {
            Dictionary<string, int> addedPerTarget = new(StringComparer.OrdinalIgnoreCase);
            HashSet<string> seenTargetDetails = new(StringComparer.OrdinalIgnoreCase);
            foreach (MessageText detail in details)
            {
                notes.AddText(detail);
                foreach (Finding matched in MatchPreparationNoteTargets(findings, detail.OriginalText))
                {
                    if (session.PreparationNotes.Count >= 4096) continue;
                    string dedupKey = matched.Target + "\0" + detail.OriginalText;
                    if (!seenTargetDetails.Add(dedupKey)) continue;
                    int count = addedPerTarget.GetValueOrDefault(matched.Target);
                    if (count >= 5) continue;
                    addedPerTarget[matched.Target] = count + 1;
                    session.PreparationNotes.Add(new(matched.Target, reason, detail));
                }
            }
        }
        foreach (Finding finding in selected.Where(f => !f.UserSelectedRisk && RemediationEvidencePolicy.IsReviewOnlyEvidence(f)))
            Record([finding], [RemediationEvidencePolicy.ReviewOnlyMessage(finding)], ReasonCodes.ActionsNotIncluded);
        HashSet<string> scopeBlocked = new(StringComparer.Ordinal);
        if (requestExplicitFileTargets)
            foreach (Finding finding in selected.Where(f => f.SuggestedActions.Contains(SuggestedActionKind.QuarantineFile)))
            {
                FileScopeSafetyResult safety = FileScopeSafety.EvaluatePath(finding.Target);
                if (!safety.Allowed && safety.ReasonCode != "NeedsVerification")
                {
                    scopeBlocked.Add(finding.Id);
                    Record([finding], [safety.Message], ReasonCodes.ActionsNotIncluded);
                }
            }
        verified.RemoveAll(f => scopeBlocked.Contains(f.Id));
        // Only the original report was presented for selection. A second inspection may add new peers.
        var excludedResidents = RelatedArtifactRelations.UnselectedResidents(selected, original.Findings, rules);
        List<Finding[]> batches = PackSelection(selected.Where(f => !f.UserSelectedRisk &&
            !f.SuggestedActions.Contains(SuggestedActionKind.RepairSteamConfiguration) &&
            RemediationEvidencePolicy.CanRemediate(f) && !scopeBlocked.Contains(f.Id)).ToArray(), notes, session.PreparationNotes, rules);
        for (int index = 0; index < batches.Count; index++)
        {
            token.ThrowIfCancellationRequested();
            progress?.Report(new(MessageText.Create("Backend.Core.RemediationBatchPlanner.PrepareAsync.02"), MessageText.Create("Backend.Core.RemediationBatchPlanner.PrepareAsync.03", (index + 1), (batches.Count)), index, batches.Count, MessageText.Create("Backend.Core.RemediationBatchPlanner.PrepareAsync.04")));
            using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromMinutes(3));
            try
            {
                RelatedArtifactExpansion expansion = await new RelatedArtifactScanner(rules, _liveProbeMode).ExpandLocalAsync(batches[index], original, timeout.Token,
                    RelatedArtifactScanner.MaximumVerificationBytes, requestExplicitFileTargets, _steamLayout, _residentDirectory,
                    excludedResidents: excludedResidents);
                bool candidateInspectionComplete = true;
                if (inspectCandidates is not null && expansion.CandidatePaths.Count > 0)
                {
                    ScanReport additional = await inspectCandidates(expansion.CandidatePaths, timeout.Token);
                    candidateInspectionComplete = additional.Coverage == ScanCoverage.Complete;
                    RememberLiveAssociations(additional.Findings);
                    ScanReport combined = ScanReportMerger.Merge(original, additional);
                    expansion = await new RelatedArtifactScanner(rules, _liveProbeMode).ExpandLocalAsync(batches[index], combined, timeout.Token,
                        RelatedArtifactScanner.MaximumVerificationBytes, requestExplicitFileTargets, _steamLayout, _residentDirectory,
                        excludedResidents: excludedResidents);
                    RecordAttributed(batches[index], additional.CoverageTexts, ReasonCodes.EvidenceUnavailable);
                }
                verified.AddRange(expansion.Findings.Where(f =>
                    RelatedArtifactRelations.FilePath(f) is not { } path || !excludedResidents.Contains(path)));
                RememberLiveAssociations(expansion.Findings);
                foreach (string path in expansion.ObservedProgramImages) RememberPath(path);
                if (!expansion.LiveAssociationChecksComplete || !candidateInspectionComplete)
                    foreach (Finding finding in expansion.Findings.Where(f => f.Category is FindingCategory.File or FindingCategory.Archive))
                        RememberPath(finding.Target);
                foreach (MessageText detail in expansion.ScopeTexts.Where(text =>
                    text.Message?.MessageId is "SteamAlert.Plan.ModSources" or "SteamAlert.Plan.ClientPatch" or "SteamAlert.Watchdog.PlanScope"))
                    if (!notes.Contains(detail.OriginalText)) notes.AddText(detail);
                RecordAttributed(batches[index], expansion.NoteTexts, ReasonCodes.EvidenceUnavailable);
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested)
            { Record(batches[index], [MessageText.Create("Backend.Core.RemediationBatchPlanner.PrepareAsync.05")], ReasonCodes.ResourceLimit); }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or Win32Exception)
            { Record(batches[index], [MessageText.Create("Backend.Core.RemediationBatchPlanner.PrepareAsync.06") + MessageExceptions.Describe(ex)], ReasonCodes.EvidenceUnavailable); }
        }
        token.ThrowIfCancellationRequested();
        // Live discovery may connect initial batches through a shared host/entry. Regroup ALL verified edges before packing actions.
        List<List<RemediationAction>> actionGroups = [];
        bool needDomains = blockDomains;
        RemediationPlanBuilder planBuilder = _steamLayout is null
            ? new(rules, _allowPackageDownload, _packageHttpMessageHandler, _verifyExecutableSignature)
            : new(rules, _steamLayout, _allowPackageDownload, _packageHttpMessageHandler, _verifyExecutableSignature);
        foreach (Finding finding in verified.Where(f => !f.UserSelectedRisk && RemediationEvidencePolicy.IsReviewOnlyEvidence(f)))
            Record([finding], [RemediationEvidencePolicy.ReviewOnlyMessage(finding)], ReasonCodes.ActionsNotIncluded);
        // Source groups precede Steam configuration/UI repairs. Completed earlier batches are
        // verified before the next runs, and the Broker rechecks live state for every repair.
        foreach (Finding[] group in DependencyGroups(verified.Where(CanPrepare).ToArray(), rules)
            .OrderBy(group => group.Any(f => f.SuggestedActions.Contains(SuggestedActionKind.RepairSteamConfiguration))))
        {
            token.ThrowIfCancellationRequested();
            try
            {
                // Decide after live association discovery. A process or startup entry in the
                // group still needs containment even if the user began with a folder scan.
                bool scannedFilesOnly = original.Mode == ScanMode.Custom && original.Findings.Count <= MaximumSelectedFindings &&
                    original.ContentScanSettings is { CustomRoots.Count: > 0 } settings &&
                    group.All(f => f.Category is FindingCategory.File or FindingCategory.Archive &&
                        !f.UserSelectedRisk && f.SuggestedActions.SequenceEqual([SuggestedActionKind.QuarantineFile]) &&
                        !retainProgramContainment.Contains(Path.GetFullPath(f.Target)) &&
                        settings.CustomRoots.Any(root => IsWithinCustomScanRoot(f.Target, root)));
                RemediationPlan plan = await planBuilder.BuildAsync(Coalesce(group), false, token, allFindings: group,
                    requestExplicitFileTargets: requestExplicitFileTargets, remediationMode: remediationMode,
                    addAutomaticProgramBlock: !scannedFilesOnly);
                needDomains |= plan.Actions.Any(a => a.Type == RemediationActionType.BlockKnownDomains);
                List<RemediationAction> actions = plan.Actions.Where(a => a.Type != RemediationActionType.BlockKnownDomains).ToList();
                if (actions.Count > 0) actionGroups.Add(actions);
            }
            catch (RemediationEvidenceException ex)
            { Record(group, [MessageExceptions.Describe(ex)], ReasonCodes.ActionsNotIncluded); }
            catch (FileRemediationScopeException ex)
            { Record(group, [MessageExceptions.Describe(ex)], ReasonCodes.ActionsNotIncluded); }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or Win32Exception)
            { Record(group, [MessageText.Create("Backend.Core.RemediationBatchPlanner.PrepareAsync.07") + MessageExceptions.Describe(ex)], ReasonCodes.EvidenceUnavailable); }
        }
        session.Plans.AddRange(PackActions(actionGroups, requestExplicitFileTargets, rules, remediationMode));
        if (session.Plans.Count > 0 && needDomains && rules.KnownDomains.Count > 0)
        {
            RemediationAction block = new()
            {
                Type = RemediationActionType.BlockKnownDomains,
                Target = "hosts",
                DisplayNameText = MessageText.Create("Backend.Core.RemediationBatchPlanner.PrepareAsync.08"),
                Domains = [.. rules.KnownDomains],
                IsKnownMalware = true,
                ConfidenceScore = 100
            };
            if (session.Plans[0].Actions.Count == RemediationLimits.MaximumActionsPerPlan) session.Plans.Insert(0, new() { Actions = [block], Mode = remediationMode, ExplicitFileTargetsRequested = requestExplicitFileTargets });
            else { session.Plans[0].Actions.Add(block); RemediationPlanBuilder.OrderActionsForSafeExecution(session.Plans[0].Actions, rules); }
        }
        foreach (MessageText note in notes.Texts.DistinctBy(n => n.OriginalText).Take(4096)) session.AddNote(note);
        if (notes.Distinct().Skip(4096).Any()) session.AddNote(MessageText.Create("Backend.Core.RemediationBatchPlanner.PrepareAsync.09"));
        HashSet<string> goalKeys = session.Targets.Select(t => t.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        HashSet<string> plannedKeys = session.Plans.SelectMany(p => p.Actions).Select(ActionKey).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var group in verified.Where(CanPrepare).GroupBy(GoalKey, StringComparer.OrdinalIgnoreCase))
            if (goalKeys.Add(group.Key) && group.SelectMany(RequiredActionKeys).Any(plannedKeys.Contains))
                session.Targets.Add(new()
                {
                    Key = group.Key,
                    Target = group.First().Target,
                    AddedByAssociation = true,
                    FindingIds = group.Select(f => f.Id).ToList(),
                    RequiredActions = group.SelectMany(RequiredActionKeys).Distinct(StringComparer.OrdinalIgnoreCase).ToList()
                });
        // Account for implicit, previewed actions too (for example executable outbound block and hosts block).
        foreach (RemediationAction action in session.Plans.SelectMany(p => p.Actions))
        {
            string key = action.RegistryKey is not null ? $"registry|{action.RegistryHive}|{action.RegistryView}|{action.RegistryKey}|{action.RegistryValueName}"
                : action.ProcessId is not null ? $"process|{action.ProcessId}|{action.Target}"
                : (action.Type == RemediationActionType.RemoveScheduledTask ? "task|" : "target|") + Normalize(action.Target);
            RemediationTargetOutcome? target = session.Targets.FirstOrDefault(t => t.Key.Equals(key, StringComparison.OrdinalIgnoreCase));
            if (target is null) { target = new() { Key = key, Target = action.Target, AddedByAssociation = true }; session.Targets.Add(target); }
            string actionKey = ActionKey(action);
            if (!target.RequiredActions.Contains(actionKey, StringComparer.OrdinalIgnoreCase)) target.RequiredActions.Add(actionKey);
        }
        MapOutcomes(session);
        return session;

        bool CanPrepare(Finding finding) => finding.UserSelectedRisk && remediationMode == RemediationMode.Aggressive ||
            RemediationEvidencePolicy.CanRemediate(finding);
    }

    private static bool IsWithinCustomScanRoot(string target, string root)
    {
        if (string.IsNullOrWhiteSpace(root) || !Path.IsPathFullyQualified(root)) return false;
        try
        {
            string relative = Path.GetRelativePath(root, target);
            return !Path.IsPathRooted(relative) && relative != ".." &&
                !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return false; }
    }

    public static ScanOptions? CloneOptions(ScanOptions? options)
    {
        if (options is null) return null;
        System.Text.Json.Nodes.JsonObject json = JsonSerializer.SerializeToNode(options, JsonFile.Options)!.AsObject();
        // Recovery content is a one-time explicit export. A repair follow-up never carries
        // that write authorization into another boot, logon or automatic verification.
        json[nameof(ScanOptions.RecoveryOutputDirectory)] = null;
        return json.Deserialize<ScanOptions>(JsonFile.Options);
    }

    private static Finding[] Coalesce(IEnumerable<Finding> input) => input.GroupBy(f =>
        // Archive findings can share the same outer identity while retaining all inner evidence in the original report.
        JsonSerializer.Serialize(new
        {
            Key = GoalKey(f),
            Hash = RelatedArtifactRelations.FileHash(f),
            RawHash = f.RelatedFilePath is null && f.SuggestedActions.Count == 1 && f.SuggestedActions[0] == SuggestedActionKind.QuarantineFile ? null : f.Sha256,
            f.RelatedFilePath,
            f.RelatedFileSha256,
            f.ConfigurationSnapshot,
            f.ConfigurationKind,
            f.ProcessStartedAtUtc,
            Actions = string.Join(',', f.SuggestedActions.Order())
        }), StringComparer.Ordinal)
        .Select(g => g.OrderByDescending(f => f.Score).ThenByDescending(f => f.IsKnownMalware).First()).ToArray();

    internal static List<Finding[]> PackSelection(Finding[] selected, List<string> notes, List<RemediationPreparationNote>? preparationNotes = null) =>
        PackSelection(selected, notes, preparationNotes, null);

    internal static List<Finding[]> PackSelection(Finding[] selected, List<string> notes, List<RemediationPreparationNote>? preparationNotes, RuleSet? rules)
    {
        List<Finding[]> batches = []; List<Finding> current = []; long size = 0; int paths = 0;
        foreach (Finding[] rawGroup in DependencyGroups(selected, rules))
        {
            Finding[] group = Coalesce(rawGroup);
            string[] files = group.SelectMany(FileKeys).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            long bytes = files.Sum(FileBytes);
            if (group.Length > RemediationLimits.MaximumActionsPerPlan || files.Length > RemediationLimits.MaximumActionsPerPlan || bytes > RelatedArtifactScanner.MaximumVerificationBytes)
            {
                foreach (Finding f in rawGroup)
                {
                    MessageText detail = MessageText.Create("Backend.Core.RemediationBatchPlanner.PackSelection.01") + f.Target;
                    if (notes is MessageTextCollection localized) localized.AddText(detail); else notes.Add(detail.OriginalText);
                    if (preparationNotes is { Count: < 4096 }) preparationNotes.Add(new(f.Target, ReasonCodes.ResourceLimit, detail));
                }
                continue;
            }
            if (current.Count > 0 && (current.Count + group.Length > 256 || paths + files.Length > 32 || size + bytes > PreparationBatchBytes))
            { batches.Add(current.ToArray()); current.Clear(); size = 0; paths = 0; }
            current.AddRange(group); size += bytes; paths += files.Length;
        }
        if (current.Count > 0) batches.Add(current.ToArray());
        return batches;
    }

    internal static List<RemediationPlan> PackActions(IEnumerable<List<RemediationAction>> groups, bool requestExplicitFileTargets = false,
        RuleSet? rules = null, RemediationMode remediationMode = RemediationMode.Conservative)
    {
        if (!RemediationModePolicy.IsValid(remediationMode)) throw new ArgumentOutOfRangeException(nameof(remediationMode));
        List<RemediationPlan> plans = []; RemediationPlan current = new() { ExplicitFileTargetsRequested = requestExplicitFileTargets, Mode = remediationMode }; long bytes = 0;
        foreach (List<RemediationAction> group in groups)
        {
            if (group.Count > RemediationLimits.MaximumActionsPerPlan) throw MessageExceptions.Create(MessageText.Create("Backend.Core.RemediationBatchPlanner.PackActions.01"), sourceText => new InvalidDataException(sourceText));
            long groupBytes = group.Select(a => a.RelatedFilePath ?? a.Target).Distinct(StringComparer.OrdinalIgnoreCase).Sum(FileBytes);
            if (current.Actions.Count > 0 && (current.Actions.Count + group.Count > RemediationLimits.MaximumActionsPerPlan || bytes + groupBytes > PreparationBatchBytes))
            { CompletePlan(); current = new() { ExplicitFileTargetsRequested = requestExplicitFileTargets, Mode = remediationMode }; bytes = 0; }
            current.Actions.AddRange(group); bytes += groupBytes;
        }
        if (current.Actions.Count > 0) CompletePlan();
        return plans;

        void CompletePlan()
        {
            RemediationPlanBuilder.OrderActionsForSafeExecution(current.Actions, rules);
            plans.Add(current);
        }
    }

    internal static List<Finding[]> DependencyGroups(Finding[] findings) => DependencyGroups(findings, null);

    internal static List<Finding[]> DependencyGroups(Finding[] findings, RuleSet? rules)
    {
        int[] parent = Enumerable.Range(0, findings.Length).ToArray();
        int Root(int x) { while (parent[x] != x) { parent[x] = parent[parent[x]]; x = parent[x]; } return x; }
        void Union(int a, int b) { parent[Root(a)] = Root(b); }
        Dictionary<string, int> owners = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, int> fileOwners = new(StringComparer.OrdinalIgnoreCase);
        List<(string Path, int Index)> directories = [];
        for (int i = 0; i < findings.Length; i++)
        {
            Finding f = findings[i];
            IEnumerable<string> keys = FileKeys(f).Select(p => "file:" + p).Append("goal:" + GoalKey(f));
            // 重编译内嵌核心宿主（.exe/.exe.bak 等）及以其为证据的 Run/进程关联与已知家族组件同批准备，避免拆批遗漏守护链。
            if (SteamAlertInstallation.IsFamilyHash(RelatedArtifactRelations.FileHash(f), rules) || f.RuleId == SteamAlertUpdateHandoff.RuleId ||
                f.ConfigurationKind == SteamAlertUpdateHandoff.ScriptHostKind ||
                f.RuleId == SteamAlertEmbeddedEvidence.RuleId || f.ReasonCode == SteamAlertEmbeddedEvidence.ReasonCode)
                keys = keys.Append("verified-family:SteamAlert");
            if (f.ProcessId is not null) keys = keys.Append("pid:" + f.ProcessId);
            foreach (string key in keys)
            { if (owners.TryGetValue(key, out int old)) Union(i, old); else owners[key] = i; }
            foreach (string path in FileKeys(f)) fileOwners.TryAdd(path, i);
            if (f.SuggestedActions.Contains(SuggestedActionKind.QuarantineDirectory) && ContentDiscovery.IsLocalSafePath(f.Target))
                directories.Add((Path.GetFullPath(f.Target), i));
        }
        foreach (var directory in directories)
            foreach (var entry in fileOwners)
                if (ContentDiscovery.IsWithin(entry.Key, directory.Path)) Union(directory.Index, entry.Value);
        return Enumerable.Range(0, findings.Length).GroupBy(Root).Select(g => g.Select(i => findings[i]).ToArray()).ToList();
    }

    private static IEnumerable<string> FileKeys(Finding f) => new[] { f.Target, f.RelatedFilePath }
        .OfType<string>().Concat(CommandTargets.Extract(f.ConfigurationSnapshot ?? f.Target))
        .Where(ContentDiscovery.IsLocalSafePath).Select(Path.GetFullPath).Distinct(StringComparer.OrdinalIgnoreCase);
    private static long FileBytes(string path)
    {
        try { return ContentDiscovery.IsLocalSafePath(path) && File.Exists(path) ? new FileInfo(path).Length : 0; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return 0; }
    }
    internal static string GoalKey(Finding f) => f.RegistryKey is not null
        ? $"registry|{f.RegistryHive}|{f.RegistryView}|{f.RegistryKey}|{f.RegistryValueName}"
        : f.ProcessId is not null ? $"process|{f.ProcessId}|{f.Target}"
        : (f.SuggestedActions.Contains(SuggestedActionKind.RemoveScheduledTask) ? "task|" : "target|") + Normalize(f.Target);
    private static string Normalize(string target) => ContentDiscovery.IsLocalSafePath(target) ? Path.GetFullPath(target) : target;
    internal static string ActionKey(RemediationAction a) => $"{a.Type}|{Normalize(a.Target)}|{a.ProcessId}|{a.RegistryHive}|{a.RegistryView}|{a.RegistryKey}|{a.RegistryValueName}";
    internal static bool IsHostsTarget(string? target)
    {
        if (string.IsNullOrWhiteSpace(target)) return false;
        string trimmed = target.Trim();
        if (string.Equals(trimmed, "hosts", StringComparison.OrdinalIgnoreCase)) return true;
        string normalized = Normalize(trimmed).Replace('/', '\\');
        return normalized.EndsWith(@"\drivers\etc\hosts", StringComparison.OrdinalIgnoreCase);
    }

    internal static bool IsBestEffortAuxiliaryAction(RemediationActionType type) =>
        type is RemediationActionType.AddProgramFirewallBlock or RemediationActionType.BlockKnownDomains;

    internal static IEnumerable<string> RequiredActionKeys(Finding f)
    {
        SuggestedActionKind[] actionable = f.SuggestedActions
            .Where(kind => kind is not (SuggestedActionKind.None or SuggestedActionKind.ReviewOnly))
            .ToArray();
        bool isDedicatedHostsFinding = f.Category == FindingCategory.Network ||
            IsHostsTarget(f.Target) ||
            (actionable.Length > 0 && actionable.All(kind => kind == SuggestedActionKind.BlockKnownDomains));

        foreach (SuggestedActionKind kind in actionable)
        {
            if (!Enum.TryParse(kind.ToString(), out RemediationActionType type)) continue;
            switch (type)
            {
                case RemediationActionType.BlockKnownDomains:
                    // 全局共享的 hosts 阻断仅归属于 hosts 目标自身，避免挂在进程/文件/自启发现下导致“部分纳入”误报或连坐失败。
                    if (isDedicatedHostsFinding)
                        yield return ActionKey(new() { Type = RemediationActionType.BlockKnownDomains, Target = "hosts" });
                    break;
                case RemediationActionType.QuarantineFile:
                case RemediationActionType.RepairSteamConfiguration:
                case RemediationActionType.AddProgramFirewallBlock:
                case RemediationActionType.RemoveScheduledTask:
                case RemediationActionType.RemoveDefenderExclusion:
                    yield return ActionKey(new() { Type = type, Target = f.Target });
                    break;
                case RemediationActionType.QuarantineDirectory:
                    yield return ActionKey(new()
                    {
                        Type = RemediationActionType.QuarantineDirectory,
                        Target = Path.TrimEndingDirectorySeparator(Normalize(f.Target))
                    });
                    break;
                case RemediationActionType.RestoreSecurityControls:
                    yield return ActionKey(new() { Type = RemediationActionType.RestoreSecurityControls, Target = "Windows Security" });
                    break;
                case RemediationActionType.StopProcess:
                case RemediationActionType.StopHostProcess:
                case RemediationActionType.DisableService:
                case RemediationActionType.RemoveRelatedDefenderExclusion:
                case RemediationActionType.DisableRelatedFirewallRule:
                    yield return ActionKey(new() { Type = type, Target = f.Target, ProcessId = f.ProcessId });
                    break;
                case RemediationActionType.RemoveRegistryValue:
                    yield return ActionKey(new()
                    {
                        Type = RemediationActionType.RemoveRegistryValue,
                        Target = f.Target,
                        RegistryHive = f.RegistryHive,
                        RegistryView = f.RegistryView,
                        RegistryKey = f.RegistryKey,
                        RegistryValueName = f.RegistryValueName
                    });
                    break;
                default:
                    yield return ActionKey(new()
                    {
                        Type = type,
                        Target = f.Target,
                        ProcessId = f.ProcessId,
                        RegistryHive = f.RegistryHive,
                        RegistryView = f.RegistryView,
                        RegistryKey = f.RegistryKey,
                        RegistryValueName = f.RegistryValueName
                    });
                    break;
            }
        }
    }

    /// <summary>
    /// 根据消息文本是否明确包含某个 Finding 的 Target 原值或其规范化全路径，返回应归属该准备说明的目标（按目标去重）；
    /// 无法归属到特定目标的全局说明返回空列表，仅保留在会话级 Notes 中，避免向整批目标广播污染。
    /// </summary>
    internal static IReadOnlyList<Finding> MatchPreparationNoteTargets(
        IReadOnlyList<Finding> findings,
        string? detailText)
    {
        if (findings.Count == 0 || string.IsNullOrWhiteSpace(detailText)) return [];
        List<Finding> matched = [];
        HashSet<string> seenTargets = new(StringComparer.OrdinalIgnoreCase);
        foreach (Finding finding in findings)
        {
            if (string.IsNullOrWhiteSpace(finding.Target)) continue;
            if (!NoteMentionsTarget(detailText, finding.Target)) continue;
            if (seenTargets.Add(finding.Target))
                matched.Add(finding);
        }
        return matched;
    }

    private static bool NoteMentionsTarget(string detailText, string target)
    {
        if (string.IsNullOrWhiteSpace(target)) return false;
        string trimmed = target.Trim();
        if (TryMatchTargetToken(detailText, trimmed)) return true;
        if (trimmed.EndsWith('\\') || trimmed.EndsWith('/'))
        {
            if (TryMatchTargetToken(detailText, trimmed.TrimEnd('\\', '/'))) return true;
        }
        string normalized = Normalize(trimmed);
        if (!string.Equals(normalized, trimmed, StringComparison.OrdinalIgnoreCase))
        {
            if (TryMatchTargetToken(detailText, normalized)) return true;
            if (normalized.EndsWith('\\') || normalized.EndsWith('/'))
            {
                if (TryMatchTargetToken(detailText, normalized.TrimEnd('\\', '/'))) return true;
            }
        }
        return false;
    }

    private static bool TryMatchTargetToken(string text, string candidate)
    {
        // 避免空串、盘符根（如 "C:\"）或过短字符串误匹配无关文本。
        if (candidate.Length < 4) return false;
        int searchFrom = 0;
        while (searchFrom <= text.Length - candidate.Length)
        {
            int index = text.IndexOf(candidate, searchFrom, StringComparison.OrdinalIgnoreCase);
            if (index < 0) return false;
            int end = index + candidate.Length;
            bool leftOk = index == 0 || !IsAsciiPathOrWordChar(text[index - 1]);
            bool rightOk = end == text.Length || !IsRightTargetContinuation(text, end);
            if (leftOk && rightOk) return true;
            searchFrom = index + 1;
        }
        return false;
    }

    private static bool IsRightTargetContinuation(string text, int endIndex)
    {
        char next = text[endIndex];
        // 允许句末标点 '.'，仅当 '.' 后仍紧跟 ASCII 路径/标识字符（如 ".bak"）时视为同一路径延伸。
        if (next == '.')
            return endIndex + 1 < text.Length && IsAsciiPathOrWordChar(text[endIndex + 1]);
        return IsAsciiPathOrWordChar(next);
    }

    private static bool IsAsciiPathOrWordChar(char c) =>
        c is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '_' or '-' or '.' or '\\' or '/';

    private static bool IsEvidenceNoteForDifferentTarget(
        RemediationPreparationNote note,
        string currentTarget,
        IReadOnlyList<string> distinctTargets)
    {
        if (note.ReasonCode != ReasonCodes.EvidenceUnavailable || string.IsNullOrWhiteSpace(note.Detail))
            return false;
        if (NoteMentionsTarget(note.Detail, currentTarget))
            return false;
        foreach (string otherTarget in distinctTargets)
        {
            if (string.Equals(otherTarget, currentTarget, StringComparison.OrdinalIgnoreCase))
                continue;
            if (NoteMentionsTarget(note.Detail, otherTarget))
                return true;
        }
        return false;
    }

    internal static void MapOutcomes(RemediationBatchSession session)
    {
        Dictionary<string, List<(RemediationAction Action, int Batch)>> actionsByKey = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < session.Plans.Count; i++)
        {
            int batch = i + 1;
            foreach (RemediationAction action in session.Plans[i].Actions)
            {
                string actionKey = ActionKey(action);
                if (!actionsByKey.TryGetValue(actionKey, out List<(RemediationAction Action, int Batch)>? list))
                {
                    list = [];
                    actionsByKey[actionKey] = list;
                }
                list.Add((action, batch));
            }
        }
        Dictionary<string, List<RemediationPreparationNote>> notesByTarget = new(StringComparer.OrdinalIgnoreCase);
        foreach (RemediationPreparationNote note in session.PreparationNotes)
        {
            if (!notesByTarget.TryGetValue(note.Target, out List<RemediationPreparationNote>? list))
            {
                list = [];
                notesByTarget[note.Target] = list;
            }
            list.Add(note);
        }
        string[] distinctTargets = session.Targets
            .Select(t => t.Target)
            .Where(t => !string.IsNullOrWhiteSpace(t))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        foreach (RemediationTargetOutcome target in session.Targets)
        {
            foreach (string key in target.RequiredActions)
            {
                if (!actionsByKey.TryGetValue(key, out List<(RemediationAction Action, int Batch)>? matches) || matches.Count == 0)
                    target.MissingActions.Add(key);
                else
                    foreach (var match in matches)
                    {
                        target.ActionIds.Add(match.Action.ActionId);
                        if (!target.Batches.Contains(match.Batch)) target.Batches.Add(match.Batch);
                    }
            }
            RemediationTargetState state = target.ActionIds.Count == 0 ? RemediationTargetState.NotIncluded
                : target.MissingActions.Count > 0 ? RemediationTargetState.PartiallyIncluded : RemediationTargetState.Ready;
            RemediationPreparationNote[] relevant = state != RemediationTargetState.Ready &&
                notesByTarget.TryGetValue(target.Target, out List<RemediationPreparationNote>? targetNotes)
                ? targetNotes
                    .Where(n => !IsEvidenceNoteForDifferentTarget(n, target.Target, distinctTargets))
                    .OrderBy(n => n.ReasonCode == ReasonCodes.ActionsNotIncluded ? 0 : 1)
                    .Take(5)
                    .ToArray()
                : [];
            string reason = state == RemediationTargetState.Ready ? ReasonCodes.PlanReady
                : relevant.Length > 0 ? relevant[0].ReasonCode
                : File.Exists(target.Target) || Directory.Exists(target.Target) ? ReasonCodes.EvidenceUnavailable : ReasonCodes.TargetUnavailable;
            target.SetState(state, reason, state == RemediationTargetState.Ready || relevant.Length == 0 ? null
                : MessageText.Status("Preparation.Context") + "\n" + MessageText.Join("\n", relevant.Select(n => n.DetailText)));
        }
    }

    public static void RefreshOutcomes(RemediationBatchSession session)
    {
        Dictionary<Guid, RemediationActionResult> results = session.Results.SelectMany(r => r.Actions).GroupBy(a => a.ActionId).ToDictionary(g => g.Key, g => g.Last());
        RemediationResultPresentation.TargetPresentationIndex? presentation = null;
        Dictionary<Guid, RemediationRunResult>? runsByActionId = null;
        foreach (RemediationTargetOutcome target in session.Targets.Where(t => t.ActionIds.Count > 0))
        {
            var executed = target.ActionIds.Where(results.ContainsKey).Select(id => results[id]).ToArray();
            bool unknown = session.Results.Any(r => r.Disposition == RemediationRunDisposition.ExecutionUnknown &&
                session.Plans.Any(p => p.PlanId == r.PlanId && p.Actions.Any(a => target.ActionIds.Contains(a.ActionId))));
            if (unknown || executed.Any(a => a.ExecutionStatus == RemediationExecutionStatus.ExecutionUnknown))
                target.SetState(RemediationTargetState.ReviewRequired, ReasonCodes.ExecutionOutcomeUnknown);
            else if (executed.Any(a => !a.Success))
            {
                bool failed = executed.Any(a => !a.Success && a.ExecutionStatus != RemediationExecutionStatus.SkippedDependency);
                target.SetState(failed ? RemediationTargetState.Failed : RemediationTargetState.SkippedDependency,
                    failed ? ReasonCodes.ActionFailed : ReasonCodes.DependencyBlocked,
                    RemediationResultPresentation.TargetFailureSummary(
                        presentation ??= RemediationResultPresentation.CreateTargetIndex(session, results), target));
            }
            else if (target.MissingActions.Count > 0)
                target.SetState(RemediationTargetState.PartiallyIncluded, ReasonCodes.ActionsNotIncluded, target.ReasonDetailsText);
            else if (executed.Length < target.ActionIds.Count)
            {
                string reasonCode = session.InterruptionReasonCode ?? ReasonCodes.WaitingBatches;
                runsByActionId ??= BuildRunsByActionId(session);
                MessageText[] runErrors = CollectTargetRunErrors(target, runsByActionId);
                MessageText? details = runErrors.Length > 0
                    ? MessageText.Join("\n", runErrors).RedactSecrets().Limit(RemediationResultPresentation.MaximumTargetSummaryCharacters)
                    : string.Equals(session.InterruptionText.OriginalText, MessageText.Status(reasonCode).OriginalText, StringComparison.Ordinal)
                        ? null
                        : session.InterruptionText;
                target.SetState(RemediationTargetState.NotExecuted, reasonCode, details);
            }
            else if (executed.Any(a => a.VerificationStatus is not (RemediationVerificationStatus.Verified or RemediationVerificationStatus.NoResidual)))
                target.SetState(RemediationTargetState.ReviewRequired, ReasonCodes.VerificationIncomplete, MessageText.Join("\n", executed.Select(a => a.VerificationSummaryText)));
            else target.SetState(RemediationTargetState.Completed, ReasonCodes.ActionsVerified);
        }
    }

    private static Dictionary<Guid, RemediationRunResult> BuildRunsByActionId(RemediationBatchSession session)
    {
        Dictionary<Guid, RemediationRunResult> map = [];
        if (session.Results.Count == 0 || session.Plans.Count == 0) return map;
        Dictionary<Guid, RemediationRunResult> latestRuns = [];
        foreach (RemediationRunResult run in session.Results)
            latestRuns[run.PlanId] = run;
        foreach (RemediationPlan plan in session.Plans)
        {
            if (!latestRuns.TryGetValue(plan.PlanId, out RemediationRunResult? run)) continue;
            foreach (RemediationAction action in plan.Actions)
                map[action.ActionId] = run;
        }
        return map;
    }

    private static MessageText[] CollectTargetRunErrors(RemediationTargetOutcome target,
        IReadOnlyDictionary<Guid, RemediationRunResult> runsByActionId)
    {
        if (runsByActionId.Count == 0) return [];
        HashSet<Guid> seenRuns = [];
        List<MessageText> errors = [];
        foreach (Guid actionId in target.ActionIds)
        {
            if (!runsByActionId.TryGetValue(actionId, out RemediationRunResult? run) || !seenRuns.Add(run.PlanId)) continue;
            foreach (MessageText error in run.ErrorTexts)
            {
                if (string.IsNullOrWhiteSpace(error.OriginalText)) continue;
                if (errors.Any(existing => string.Equals(existing.OriginalText, error.OriginalText, StringComparison.Ordinal))) continue;
                errors.Add(error);
                if (errors.Count >= 4) return [.. errors];
            }
        }
        return [.. errors];
    }

    public static async Task ExecuteAsync(RemediationBatchSession session,
        Func<RemediationPlan, Task<RemediationRunResult>> execute, IProgress<ScanProgress>? progress = null)
    {
        if (session.ExecutionStarted) throw MessageExceptions.Create(MessageText.Create("Backend.Core.RemediationBatchPlanner.ExecuteAsync.01"), sourceText => new InvalidOperationException(sourceText));
        session.ExecutionStarted = true;
        RefreshOutcomes(session);
        try
        {
            for (int i = 0; i < session.Plans.Count; i++)
            {
                RemediationPlan plan = session.Plans[i];
                if (plan.ExpiresAtUtc <= DateTimeOffset.UtcNow) { session.InterruptionReasonCode = ReasonCodes.PlanExpired; session.InterruptionText = MessageText.Status(ReasonCodes.PlanExpired); break; }
                progress?.Report(new(MessageText.Create("Backend.Core.RemediationBatchPlanner.ExecuteAsync.02"), MessageText.Create("Backend.Core.RemediationBatchPlanner.ExecuteAsync.03", (i + 1), (session.Plans.Count)), i, session.Plans.Count, StatusPresentation.BatchText(session)));
                RemediationRunResult result = await execute(plan);
                if (result.PlanId != plan.PlanId) throw MessageExceptions.Create(MessageText.Create("Backend.Core.RemediationBatchPlanner.ExecuteAsync.04"), sourceText => new InvalidDataException(sourceText));
                if (result.Actions.Select(a => a.ActionId).Distinct().Count() != result.Actions.Count ||
                    result.Actions.Any(r => !plan.Actions.Any(a => a.ActionId == r.ActionId && r.Type == a.Type && r.Target == a.Target)))
                    throw MessageExceptions.Create(MessageText.Create("Backend.Core.RemediationBatchPlanner.ExecuteAsync.05"), sourceText => new InvalidDataException(sourceText));
                session.Results.Add(result);
                // 防火墙规则与 hosts 域名屏蔽作为尽力而为的辅助防护：若本批核心动作（隔离/杀进程/清自启/修复脚本）全部完成且通过验证，
                // 即使仅防火墙阻断或 hosts 写入失败/复验未过，也不中止后续批次；同时兼容未填 Disposition 的模拟成功结果。
                bool hasCoreAction = plan.Actions.Any(a => !IsBestEffortAuxiliaryAction(a.Type));
                bool hasAuxiliaryAction = plan.Actions.Any(a => IsBestEffortAuxiliaryAction(a.Type));
                bool allCoreVerified = hasCoreAction &&
                    result.Actions.Count == plan.Actions.Count &&
                    result.Actions.Where(a => !IsBestEffortAuxiliaryAction(a.Type))
                        .All(a => a.Success && a.VerificationStatus is RemediationVerificationStatus.Verified or RemediationVerificationStatus.NoResidual);
                bool auxiliaryOnlyDegraded = hasAuxiliaryAction && allCoreVerified &&
                    result.Disposition is not (RemediationRunDisposition.ExecutionUnknown or RemediationRunDisposition.NotStarted);
                bool strictFailed = !result.Success || result.Actions.Count != plan.Actions.Count ||
                    result.Errors.Count > 0 ||
                    result.Actions.Any(a => !a.Success || a.VerificationStatus is not (RemediationVerificationStatus.Verified or RemediationVerificationStatus.NoResidual)) ||
                    result.VerificationStatus is not (RemediationVerificationStatus.Verified or RemediationVerificationStatus.NoResidual);
                if (strictFailed && !auxiliaryOnlyDegraded)
                { session.InterruptionReasonCode = ReasonCodes.BatchIncomplete; session.InterruptionText = MessageText.Status(ReasonCodes.BatchIncomplete); break; }
                RefreshOutcomes(session);
            }
        }
        catch (Exception ex) { session.InterruptionReasonCode = ReasonCodes.ExecutionInterrupted; session.InterruptionText = MessageText.Status(ReasonCodes.ExecutionInterrupted) + "\n" + MessageExceptions.Describe(ex); }
        finally { session.ExecutionFinished = true; RefreshOutcomes(session); }
    }
}
