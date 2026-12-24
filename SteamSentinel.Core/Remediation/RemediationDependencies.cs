using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Utilities;
using SteamSentinel.Core.Scanning;

namespace SteamSentinel.Core.Remediation;

/// <summary>Dependencies are reconstructed by the Broker; client chain labels cannot remove them.</summary>
public static class RemediationDependencies
{
    public static int Phase(RemediationActionType type) => type switch
    {
        RemediationActionType.StopProcess or RemediationActionType.StopHostProcess => 0,
        RemediationActionType.RemoveRegistryValue or RemediationActionType.RemoveScheduledTask or
        RemediationActionType.RemoveDefenderExclusion or RemediationActionType.DisableService or
        RemediationActionType.RemoveRelatedDefenderExclusion or RemediationActionType.DisableRelatedFirewallRule => 1,
        RemediationActionType.AddProgramFirewallBlock or RemediationActionType.BlockKnownDomains => 2,
        RemediationActionType.QuarantineFile or RemediationActionType.QuarantineDirectory => 3,
        _ => 4
    };

    // A caller-supplied chain ID cannot remove the ordering of this independently
    // identified family. Keep the watcher ahead of its in-flight child scripts.
    /// <summary>
    /// 判定动作是否属于 SteamAlert 家族链：已知家族哈希、更新交接证据，或请求重编译内嵌核心宿主证据的动作（其内容由 Broker 独立复核）。
    /// 内嵌宿主的 StopProcess/RemoveRegistryValue 不携带证据字段，经 file:/sha256: 键并入同链。
    /// </summary>
    public static bool IsSteamAlertChainAction(RemediationAction action) => IsSteamAlertChainAction(action, null);

    public static bool IsSteamAlertChainAction(RemediationAction action, RuleSet? rules) =>
        SteamAlertInstallation.IsFamilyHash(action.ExpectedSha256, rules) || SteamAlertInstallation.IsFamilyHash(action.RelatedFileSha256, rules) ||
        action.ContentEvidenceRuleId is SteamAlertUpdateHandoff.RuleId or SteamAlertEmbeddedEvidence.RuleId or SteamAlertEmbeddedEvidence.StandaloneCoreRuleId;

    public static int Phase(RemediationAction action) => Phase(action, null);

    public static int Phase(RemediationAction action, RuleSet? rules)
    {
        if (!IsSteamAlertChainAction(action, rules)) return Phase(action.Type);
        if (action.Type == RemediationActionType.StopHostProcess && action.ConfigurationKind == SteamAlertWatchdog.ScriptHostKind)
            return SteamAlertInstallation.RoleForHash(action.RelatedFileSha256, rules) == SteamAlertWatchdog.WatchdogRole ? -3 : -2;
        if (action.Type == RemediationActionType.StopHostProcess && action.ConfigurationKind == SteamAlertUpdateHandoff.ScriptHostKind) return -2;
        if (action.Type is RemediationActionType.RemoveRegistryValue or RemediationActionType.RemoveScheduledTask or RemediationActionType.DisableService)
            return -1;
        if (action.Type == RemediationActionType.QuarantineFile && action.ContentEvidenceRuleId != SteamAlertUpdateHandoff.RuleId &&
            !SteamAlertInstallation.IsScriptHash(action.ExpectedSha256, rules)) return 4;
        return Phase(action.Type);
    }

    public static IReadOnlyDictionary<Guid, HashSet<Guid>> Build(IReadOnlyList<RemediationAction> actions, bool requireOrder = true) =>
        Build(actions, null, requireOrder);

    public static IReadOnlyDictionary<Guid, HashSet<Guid>> Build(IReadOnlyList<RemediationAction> actions, RuleSet? rules, bool requireOrder = true)
    {
        if (actions.Count > RemediationLimits.MaximumActionsPerPlan || actions.Any(a => a is null || a.ActionId == Guid.Empty) ||
            actions.Select(a => a.ActionId).Distinct().Count() != actions.Count)
            throw MessageExceptions.Create(MessageText.Create("Backend.Core.RemediationDependencies.Build.01"), sourceText => new InvalidDataException(sourceText));
        Dictionary<Guid, int> indices = actions.Select((a, i) => (a.ActionId, i)).ToDictionary(x => x.ActionId, x => x.i);
        Dictionary<Guid, HashSet<Guid>> result = actions.ToDictionary(a => a.ActionId, _ => new HashSet<Guid>());
        foreach (RemediationAction action in actions)
        {
            if (action.ChainId == Guid.Empty || action.DependsOnActionIds is null || action.DependsOnActionIds.Count > RemediationLimits.MaximumDependenciesPerAction ||
                action.DependsOnActionIds.Distinct().Count() != action.DependsOnActionIds.Count)
                throw MessageExceptions.Create(MessageText.Create("Backend.Core.RemediationDependencies.Build.02"), sourceText => new InvalidDataException(sourceText));
            foreach (Guid dependency in action.DependsOnActionIds)
            {
                if (dependency == action.ActionId || !indices.ContainsKey(dependency))
                    throw MessageExceptions.Create(MessageText.Create("Backend.Core.RemediationDependencies.Build.03"), sourceText => new InvalidDataException(sourceText));
                result[action.ActionId].Add(dependency);
            }
        }
        var phases = actions.ToDictionary(a => a.ActionId, a => Phase(a, rules));
        foreach (List<RemediationAction> group in Groups(actions, rules))
            foreach (RemediationAction action in group)
                foreach (RemediationAction predecessor in group.Where(a =>
                    a.Type is not (RemediationActionType.AddProgramFirewallBlock or RemediationActionType.BlockKnownDomains) &&
                    phases[a.ActionId] < phases[action.ActionId]))
                    result[action.ActionId].Add(predecessor.ActionId);
        HashSet<Guid> active = [], done = [];
        void Visit(Guid id)
        {
            if (done.Contains(id)) return;
            if (!active.Add(id)) throw MessageExceptions.Create(MessageText.Create("Backend.Core.RemediationDependencies.Build.04"), sourceText => new InvalidDataException(sourceText));
            foreach (Guid dependency in result[id])
            {
                if (requireOrder && indices[dependency] >= indices[id])
                    throw MessageExceptions.Create(MessageText.Create("Backend.Core.RemediationDependencies.Build.05"), sourceText => new InvalidDataException(sourceText));
                Visit(dependency);
            }
            active.Remove(id); done.Add(id);
        }
        foreach (Guid id in result.Keys) Visit(id);
        return result;
    }

    public static List<List<RemediationAction>> Groups(IReadOnlyList<RemediationAction> actions) => Groups(actions, null);

    public static List<List<RemediationAction>> Groups(IReadOnlyList<RemediationAction> actions, RuleSet? rules)
    {
        int[] parents = Enumerable.Range(0, actions.Count).ToArray();
        int Root(int i) { while (parents[i] != i) { parents[i] = parents[parents[i]]; i = parents[i]; } return i; }
        void Join(int a, int b) => parents[Root(a)] = Root(b);
        Dictionary<string, int> keys = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<Guid, int> ids = actions.Select((a, i) => (a.ActionId, i)).ToDictionary(x => x.ActionId, x => x.i);
        for (int i = 0; i < actions.Count; i++)
        {
            RemediationAction action = actions[i];
            foreach (string key in Keys(action, rules))
                if (keys.TryGetValue(key, out int other)) Join(i, other); else keys[key] = i;
            foreach (Guid dependency in action.DependsOnActionIds ?? [])
                if (ids.TryGetValue(dependency, out int other)) Join(i, other);
        }
        // A directory quarantine is dependent on all explicitly planned children, regardless of client labels.
        for (int i = 0; i < actions.Count; i++)
            if (actions[i].Type == RemediationActionType.QuarantineDirectory && LocalPath(actions[i].Target) is { } directory)
                for (int j = 0; j < actions.Count; j++)
                    if (new[] { actions[j].Target, actions[j].RelatedFilePath }.Any(p => LocalPath(p) is { } child &&
                        child.StartsWith(Path.TrimEndingDirectorySeparator(directory) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))) Join(i, j);
        return Enumerable.Range(0, actions.Count).GroupBy(Root).Select(g => g.Select(i => actions[i]).ToList()).ToList();
    }

    private static IEnumerable<string> Keys(RemediationAction action, RuleSet? rules)
    {
        if (IsSteamAlertChainAction(action, rules)) yield return "verified-family:SteamAlert";
        if (action.ChainId is { } chain) yield return "chain:" + chain;
        if (action.ProcessId is { } pid) yield return "pid:" + pid + ":" + action.ProcessStartedAtUtc?.ToUniversalTime().ToString("O");
        foreach (string? hash in new[] { action.ExpectedSha256, action.RelatedFileSha256 })
            if (Validation.IsHexSha256(hash)) yield return "sha256:" + hash!.ToUpperInvariant();
        foreach (string? path in new[] { action.Target, action.RelatedFilePath })
            if (LocalPath(path) is { } canonical) yield return "file:" + canonical;
    }

    private static string? LocalPath(string? path)
    {
        try
        {
            return !string.IsNullOrWhiteSpace(path) && Path.IsPathFullyQualified(path) && !path.StartsWith(@"\\", StringComparison.Ordinal)
            ? Path.GetFullPath(path) : null;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return null; }
    }

    public static void AssignAndOrder(List<RemediationAction> actions) => AssignAndOrder(actions, null);

    public static void AssignAndOrder(List<RemediationAction> actions, RuleSet? rules)
    {
        var dependencies = Build(actions, rules, requireOrder: false);
        foreach (List<RemediationAction> group in Groups(actions, rules).Where(g => g.Count > 1))
        {
            Guid chain = group.Select(a => a.ChainId).FirstOrDefault(id => id is not null) ?? Guid.NewGuid();
            foreach (RemediationAction action in group) action.ChainId = chain;
        }
        foreach (RemediationAction action in actions)
        {
            action.DependsOnActionIds.Clear();
            action.DependsOnActionIds.AddRange(dependencies[action.ActionId].Order());
        }
        List<RemediationAction> pending = actions.OrderBy(a => Phase(a, rules)).ToList(), ordered = [];
        HashSet<Guid> emitted = [];
        while (pending.Count > 0)
        {
            int next = pending.FindIndex(a => dependencies[a.ActionId].All(emitted.Contains));
            if (next < 0) throw MessageExceptions.Create(MessageText.Create("Backend.Core.RemediationDependencies.AssignAndOrder.01"), sourceText => new InvalidDataException(sourceText));
            RemediationAction action = pending[next]; pending.RemoveAt(next); ordered.Add(action); emitted.Add(action.ActionId);
        }
        actions.Clear(); actions.AddRange(ordered);
        _ = Build(actions, rules);
    }

    public static IReadOnlyList<Guid> Unmet(Guid actionId, IReadOnlyDictionary<Guid, HashSet<Guid>> dependencies,
        IEnumerable<RemediationActionResult> results)
    {
        HashSet<Guid> succeeded = results.Where(r => r.Success &&
            (r.ExecutionStatus == RemediationExecutionStatus.NotStarted || r.ExecutionStatus == RemediationExecutionStatus.Succeeded &&
                r.VerificationStatus is RemediationVerificationStatus.Verified or RemediationVerificationStatus.NoResidual)).Select(r => r.ActionId).ToHashSet();
        return dependencies[actionId].Where(id => !succeeded.Contains(id)).Order().ToArray();
    }

    public static IReadOnlyList<QuarantineRecord> RollbackOrder(QuarantineManifest manifest)
    {
        if (manifest.ActionOrder is null || manifest.ActionOrder.Count > RemediationLimits.MaximumActionsPerPlan ||
            manifest.ActionOrder.Any(id => id == Guid.Empty) || manifest.ActionOrder.Distinct().Count() != manifest.ActionOrder.Count)
            throw MessageExceptions.Create(MessageText.Create("Backend.Core.RemediationDependencies.RollbackOrder.01"), sourceText => new InvalidDataException(sourceText));
        if (manifest.ActionOrder.Count == 0)
        {
            if (manifest.Records.Any(r => r.Type is RemediationActionType.RemoveBoundCertificate or RemediationActionType.RestoreBoundProxyConfiguration))
                throw MessageExceptions.Create(MessageText.Create("Backend.Core.RemediationDependencies.RollbackOrder.02"), sourceText => new InvalidDataException(sourceText));
            return manifest.Records.AsEnumerable().Reverse().ToArray();
        }
        Dictionary<Guid, int> order = manifest.ActionOrder.Select((id, index) => (id, index)).ToDictionary(x => x.id, x => x.index);
        if (manifest.Records.Any(r => !order.ContainsKey(r.ActionId))) throw MessageExceptions.Create(MessageText.Create("Backend.Core.RemediationDependencies.RollbackOrder.03"), sourceText => new InvalidDataException(sourceText));
        return manifest.Records.OrderByDescending(r => order[r.ActionId]).ToArray();
    }
}
