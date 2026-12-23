using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.Core.Remediation;

/// <summary>Exact identities, never names, parent directories, or archive-member hashes.</summary>
public static class RelatedArtifactRelations
{
    public static bool SamePath(string left, string right)
    {
        if (string.IsNullOrWhiteSpace(left) || string.IsNullOrWhiteSpace(right) ||
            !Path.IsPathFullyQualified(left) || !Path.IsPathFullyQualified(right) ||
            left.StartsWith(@"\\", StringComparison.Ordinal) || right.StartsWith(@"\\", StringComparison.Ordinal))
            return false;
        try
        {
            if (!Path.GetFullPath(left).Equals(Path.GetFullPath(right), StringComparison.OrdinalIgnoreCase))
                return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return false;
        }
        return ContentDiscovery.IsLocalSafePath(left) && ContentDiscovery.IsLocalSafePath(right);
    }

    public static string? FilePath(Finding finding)
    {
        string path = finding.RelatedFilePath ?? finding.Target;
        return ContentDiscovery.IsLocalSafePath(path) && File.Exists(path) ? Path.GetFullPath(path) : null;
    }

    public static string? FileHash(Finding finding) => finding.RelatedFilePath is not null ? finding.RelatedFileSha256 :
        finding.TargetSha256 ?? (finding.ContentPath is null || SamePath(finding.ContentPath, finding.Target) ? finding.Sha256 : null);

    public static bool IsFileEvidence(Finding finding) => RemediationEvidencePolicy.CanRemediate(finding) &&
        finding.SuggestedActions.Contains(SuggestedActionKind.QuarantineFile) && Validation.IsHexSha256(FileHash(finding)) &&
        finding.RelatedFilePath is null && FilePath(finding) is not null;

    public static bool SupportsHeuristicEntry(Finding finding)
    {
        if (!IsFileEvidence(finding) || finding.IsKnownMalware || finding.Score < 90 ||
            finding.RuleId is not ("HEUR-STEAM-UI-PATCHER" or "HEUR-STEAM-TOKEN-STEALER" or "HEUR-STEAM-CREDENTIAL-PLUGIN") ||
            finding.ContentPath is not null && !SamePath(finding.ContentPath, finding.Target)) return false;
        try { return new FileInfo(finding.Target).Length <= 8L * 1024 * 1024; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    public static bool SupportsBoundEntry(Finding finding, string? residentDirectory = null, string? deskMateDirectory = null) => SupportsHeuristicEntry(finding) ||
        finding.RuleId == SteamAlertUpdateHandoff.RuleId && finding.ReasonCode == "KnownResidentUpdateHandoff" &&
        !finding.IsKnownMalware && finding.Score == 100 && IsFileEvidence(finding) ||
        finding.RuleId == SteamAlertEmbeddedEvidence.RuleId && finding.ReasonCode == SteamAlertEmbeddedEvidence.ReasonCode &&
        !finding.IsKnownMalware && finding.Score >= 100 && IsFileEvidence(finding) &&
        (finding.ContentPath is null || SamePath(finding.ContentPath, finding.Target)) &&
        SteamAlertInstallation.IsEmbeddedBoundTargetPath(finding.Target);

    // A previously offered resident that is absent from the selection is not a new discovery.
    // A Run/process row referring to it cannot grant consent to quarantine it.
    internal static HashSet<string> UnselectedResidents(IEnumerable<Finding> selected, IEnumerable<Finding> original, RuleSet rules)
    {
        static bool IsFileChoice(Finding finding) => finding.Category == FindingCategory.File &&
            finding.RelatedFilePath is null &&
            finding.CanRemediate && finding.SuggestedActions.Contains(SuggestedActionKind.QuarantineFile) &&
            ContentDiscovery.IsLocalSafePath(finding.Target);

        HashSet<string> paths = original.Where(f => (f.RuleId == SteamAlertEmbeddedEvidence.RuleId ||
            SteamAlertInstallation.FamilyRole(f.RuleId, rules) == SteamAlertInstallation.ResidentRule ||
            SteamAlertInstallation.RoleForHash(FileHash(f), rules) == SteamAlertWatchdog.PayloadRole) && IsFileChoice(f))
            .Select(f => Path.GetFullPath(f.Target)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        paths.ExceptWith(selected.Where(IsFileChoice).Select(f => Path.GetFullPath(f.Target)));
        return paths;
    }

    /// <summary>Close only existing report edges. Live discovery and coverage notes belong to ExpandAsync.</summary>
    public static IReadOnlyList<Finding> SelectForPlan(IEnumerable<Finding> selected, IEnumerable<Finding> allFindings, RuleSet rules)
    {
        Finding[] chosen = selected.Take(257).ToArray(), all = allFindings.Take(20001).ToArray();
        if (chosen.Length > 256 || all.Length > 20000) throw MessageExceptions.Create(MessageText.Create("Backend.Core.RelatedArtifactRelations.SelectForPlan.01"), sourceText => new InvalidDataException(sourceText));
        HashSet<string> known = rules.KnownHashes.Where(r => r.Malware).Select(r => r.Sha256).ToHashSet(StringComparer.OrdinalIgnoreCase);
        HashSet<string> excluded = UnselectedResidents(chosen, all, rules);
        List<Finding> result = [.. chosen];
        Dictionary<string, string> identities = new(StringComparer.OrdinalIgnoreCase);
        void AddIdentity(string path, string hash)
        {
            if (excluded.Contains(path)) return;
            if (identities.TryGetValue(path, out string? prior) && !prior.Equals(hash, StringComparison.OrdinalIgnoreCase))
                throw MessageExceptions.Create(MessageText.Create("Backend.Core.RelatedArtifactRelations.SelectForPlan.02") + path, sourceText => new InvalidDataException(sourceText));
            identities[path] = hash;
        }
        foreach (Finding finding in chosen)
        {
            string? path = FilePath(finding), hash = FileHash(finding);
            if (path is not null && Validation.IsHexSha256(hash)) AddIdentity(path, hash!);
            // A selected entry can lead only to an existing actionable direct-target file, not arbitrary siblings.
            if (finding.RegistryKey is not null || finding.RuleId.StartsWith("PERSISTENCE-TASK", StringComparison.Ordinal))
                foreach (string target in CommandTargets.Extract(finding.ConfigurationSnapshot ?? finding.Target))
                    foreach (Finding file in all.Where(IsFileEvidence).Where(f => SamePath(f.Target, target)))
                        AddIdentity(Path.GetFullPath(file.Target), FileHash(file)!);
        }
        foreach ((string path, string hash) in identities)
        {
            Finding? file = chosen.Concat(all).FirstOrDefault(f => IsFileEvidence(f) && SamePath(f.Target, path) &&
                hash.Equals(FileHash(f), StringComparison.OrdinalIgnoreCase));
            if (file is null && known.Contains(hash)) file = new Finding
            {
                RuleId = "RELATION-KNOWN-HASH",
                Category = FindingCategory.File,
                Severity = FindingSeverity.Critical,
                Score = 100,
                TitleText = MessageText.Create("Backend.Core.RelatedArtifactRelations.SelectForPlan.03"),
                Target = path,
                Sha256 = hash,
                TargetSha256 = hash,
                IsKnownMalware = true,
                CanRemediate = true,
                SuggestedActions = [SuggestedActionKind.QuarantineFile]
            };
            if (file is null) continue;
            result.Add(file);
            foreach (Finding related in all.Where(f => RemediationEvidencePolicy.CanRemediate(f) && f.RelatedFilePath is not null &&
                SamePath(f.RelatedFilePath, path) && hash.Equals(f.RelatedFileSha256, StringComparison.OrdinalIgnoreCase)))
            {
                bool knownBinding = known.Contains(hash);
                bool supported = knownBinding || SupportsBoundEntry(file) && related.SuggestedActions.All(a =>
                    a == SuggestedActionKind.RemoveRegistryValue && (file.RuleId != SteamAlertEmbeddedEvidence.RuleId ||
                        related.RegistryHive == "HKCU" && related.RegistryKey == @"Software\Microsoft\Windows\CurrentVersion\Run") ||
                    a == SuggestedActionKind.RemoveScheduledTask && file.RuleId != SteamAlertEmbeddedEvidence.RuleId ||
                    a == SuggestedActionKind.StopHostProcess && file.RuleId == SteamAlertUpdateHandoff.RuleId &&
                        related.ConfigurationKind == SteamAlertUpdateHandoff.ScriptHostKind ||
                    a == SuggestedActionKind.StopProcess && SamePath(related.Target, path));
                if (supported) result.Add(related);
            }
        }
        return result.DistinctBy(f => f.Id).ToArray();
    }
}
