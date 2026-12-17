using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Steam;

namespace SteamSentinel.Core.Reporting;

/// <summary>同物理目标已被可勾选修复项覆盖时的联动展示分类（仅用于展示，不改变底层处置权限与计数）。</summary>
public enum FindingTargetCoverageKind
{
    None,
    QuarantinedWithFile,
    QuarantinedWithArchive,
    RepairedWithFile
}

public sealed record FindingHandlingInfo(FindingDisposition Disposition, string Label, string Reason, string NextStep, bool CanSelect,
    FileScopeStatus? ScopeStatus = null);
public sealed record FindingHandlingCounts(int Actionable, int NeedsReview, int Unsupported, int Blocked, int Informational,
    int PendingConfirmation = 0, int NeedsVerification = 0, bool HasFileScope = false)
{
    public int AttentionCount => NeedsReview + Unsupported + Blocked + NeedsVerification;
    public int SelectableCount => Actionable + PendingConfirmation + NeedsVerification;
    public string Summary => HasFileScope
        ? DisplayText.Format("Scope.Ui.Counts", Actionable, PendingConfirmation, NeedsVerification, NeedsReview, Unsupported, Blocked, Informational)
        : DisplayText.Format("FindingHandling.Summary.01", Actionable, NeedsReview, Unsupported, Blocked, Informational);
}

/// <summary>同物理目标可修复项的轻量索引，用于标识同一文件或压缩包上的不可勾选伴随证据。</summary>
public sealed class FindingTargetCoverageIndex
{
    private readonly Dictionary<string, bool> _quarantineTargets;
    private readonly HashSet<string> _repairTargets;

    internal FindingTargetCoverageIndex(Dictionary<string, bool> quarantineTargets, HashSet<string> repairTargets)
    {
        _quarantineTargets = quarantineTargets;
        _repairTargets = repairTargets;
    }

    public FindingTargetCoverageKind Resolve(Finding finding, FindingHandlingInfo handling)
    {
        if (handling.CanSelect ||
            handling.Disposition is not (FindingDisposition.NeedsReview or FindingDisposition.Informational) ||
            FindingHandlingPresentation.IsTrustProxyFinding(finding) ||
            RelatedComponentReportPresentation.IsRelatedFinding(finding) ||
            finding.Category is not (FindingCategory.File or FindingCategory.Archive or FindingCategory.Steam or FindingCategory.WallpaperEngine))
        {
            return FindingTargetCoverageKind.None;
        }

        if (!FindingHandlingPresentation.TryNormalizePhysicalFileTarget(finding.Target, checkDirectoryExists: false, out string normalizedTarget))
            return FindingTargetCoverageKind.None;

        if (_quarantineTargets.TryGetValue(normalizedTarget, out bool targetIsArchive))
        {
            bool archiveContext = targetIsArchive ||
                finding.Category == FindingCategory.Archive ||
                finding.ContentPath?.Contains("!/", StringComparison.Ordinal) == true;
            return archiveContext ? FindingTargetCoverageKind.QuarantinedWithArchive : FindingTargetCoverageKind.QuarantinedWithFile;
        }

        if (_repairTargets.Contains(normalizedTarget))
            return FindingTargetCoverageKind.RepairedWithFile;

        return FindingTargetCoverageKind.None;
    }
}

/// <summary>Eligibility only. Never infer execution failure/success from CanRemediate.</summary>
public static class FindingHandlingPresentation
{
    // Scope is a presentation-time assessment, never an execution authorization.
    // The caller supplies its cached Steam layout so rows do not repeat discovery.
    public static FileScopeAssessment? AssessFileScope(Finding finding, RuleSet rules, SteamLayout layout,
        RemediationMode mode = RemediationMode.Conservative)
    {
        if (!Get(finding, mode).CanSelect) return null;
        finding = RemediationModePolicy.ProjectFinding(finding, mode);
        if (!finding.SuggestedActions.Contains(SuggestedActionKind.QuarantineFile)) return null;
        string? hash = finding.TargetSha256 ?? (finding.ContentPath is null ||
            string.Equals(finding.Target, finding.ContentPath, StringComparison.OrdinalIgnoreCase) ? finding.Sha256 : null);
        return FileRemediationScope.Assess(finding.Target, hash, rules, layout);
    }

    public static FindingHandlingInfo Get(Finding finding, RuleSet rules, SteamLayout layout,
        RemediationMode mode = RemediationMode.Conservative) =>
        Get(finding, AssessFileScope(finding, rules, layout, mode), mode);

    public static FindingHandlingInfo Get(Finding finding, FileScopeAssessment? scope,
        RemediationMode mode = RemediationMode.Conservative)
    {
        FindingHandlingInfo original = Get(finding, mode);
        if (!original.CanSelect || scope is null) return original;
        string? labelKey = scope.Status switch
        {
            FileScopeStatus.RequiresConsent => "Scope.Ui.RequiresConsent.Label",
            FileScopeStatus.SensitiveRequiresConsent => "Scope.Ui.Sensitive.Label",
            FileScopeStatus.NeedsVerification => scope.Sensitive ? "Scope.Ui.Sensitive.Label" : "Scope.Ui.NeedsVerification.Label",
            FileScopeStatus.Blocked => "Scope.Ui.Blocked.Label",
            _ => null
        };
        if (labelKey is null) return original with { ScopeStatus = scope.Status };
        bool riskSelection = mode == RemediationMode.Aggressive && RemediationModePolicy.ProjectFinding(finding, mode).UserSelectedRisk;
        return new(scope.CanRequest ? FindingDisposition.Actionable : FindingDisposition.Blocked,
            (riskSelection && scope.CanRequest ? DisplayText.Get("RemediationMode.RiskLabel") + " · " : "") + DisplayText.Get(labelKey),
            (riskSelection ? original.Reason + Environment.NewLine : "") + scope.Message.Display,
            DisplayText.Get(scope.CanRequest ? "Scope.Ui.Request.Next" : "Scope.Ui.Blocked.Next"), scope.CanRequest, scope.Status);
    }

    public static FindingHandlingInfo Get(Finding finding, System.Globalization.CultureInfo culture,
        RemediationMode mode = RemediationMode.Conservative)
    {
        using IDisposable scope = DisplayText.UseCulture(culture);
        return Get(finding, mode);
    }

    public static bool IsTrustProxyFinding(Finding finding) => finding.RuleId == "NETWORK-PROXY-PRESENT" ||
        finding.SourceKind == "trust-proxy-diagnostics" || finding.DiagnosticObservationIds.Count > 0;

    public static FindingHandlingInfo Get(Finding finding, RemediationMode mode = RemediationMode.Conservative)
    {
        finding = RemediationModePolicy.ProjectFinding(finding, mode);
        if (mode == RemediationMode.Aggressive && finding.UserSelectedRisk)
            return new(FindingDisposition.Actionable, DisplayText.Get("RemediationMode.RiskLabel"),
                DisplayText.Get("RemediationMode.RiskReason"), DisplayText.Get("RemediationMode.RiskNext"), true);
        if (RemediationEvidencePolicy.IsReviewOnlyEvidence(finding))
            return new(FindingDisposition.NeedsReview, DisplayText.Get("FindingHandling.Get.13"),
                RemediationEvidencePolicy.ReviewOnlyMessage(finding).Display, DisplayText.Get("FindingHandling.Get.17"), false);
        bool boundContainer = finding.ContentPath?.Contains("!/", StringComparison.Ordinal) != true ||
            !string.IsNullOrWhiteSpace(finding.TargetSha256);
        if (RemediationEvidencePolicy.CanRemediate(finding) && boundContainer)
        {
            string reasonKey = finding.SuggestedActions.Contains(SuggestedActionKind.RepairSteamConfiguration)
                ? finding.ConfigurationKind switch
                {
                    SteamConfigurationRepair.PackageRestore => "FindingHandling.SteamPackageRestore.Reason",
                    SteamConfigurationRepair.CryptCompanionBinary => "V051.Handling.CryptCompanion.Reason",
                    SteamConfigurationRepair.LegacyCefBinary => "V051.Handling.LegacyCef.Reason",
                    _ => "FindingHandling.Get.02"
                }
                : finding.RuleId == "SECURITY-CONTROLS-DISABLED" && finding.Severity == FindingSeverity.Medium
                    ? "V051.Handling.FirewallOnly.Reason"
                    : "FindingHandling.Get.02";
            return new(FindingDisposition.Actionable, DisplayText.Get("FindingHandling.Get.01"), DisplayText.Get(reasonKey), DisplayText.Get("FindingHandling.Get.03"), true);
        }
        if (RemediationEvidencePolicy.CanRemediate(finding) && !boundContainer)
            return new(FindingDisposition.Blocked, DisplayText.Get("FindingHandling.Get.04"), DisplayText.Get("FindingHandling.Get.05"), DisplayText.Get("FindingHandling.Get.06"), false);
        if (finding.HandlingReason == FindingHandlingReason.UnsupportedAction)
            return new(FindingDisposition.Unsupported, DisplayText.Get("FindingHandling.Get.07"), Reason("FindingHandling.Get.08", finding.HandlingDetailsText.Display), DisplayText.Get("FindingHandling.Get.09"), false);
        if (finding.HandlingReason is FindingHandlingReason.IncompleteInspection or FindingHandlingReason.PrerequisiteNotMet)
            return new(FindingDisposition.Blocked, DisplayText.Get("FindingHandling.Get.10"), Reason("FindingHandling.Get.11", finding.HandlingDetailsText.Display), DisplayText.Get("FindingHandling.Get.12"), false);
        bool diagnostic = IsTrustProxyFinding(finding);
        // 无信号、信息级别的普通 MSI 结构观察记录以及无异常标志的纯信息级说明/环境项归入 Informational，不误升为需人工复核
        bool benignInstaller = finding.RuleId == "INSTALLER-STRUCTURE" &&
            finding.Severity < FindingSeverity.Medium && finding.ReasonCode is null && !finding.IsKnownMalware;
        bool informationalObservation = !diagnostic && !finding.IsKnownMalware &&
            finding.HandlingReason == FindingHandlingReason.None &&
            finding.Severity == FindingSeverity.Information &&
            finding.RuleId != "CERTIFICATE-UNKNOWN-ROOT-CA";
        if (benignInstaller || informationalObservation)
        {
            string infoReasonKey = finding.RuleId == "CONTENT-SUSPICIOUS-STRINGS"
                ? "FindingHandling.DocReference.Reason"
                : "FindingHandling.Get.19";
            return new(FindingDisposition.Informational, DisplayText.Get("FindingHandling.Get.18"), DisplayText.Get(infoReasonKey), DisplayText.Get("FindingHandling.Get.20"), false);
        }
        if (finding.HandlingReason == FindingHandlingReason.InsufficientEvidence || diagnostic || finding.IsKnownMalware ||
            finding.RuleId == "CERTIFICATE-UNKNOWN-ROOT-CA" ||
            finding.Category != FindingCategory.Coverage && (finding.Severity >= FindingSeverity.Medium || finding.SuggestedActions.Contains(SuggestedActionKind.ReviewOnly)))
        {
            if (diagnostic && finding.RuleId != "CERTIFICATE-UNKNOWN-ROOT-CA")
                return new(FindingDisposition.NeedsReview, DisplayText.Get("FindingHandling.Get.13"),
                    Reason("FindingHandling.Get.14", finding.HandlingDetailsText.Display), DisplayText.Get("FindingHandling.Get.16"), false);
            return BuildNonDiagnosticReviewHandling(finding);
        }
        return new(FindingDisposition.Informational, DisplayText.Get("FindingHandling.Get.18"), DisplayText.Get("FindingHandling.Get.19"), DisplayText.Get("FindingHandling.Get.20"), false);
    }

    /// <summary>按规则语义与风险层级为非代理类复核项选择准确通俗的处理原因，避免高危或专属指引项误套低置信兜底话术。</summary>
    private static FindingHandlingInfo BuildNonDiagnosticReviewHandling(Finding finding)
    {
        if (finding.ContentPath?.Contains("!/", StringComparison.Ordinal) == true &&
            (finding.IsKnownMalware || finding.RuleId == SteamAlertEmbeddedEvidence.RuleId))
        {
            return new(FindingDisposition.NeedsReview,
                DisplayText.Get("FindingHandling.ArchiveThreat.Label"),
                Reason("FindingHandling.ArchiveThreat.Reason", finding.HandlingDetailsText.Display),
                DisplayText.Get("FindingHandling.ArchiveThreat.Next"),
                false);
        }

        // 扫描器已提供结构化指导消息（如 steam.exe 缺失或无本地分包时的官方修复指引）时直接展示，不拼接无关兜底句
        if (finding.HandlingDetailsMessage is not null && !string.IsNullOrWhiteSpace(finding.HandlingDetailsText.Display))
        {
            return new(FindingDisposition.NeedsReview,
                DisplayText.Get("FindingHandling.Get.13"),
                finding.HandlingDetailsText.Display,
                DisplayText.Get("FindingHandling.Get.17"),
                false);
        }

        string reasonKey;
        if (finding.RuleId == "STEAM-UNLISTED-UNSIGNED-BINARY" && !finding.IsKnownMalware)
        {
            bool unavailable = string.Equals(finding.SignatureStatusName, "Unavailable", StringComparison.OrdinalIgnoreCase) ||
                               string.Equals(finding.SignatureStatusName, "Error", StringComparison.OrdinalIgnoreCase);
            reasonKey = unavailable
                ? "V051.Handling.UnlistedBinary.UnavailableReason"
                : "V051.Handling.UnlistedBinary.Reason";
        }
        else if (finding.RuleId == "SECURITY-CONTROLS-DISABLED" && finding.Severity == FindingSeverity.Medium)
            reasonKey = "V051.Handling.FirewallOnly.Reason";
        else if (finding.RuleId == "CERTIFICATE-UNKNOWN-ROOT-CA")
            reasonKey = "V051.Handling.UnknownRootCa.Reason";
        else if (finding.RuleId == "CONTENT-SUSPICIOUS-STRINGS")
            reasonKey = "FindingHandling.SuspiciousStrings.Reason";
        else if (finding.RuleId == "STRUCT-RANDOM-PYTHON-STEALER")
            reasonKey = "FindingHandling.DirectoryStructure.Reason";
        else if (finding.Category is FindingCategory.Steam or FindingCategory.WallpaperEngine && finding.Severity >= FindingSeverity.High)
            reasonKey = "FindingHandling.ClientIntegrity.Reason";
        else if (finding.Category is FindingCategory.Process or FindingCategory.Persistence &&
            !RelatedComponentReportPresentation.IsRelatedFinding(finding) &&
            (finding.IsKnownMalware || finding.Severity >= FindingSeverity.High || finding.RuleId == "PROCESS-KNOWN-NAME"))
            reasonKey = "FindingHandling.PersistenceOrProcess.Reason";
        else if (RelatedComponentReportPresentation.IsRelatedFinding(finding))
            reasonKey = "FindingHandling.RelatedObservation.Reason";
        else if (finding.IsKnownMalware || finding.Severity >= FindingSeverity.High)
            reasonKey = "FindingHandling.HighRiskReview.Reason";
        else
            reasonKey = "FindingHandling.Get.15";

        return new(FindingDisposition.NeedsReview,
            DisplayText.Get("FindingHandling.Get.13"),
            Reason(reasonKey, finding.HandlingDetailsText.Display),
            DisplayText.Get("FindingHandling.Get.17"),
            false);
    }

    /// <summary>基于可勾选修复项构建同物理目标覆盖索引，仅用于 UI 与导出展示的联动提示。</summary>
    public static FindingTargetCoverageIndex BuildTargetCoverageIndex(
        IEnumerable<(Finding Finding, FindingHandlingInfo Handling)> items,
        RemediationMode mode = RemediationMode.Conservative)
    {
        Dictionary<string, bool> quarantineTargets = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> repairTargets = new(StringComparer.OrdinalIgnoreCase);

        foreach ((Finding finding, FindingHandlingInfo handling) in items)
        {
            if (!handling.CanSelect) continue;
            if (!TryNormalizePhysicalFileTarget(finding.Target, checkDirectoryExists: true, out string normalizedTarget))
                continue;

            Finding projected = RemediationModePolicy.ProjectFinding(finding, mode);
            if (projected.SuggestedActions.Contains(SuggestedActionKind.QuarantineFile))
            {
                bool isArchive = finding.Category == FindingCategory.Archive ||
                    finding.ContentPath?.Contains("!/", StringComparison.Ordinal) == true;
                if (quarantineTargets.TryGetValue(normalizedTarget, out bool existingArchive))
                    quarantineTargets[normalizedTarget] = existingArchive || isArchive;
                else
                    quarantineTargets[normalizedTarget] = isArchive;
            }
            else if (projected.SuggestedActions.Contains(SuggestedActionKind.RepairSteamConfiguration) &&
                finding.ConfigurationKind is SteamConfigurationRepair.PackageRestore or SteamConfigurationRepair.UiFile
                    or SteamConfigurationRepair.Cfg or SteamConfigurationRepair.Marker or SteamConfigurationRepair.Shortcut)
            {
                repairTargets.Add(normalizedTarget);
            }
        }

        return new(quarantineTargets, repairTargets);
    }

    /// <summary>按同物理目标覆盖分类生成界面与报告展示文本；原始单条原因保留在第二行供悬停或明细查阅。</summary>
    public static (string Label, string Reason, string NextStep) FormatCovered(
        FindingHandlingInfo handling,
        FindingTargetCoverageKind coverage) => coverage switch
        {
            FindingTargetCoverageKind.QuarantinedWithArchive => (
                DisplayText.Get("FindingHandling.CoveredArchive.Label"),
                CombineCoveredReason("FindingHandling.CoveredArchive.Reason", handling.Reason),
                DisplayText.Get("FindingHandling.Covered.Next")),
            FindingTargetCoverageKind.QuarantinedWithFile => (
                DisplayText.Get("FindingHandling.CoveredFile.Label"),
                CombineCoveredReason("FindingHandling.CoveredFile.Reason", handling.Reason),
                DisplayText.Get("FindingHandling.Covered.Next")),
            FindingTargetCoverageKind.RepairedWithFile => (
                DisplayText.Get("FindingHandling.CoveredRepair.Label"),
                CombineCoveredReason("FindingHandling.CoveredRepair.Reason", handling.Reason),
                DisplayText.Get("FindingHandling.Covered.Next")),
            _ => (handling.Label, handling.Reason, handling.NextStep)
        };

    internal static bool TryNormalizePhysicalFileTarget(string? target, bool checkDirectoryExists, out string normalizedTarget)
    {
        normalizedTarget = string.Empty;
        if (string.IsNullOrWhiteSpace(target) ||
            target.Contains("!/", StringComparison.Ordinal) ||
            target.Contains("!\\", StringComparison.Ordinal) ||
            !ContentDiscovery.IsLocalSafePath(target))
        {
            return false;
        }

        try
        {
            string full = Path.GetFullPath(target);
            if (full.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
                full = @"\\" + full[8..];
            else if (full.StartsWith(@"\\?\", StringComparison.Ordinal))
                full = full[4..];
            full = Path.TrimEndingDirectorySeparator(full);
            if (string.IsNullOrWhiteSpace(full) || full.EndsWith(':'))
                return false;
            if (checkDirectoryExists && Directory.Exists(full))
                return false;
            normalizedTarget = full;
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    private static string CombineCoveredReason(string summaryKey, string originalReason) =>
        string.IsNullOrWhiteSpace(originalReason)
            ? DisplayText.Get(summaryKey)
            : DisplayText.Get(summaryKey) + Environment.NewLine + originalReason;

    private static string Reason(string id, string? original) => DisplayText.Get(id) +
        (string.IsNullOrWhiteSpace(original) ? "" : Environment.NewLine + DisplayText.Format("Common.RawDetail", original));

    public static FindingHandlingCounts Count(IEnumerable<Finding> findings,
        RemediationMode mode = RemediationMode.Conservative)
    {
        return Count(findings.Where(f => f.Category != FindingCategory.Coverage).Select(f => Get(f, mode)));
    }

    public static FindingHandlingCounts Count(IEnumerable<FindingHandlingInfo> handling)
    {
        FindingHandlingInfo[] items = handling.ToArray();
        return new(items.Count(i => i.Disposition == FindingDisposition.Actionable &&
                i.ScopeStatus is null or FileScopeStatus.Automatic),
            items.Count(i => i.Disposition == FindingDisposition.NeedsReview),
            items.Count(i => i.Disposition == FindingDisposition.Unsupported),
            items.Count(i => i.Disposition == FindingDisposition.Blocked),
            items.Count(i => i.Disposition == FindingDisposition.Informational),
            items.Count(i => i.CanSelect && i.ScopeStatus == FileScopeStatus.RequiresConsent),
            items.Count(i => i.CanSelect && i.ScopeStatus is FileScopeStatus.SensitiveRequiresConsent or FileScopeStatus.NeedsVerification),
            items.Any(i => i.ScopeStatus is not null));
    }
}
