using System.ComponentModel;
using System.Runtime.CompilerServices;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Steam;

namespace SteamSentinel.App.ViewModels;

public sealed class FindingItemViewModel : INotifyPropertyChanged
{
    private bool _isSelected;
    private readonly FileScopeAssessment? _scope;
    private readonly RemediationMode _mode;

    public FindingItemViewModel(Finding finding, RuleSet? rules = null, SteamLayout? layout = null,
        RemediationMode mode = RemediationMode.Conservative, bool isReference = false)
    {
        Finding = finding;
        IsReference = isReference;
        _mode = mode;
        UserSelectedRisk = mode == RemediationMode.Aggressive && RemediationModePolicy.ProjectFinding(finding, mode).UserSelectedRisk;
        _scope = rules is not null && layout is not null ? FindingHandlingPresentation.AssessFileScope(finding, rules, layout, mode) : null;
        // Mode and scope are fixed for this row; changing mode rebuilds the view models.
        // Bindings must not repeat policy projection or filesystem checks while scrolling.
        Handling = FindingHandlingPresentation.Get(finding, _scope, _mode);
        _isSelected = ShouldDefaultSelect(finding, isReference, UserSelectedRisk, CanSelect, _scope);
    }

    /// <summary>判定发现项在结果列表中是否默认勾选：仅在自动可处置范围内预选确认威胁、内嵌核心/更新交接、持久化/进程及高危 Steam 修复项。</summary>
    internal static bool ShouldDefaultSelect(Finding finding, bool isReference, bool userSelectedRisk, bool canSelect,
        FileScopeAssessment? scope)
    {
        if (isReference || userSelectedRisk || !canSelect ||
            scope?.Status is not (null or FileScopeStatus.Automatic))
        {
            return false;
        }

        return finding.IsKnownMalware ||
            finding.RuleId is SteamAlertEmbeddedEvidence.RuleId or SteamAlertUpdateHandoff.RuleId ||
            finding.Category is FindingCategory.Persistence or FindingCategory.Process ||
            finding.Category == FindingCategory.Steam &&
                finding.SuggestedActions.Contains(SuggestedActionKind.RepairSteamConfiguration) &&
                finding.Severity >= FindingSeverity.High;
    }

    public Finding Finding { get; }
    public bool IsReference { get; }
    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (value && !CanSelect) return;
            if (_isSelected == value) return;
            _isSelected = value;
            OnPropertyChanged();
        }
    }
    public bool UserSelectedRisk { get; }
    public FindingHandlingInfo Handling { get; private set; }
    public FindingTargetCoverageKind TargetCoverage { get; private set; }
    public bool IsCoveredByActionableTarget => TargetCoverage != FindingTargetCoverageKind.None;
    public bool CanSelect => Handling.CanSelect;
    public string HandlingLabel => FindingHandlingPresentation.FormatCovered(Handling, TargetCoverage).Label;
    public string HandlingReason => FindingHandlingPresentation.FormatCovered(Handling, TargetCoverage).Reason;

    /// <summary>应用同物理目标已被可修复项覆盖的联动展示状态，不改变底层处置资格或计数口径。</summary>
    internal void ApplyTargetCoverage(FindingTargetCoverageKind coverage)
    {
        if (TargetCoverage == coverage) return;
        TargetCoverage = coverage;
        OnPropertyChanged(string.Empty);
    }

    /// <summary>按当前显示语言重算文本描述并通知列表绑定刷新，保留选中、勾选与同目标覆盖状态。</summary>
    internal void RefreshLocalizedText()
    {
        Handling = FindingHandlingPresentation.Get(Finding, _scope, _mode);
        OnPropertyChanged(string.Empty);
    }

    /// <summary>供表格紧凑展示的处理原因首行摘要，避免截断露出原始记录前缀。</summary>
    public string HandlingReasonSummary
    {
        get
        {
            string reason = HandlingReason;
            int nl = reason.IndexOfAny(['\r', '\n']);
            return nl >= 0 ? reason[..nl].Trim() : reason;
        }
    }

    public string HandlingNextStep => FindingHandlingPresentation.FormatCovered(Handling, TargetCoverage).NextStep;
    public string HandlingDetails => DisplayText.Format("Common.LabelValue", HandlingLabel, HandlingReason) + "\n" + HandlingNextStep;
    public bool IsTrustProxyFinding => FindingHandlingPresentation.IsTrustProxyFinding(Finding);
    public string Severity => ReportExporter.SeverityLabel(Finding.Severity);
    public string Category => ReportExporter.CategoryLabel(Finding.Category);
    public int Score => Finding.Score;
    // 仅纯格式不符折叠项采用简化标题“文件格式提示”，其他归入「信息与参考」的规则保留各自明确标题。
    public string Title => IsReference && Finding.RuleId == "CONTENT-EXTENSION-MISMATCH"
        ? DisplayText.Get("FindingPriority.FormatHint")
        : Finding.TitleText.Display;
    public string Target => Finding.Target;
    public string TargetDisplay => FormatCompactTargetDisplay(Finding.TargetText.Display, Finding.Target, Finding.ContentPath);
    public string TargetToolTip => !string.IsNullOrWhiteSpace(Finding.ContentPath) ? Finding.ContentPath : TargetDisplay;

    /// <summary>
    /// 紧凑格式化目标列文本：若存在压缩包内部成员路径（"!/"），在宿主路径后追加缩略的内部路径，避免同包多条目完全重复。
    /// </summary>
    internal static string FormatCompactTargetDisplay(string targetDisplay, string? rawTarget, string? contentPath)
    {
        if (string.IsNullOrWhiteSpace(contentPath)) return targetDisplay;
        string trimmedContent = contentPath.Trim();
        if (trimmedContent.Equals(rawTarget?.Trim(), StringComparison.OrdinalIgnoreCase) ||
            trimmedContent.Equals(targetDisplay.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return targetDisplay;
        }

        int bang = trimmedContent.IndexOf("!/", StringComparison.Ordinal);
        if (bang >= 0)
        {
            string inner = trimmedContent[(bang + 2)..].TrimStart('/', '\\');
            if (string.IsNullOrEmpty(inner)) return targetDisplay;
            string[] layers = inner.Split("!/", StringSplitOptions.RemoveEmptyEntries);
            if (layers.Length == 0) return targetDisplay;
            string[] compactLayers = new string[layers.Length];
            for (int i = 0; i < layers.Length; i++)
            {
                string[] parts = layers[i].Split(['/', '\\'], StringSplitOptions.RemoveEmptyEntries);
                compactLayers[i] = parts.Length > 2
                    ? "…/" + parts[^1]
                    : parts.Length > 0 ? string.Join('/', parts) : layers[i];
            }
            return $"{targetDisplay} → {string.Join(" → ", compactLayers)}";
        }

        return trimmedContent;
    }
    public string Evidence => Finding.EvidenceDisplay;
    public string Description => Finding.DescriptionText.Display;
    public string Sha256 => Finding.Sha256 ?? string.Empty;
    public string WorkshopId => Finding.AppId is { Length: > 0 } ? $"{Finding.AppId} / {Finding.WorkshopId ?? "—"}" : Finding.WorkshopId ?? string.Empty;

    public event PropertyChangedEventHandler? PropertyChanged;
    private void OnPropertyChanged([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
