using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Rules;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Telemetry;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.Core.Reporting;

/// <summary>
/// 可选环境与路径上下文覆写，便于在不修改全局环境变量的情况下进行确定性测试脱敏。
/// </summary>
public sealed class TelemetryEnvironmentOverrides
{
    public string? UserProfileDirectory { get; init; }
    public string? LocalAppDataDirectory { get; init; }
    public string? AppDataDirectory { get; init; }
    public string? ProgramDataDirectory { get; init; }
    public string? UserName { get; init; }
    public string? MachineName { get; init; }
    public IReadOnlyList<string>? ExtraUserRoots { get; init; }
    public IReadOnlyList<string>? ExtraPersonalRoots { get; init; }
    public IReadOnlyList<string>? KnownAccountAliases { get; init; }
    public string? OsDescription { get; init; }
    public string? OsVersion { get; init; }
    public string? Architecture { get; init; }
    public string? AppVersion { get; init; }
    public string? RuleSetVersion { get; init; }
}

/// <summary>遥测诊断包脱敏与瘦身输入请求。</summary>
public sealed class TelemetrySanitizationInput
{
    public required ScanReport ScanReport { get; init; }
    public RemediationBatchSession? BatchSession { get; init; }
    public RemediationPlan? Plan { get; init; }
    public RemediationRunResult? RunResult { get; init; }
    public RemediationCaseRecord? CaseRecord { get; init; }
    public SteamLayout? SteamLayout { get; init; }
    public string? UserNote { get; init; }
    public IReadOnlyList<string>? RecentErrorLogs { get; init; }
    public TelemetryEnvironmentOverrides? EnvironmentOverrides { get; init; }
    public ClosurePreflightSnapshot? ClosurePreflight { get; init; }
    public bool IncludeBlockerIdentifiers { get; init; }
}

/// <summary>遥测脱敏打包输出结果，包含结构化对象、UTF-8 JSON 与 Brotli 体积指标。</summary>
public sealed record TelemetrySanitizeResult(
    TelemetrySanitizedPackage Package,
    string Json,
    byte[] Utf8JsonBytes,
    int RawJsonBytes,
    int CompressedBytes,
    bool Slimmed,
    int SlimmingTier);

#region 脱敏诊断包模型

/// <summary>脱敏并瘦身后的诊断遥测 JSON 根节点。</summary>
public sealed class TelemetrySanitizedPackage
{
    public int SchemaVersion { get; init; } = 1;
    public bool Slimmed { get; set; }
    public int SlimmingTier { get; set; }
    public string? SlimmingNotice { get; set; }
    public DateTimeOffset GeneratedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public TelemetryAppMetadata App { get; init; } = new();
    public string? UserNote { get; set; }
    public TelemetryScanSection Scan { get; init; } = new();
    public TelemetryRemediationSection? Remediation { get; init; }
    public List<string> RecentErrorLogs { get; init; } = [];
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public TelemetryClosureBlockSection? ClosureBlock { get; set; }
}

public sealed class TelemetryClosureBlockerEntry
{
    public string DirectoryToken { get; init; } = string.Empty;
    public string FileToken { get; init; } = string.Empty;
    public string Reason { get; init; } = string.Empty;
    public string ErrorCode { get; init; } = string.Empty;
    public bool IsRunning { get; init; }
    public bool HasAutostartReference { get; init; }
    public bool IsSigned { get; init; }
    public string SizeBucket { get; init; } = string.Empty;
    public string ReadStatus { get; init; } = string.Empty;
    public bool IsManagedPe { get; init; }
    public int ManifestResourceCount { get; init; }
    public List<string> PInvokeHits { get; init; } = [];
    public bool LoadsSiblingAssembly { get; init; }
    public List<string> FamilyTokenIds { get; init; } = [];
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Sha256 { get; init; }
}

public sealed class TelemetryClosureBlockSection
{
    public bool IsBlocked { get; init; }
    public string? SummaryErrorCode { get; init; }
    public bool IdentifiersIncluded { get; init; }
    public List<TelemetryClosureBlockerEntry> Blockers { get; init; } = [];
    public List<string> PlaceholderNotes { get; init; } = [];
    public List<string> IncompleteChecks { get; init; } = [];
}

/// <summary>脱敏后的应用版本、规则版本与系统平台元数据。</summary>
public sealed class TelemetryAppMetadata
{
    public string ProductVersion { get; init; } = string.Empty;
    public string BuildIdentity { get; init; } = string.Empty;
    public string RuleSetVersion { get; init; } = string.Empty;
    public string OsDescription { get; init; } = string.Empty;
    public string OsVersion { get; init; } = string.Empty;
    public string Architecture { get; init; } = string.Empty;
    public string ProcessArchitecture { get; init; } = string.Empty;
}

/// <summary>脱敏后的扫描报告核心节。</summary>
public sealed class TelemetryScanSection
{
    public Guid ScanId { get; init; }
    public DateTimeOffset StartedAtUtc { get; init; }
    public DateTimeOffset? CompletedAtUtc { get; init; }
    public string MachineName { get; init; } = "[REDACTED_HOST]";
    public string UserName { get; init; } = "[REDACTED_USER]";
    public ScanMode Mode { get; init; }
    public ScanCoverage Coverage { get; init; }
    public int StatusSchemaVersion { get; init; }
    public ScanExecutionState ExecutionState { get; init; }
    public string? ExecutionReasonCode { get; init; }
    public string? LegacyExecutionStatus { get; init; }
    public int RiskFindingCount { get; init; }
    public ScanMetrics Metrics { get; init; } = new();
    public TelemetryScanOptions? ContentScanSettings { get; init; }
    public List<string> Roots { get; set; } = [];
    public List<string> CandidateRoots { get; set; } = [];
    public List<string> ContentSources { get; set; } = [];
    public List<string> ScopeNotes { get; set; } = [];
    public List<ScanRootSummary> RootSummaries { get; set; } = [];
    public List<TelemetryFinding> Findings { get; set; } = [];
    public int FoldedLowFindingCount { get; set; }
    public int DroppedFindingCount { get; set; }
    public Dictionary<string, int>? DroppedFindingRuleCounts { get; set; }
    public TelemetryCoverageSummary CoverageSummary { get; init; } = new();
    public TelemetryWorkerDiagnostics? WorkerDiagnostics { get; set; }
    public TelemetryTrustProxySummary? TrustProxy { get; set; }
    public TelemetryRelatedComponentsSummary? RelatedComponents { get; set; }
    public TelemetryContainersSummary? Containers { get; set; }
}

/// <summary>脱敏后的扫描选项摘要。</summary>
public sealed class TelemetryScanOptions
{
    public ScanMode Mode { get; init; }
    public bool IncludeSystem { get; init; }
    public bool IncludeSteam { get; init; }
    public bool IncludeWorkshop { get; init; }
    public bool IncludeRelatedContent { get; init; }
    public bool IncludeDownloadLocations { get; init; }
    public bool IncludeExecutionHistory { get; init; }
    public bool InspectArchives { get; init; }
    public bool UseAmsi { get; init; }
    public bool HashEveryFile { get; init; }
    public bool InspectDeepSignatures { get; init; }
    public ScanPerformanceMode PerformanceMode { get; init; }
    public int MaximumArchiveDepth { get; init; }
    public long MaximumContentBytes { get; init; }
    public List<string> CustomRoots { get; init; } = [];
    public List<string> ExcludedRoots { get; init; } = [];
    public List<string> RelatedRoots { get; init; } = [];
    public List<string> WorkshopAppIds { get; init; } = [];
}

/// <summary>脱敏后的非纯信息级检出条目，完整保留证据与哈希。</summary>
public sealed class TelemetryFinding
{
    public string Id { get; init; } = string.Empty;
    public string RuleId { get; init; } = string.Empty;
    public FindingCategory Category { get; init; }
    public FindingSeverity Severity { get; init; }
    public int Score { get; init; }
    public string Title { get; init; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string Target { get; init; } = string.Empty;
    public string Evidence { get; set; } = string.Empty;
    public string? ReasonCode { get; init; }
    public string? Sha256 { get; init; }
    public string? ContentPath { get; init; }
    public string? TargetSha256 { get; init; }
    public int? ProcessId { get; init; }
    public string? RelatedFilePath { get; init; }
    public string? RelatedFileSha256 { get; init; }
    public string? ConfigurationKind { get; init; }
    public string? ConfigurationSnapshot { get; set; }
    public string? RegistryHive { get; init; }
    public string? RegistryView { get; init; }
    public string? RegistryKey { get; init; }
    public string? RegistryValueName { get; init; }
    public string? WorkshopId { get; init; }
    public string? AppId { get; init; }
    public string? SourceKind { get; init; }
    public SteamUiEvidence? SteamUiEvidence { get; set; }
    public bool IsKnownMalware { get; init; }
    public bool CanRemediate { get; init; }
    public FindingHandlingReason HandlingReason { get; init; }
    public string? HandlingDetails { get; set; }
    public List<string> DiagnosticObservationIds { get; set; } = [];
    public List<string> AssociationObservationIds { get; set; } = [];
    public RelatedEvidenceTier? AssociationEvidenceTier { get; init; }
    public IReadOnlyList<SuggestedActionKind> SuggestedActions { get; init; } = [];
    public DateTimeOffset DetectedAtUtc { get; init; }

    /// <summary>目标文件字节大小（零隐私排障元数据，仅非负值保留）。</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? FileSize { get; init; }

    /// <summary>目标文件最近写入时间（UTC）。</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? FileLastWriteTimeUtc { get; init; }

    /// <summary>经控制字符剥离、路径/身份擦除与长度裁剪后的 PE 文件版本号。</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PeFileVersion { get; init; }

    /// <summary>经控制字符剥离、路径/身份擦除与长度裁剪后的 PE 产品名称。</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PeProductName { get; init; }

    /// <summary>经控制字符剥离、路径/身份擦除与长度裁剪后的 PE 公司名称。</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PeCompanyName { get; init; }

    /// <summary>经严格校验的数字签名状态枚举名（仅限 1..32 位 ASCII 字母）。</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? SignatureStatusName { get; init; }

    /// <summary>经严格校验的 WinTrust 十六进制错误码（0x + 8 位十六进制）。</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? WinTrustErrorHex { get; init; }

    /// <summary>经白名单字符集校验与去重截断后的 steam.cfg 键名列表（最多 64 个，绝不含值）。</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<string>? ConfigKeyNames { get; init; }
}

/// <summary>折叠后的良性目录覆盖与纯信息条目聚合统计。</summary>
public sealed class TelemetryCoverageSummary
{
    public int TotalCoverageFindings { get; init; }
    public int TotalInformationalFindings { get; init; }
    public int TotalCoverageNotices { get; init; }
    public int TotalCoverageAggregates { get; init; }
    public int TotalCoverageNotes { get; init; }
    public long TotalAggregateOccurrences { get; init; }
    public List<TelemetryCoverageGroup> Groups { get; set; } = [];
}

/// <summary>按规则与原因码折叠的覆盖缺口统计分组。</summary>
public sealed class TelemetryCoverageGroup
{
    public string Kind { get; init; } = string.Empty;
    public string RuleId { get; init; } = string.Empty;
    public string? ReasonCode { get; init; }
    public long Count { get; init; }
    public List<string> SampleTargets { get; set; } = [];
    public List<string> SampleDetails { get; set; } = [];
}

/// <summary>脱敏后的 Worker 运行诊断信息。</summary>
public sealed class TelemetryWorkerDiagnostics
{
    public string Stage { get; init; } = string.Empty;
    public string LastPath { get; init; } = string.Empty;
    public string Operation { get; init; } = string.Empty;
    public long PrivateBytes { get; init; }
    public long PeakPrivateBytes { get; init; }
    public long ManagedBytes { get; init; }
    public DateTimeOffset CapturedAtUtc { get; init; }
    public string? FailureType { get; init; }
    public string? FailureStack { get; set; }
    public string? LauncherIntegrity { get; init; }
}

/// <summary>脱敏后的 TrustProxy 异常保留与正常项聚合摘要。</summary>
public sealed class TelemetryTrustProxySummary
{
    public string TargetUserSid { get; init; } = string.Empty;
    public int TotalProxies { get; init; }
    public int TotalCertificateStores { get; init; }
    public int TotalCertificates { get; init; }
    public int TotalChecks { get; init; }
    public List<TelemetryProxyObservation> AbnormalProxies { get; init; } = [];
    public List<TelemetryCertStoreObservation> AbnormalStores { get; init; } = [];
    public List<TelemetryCertificateObservation> AbnormalCertificates { get; init; } = [];
    public List<DiagnosticCheck> AbnormalChecks { get; init; } = [];
    public List<DiagnosticRelation> RelevantRelations { get; set; } = [];
}

public sealed class TelemetryProxyObservation
{
    public string Id { get; init; } = string.Empty;
    public string Source { get; init; } = string.Empty;
    public string Scope { get; init; } = string.Empty;
    public string? UserSid { get; init; }
    public string Location { get; init; } = string.Empty;
    public DiagnosticReadStatus Status { get; init; }
    public string Detail { get; init; } = string.Empty;
    public bool? ProxyEnabled { get; init; }
    public bool? AutoDetect { get; init; }
    public string? ProxyServer { get; init; }
    public string? ProxyBypass { get; init; }
    public string? AutoConfigUrl { get; init; }
}

public sealed class TelemetryCertStoreObservation
{
    public string Id { get; init; } = string.Empty;
    public string Scope { get; init; } = string.Empty;
    public string StoreName { get; init; } = string.Empty;
    public string Provider { get; init; } = string.Empty;
    public string? UserSid { get; init; }
    public DiagnosticReadStatus Status { get; init; }
    public string Detail { get; init; } = string.Empty;
    public int CertificatesRead { get; init; }
}

public sealed class TelemetryCertificateObservation
{
    public string Id { get; init; } = string.Empty;
    public string StoreObservationId { get; init; } = string.Empty;
    public string DerSha256 { get; init; } = string.Empty;
    public string Sha1Thumbprint { get; init; } = string.Empty;
    public string? DerBase64 { get; set; }
    public string Subject { get; init; } = string.Empty;
    public string Issuer { get; init; } = string.Empty;
    public DateTimeOffset NotBeforeUtc { get; init; }
    public DateTimeOffset NotAfterUtc { get; init; }
    public bool SubjectEqualsIssuer { get; init; }
    public bool? SelfSignatureVerified { get; init; }
    public bool? IsCertificateAuthority { get; init; }
    public string? KeyUsage { get; init; }
    public List<string> EnhancedKeyUsages { get; init; } = [];
    public DiagnosticReadStatus ChainStatus { get; init; }
    public List<string> ChainFlags { get; init; } = [];
    public string ChainDetail { get; init; } = string.Empty;

    /// <summary>关联证书存储区位置枚举令牌（例如 LocalMachine、CurrentUser）。</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? StoreLocation { get; init; }

    /// <summary>关联证书存储区名称枚举令牌（例如 Root、CA、AuthRoot、My）。</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? StoreName { get; init; }
}

/// <summary>脱敏后的关联组件扫描摘要。</summary>
public sealed class TelemetryRelatedComponentsSummary
{
    public string TargetUserSid { get; init; } = string.Empty;
    public int TotalSources { get; init; }
    public int TotalHosts { get; init; }
    public int TotalCandidates { get; init; }
    public int TotalRounds { get; init; }
    public List<RelatedHostObservation> AbnormalHosts { get; set; } = [];
    public List<RelatedComponentCandidate> AbnormalCandidates { get; set; } = [];
    public List<DiagnosticCheck> AbnormalChecks { get; init; } = [];
}

/// <summary>脱敏后的容器扫描摘要及异常顶层容器链。</summary>
public sealed class TelemetryContainersSummary
{
    public int SchemaVersion { get; init; }
    public bool Complete { get; init; }
    public int TotalNodes { get; init; }
    public int CompletedNodes { get; init; }
    public int AbnormalNodesCount { get; init; }
    public Dictionary<string, int> AbnormalStatusCounts { get; init; } = [];
    public ContainerResourceSnapshot Resources { get; init; } = new();
    public List<TelemetryContainerNode> AbnormalAncestorChains { get; set; } = [];
    public List<string> Checks { get; set; } = [];
}

public sealed class TelemetryContainerNode
{
    public Guid NodeId { get; init; }
    public Guid? ParentId { get; init; }
    public ContainerNodeKind Kind { get; init; }
    public string DisplayPath { get; init; } = string.Empty;
    public string OriginalTarget { get; init; } = string.Empty;
    public string? OriginalTargetSha256 { get; init; }
    public string Format { get; init; } = string.Empty;
    public int Depth { get; init; }
    public long Length { get; init; }
    public string? Sha256 { get; init; }
    public ContainerStageStatus Recognition { get; init; }
    public ContainerStageStatus DirectoryRead { get; init; }
    public ContainerStageStatus Decryption { get; init; }
    public ContainerStageStatus Integrity { get; init; }
    public ContainerStageStatus ContentCheck { get; init; }
    public ContainerStageStatus Overall { get; init; }
    public ContentSignatureStatus Signature { get; init; }
    public List<ContainerEngineObservation> Engines { get; init; } = [];
    public VPetFamilyEvidence? VPetFamily { get; init; }
    public List<string> Details { get; set; } = [];
}

/// <summary>脱敏后的处置计划、批量会话、执行结果与持久化案例摘要。</summary>
public sealed class TelemetryRemediationSection
{
    public TelemetryRemediationPlanSummary? Plan { get; set; }
    public TelemetryRemediationBatchSummary? BatchSession { get; set; }
    public TelemetryRemediationRunSummary? RunResult { get; set; }
    public TelemetryRemediationCaseSummary? CaseRecord { get; set; }
}

public sealed class TelemetryRemediationPlanSummary
{
    public Guid PlanId { get; init; }
    public string SchemaVersion { get; init; } = string.Empty;
    public RemediationMode Mode { get; init; }
    public DateTimeOffset CreatedAtUtc { get; init; }
    public DateTimeOffset ExpiresAtUtc { get; init; }
    public string RequestedBy { get; init; } = "[REDACTED_USER]";
    public string RequestedBySid { get; init; } = string.Empty;
    public bool ExplicitFileTargetsRequested { get; init; }
    public int TotalActionCount { get; init; }
    public List<TelemetryRemediationAction> Actions { get; set; } = [];
}

public sealed class TelemetryRemediationAction
{
    public Guid ActionId { get; init; }
    public RemediationActionType Type { get; init; }
    public string DisplayName { get; init; } = string.Empty;
    public string Target { get; init; } = string.Empty;
    public string? ExpectedSha256 { get; init; }
    public string? RepairedSha256 { get; init; }
    public bool IsKnownMalware { get; init; }
    public int ConfidenceScore { get; init; }
    public string? RelatedFilePath { get; init; }
    public string? RelatedFileSha256 { get; init; }
    public string? RegistryHive { get; init; }
    public string? RegistryView { get; init; }
    public string? RegistryKey { get; init; }
    public string? RegistryValueName { get; init; }
    public string? TaskName { get; init; }
    public string? ConfigurationKind { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ContentEvidenceRuleId { get; init; }
    public string? TargetUserSid { get; init; }
}

public sealed class TelemetryRemediationBatchSummary
{
    public Guid SessionId { get; init; }
    public int SelectedFindingCount { get; init; }
    public int PlannedCount { get; init; }
    public int SelectedTargetCount { get; init; }
    public int CompletedCount { get; init; }
    public int ReviewRequiredCount { get; init; }
    public int FailedCount { get; init; }
    public int UnfinishedCount { get; init; }
    public bool ExecutionStarted { get; init; }
    public bool ExecutionFinished { get; init; }
    public string? Interruption { get; init; }
    public string? InterruptionReasonCode { get; init; }
    public List<string> Notes { get; set; } = [];
    public List<RemediationPreparationNote> PreparationNotes { get; set; } = [];
    public List<TelemetryRemediationTargetFailure> NonCompletedTargets { get; init; } = [];
    public List<TelemetryRemediationRunSummary> FailedOrIncompleteRuns { get; init; } = [];
}

public sealed class TelemetryRemediationTargetFailure
{
    public string Key { get; init; } = string.Empty;
    public string Target { get; init; } = string.Empty;
    public bool AddedByAssociation { get; init; }
    public RemediationTargetState State { get; init; }
    public string? ReasonCode { get; init; }
    public string? ReasonDetails { get; init; }
    public List<string> RequiredActions { get; init; } = [];
    public List<string> MissingActions { get; init; } = [];
}

public sealed class TelemetryRemediationRunSummary
{
    public Guid PlanId { get; init; }
    public string PlanIdentitySha256 { get; init; } = string.Empty;
    public Guid IncidentId { get; init; }
    public DateTimeOffset StartedAtUtc { get; init; }
    public DateTimeOffset? CompletedAtUtc { get; init; }
    public bool Success { get; init; }
    public RemediationRunDisposition Disposition { get; init; }
    public RemediationVerificationStatus VerificationStatus { get; init; }
    public string VerificationSummary { get; init; } = string.Empty;
    public string? ManifestPath { get; init; }
    public int TotalActions { get; init; }
    public int SucceededActions { get; init; }
    public List<string> Errors { get; init; } = [];
    public List<TelemetryRemediationActionFailure> NonSucceededActions { get; init; } = [];
}

public sealed class TelemetryRemediationActionFailure
{
    public Guid ActionId { get; init; }
    public RemediationActionType Type { get; init; }
    public string Target { get; init; } = string.Empty;
    public bool Success { get; init; }
    public RemediationExecutionStatus ExecutionStatus { get; init; }
    public string Message { get; init; } = string.Empty;
    public RemediationVerificationStatus VerificationStatus { get; init; }
    public string VerificationSummary { get; init; } = string.Empty;
    public FileOccupancyResult? Occupancy { get; init; }
}

public sealed class TelemetryRemediationCaseSummary
{
    public Guid CaseId { get; init; }
    public string UserSid { get; init; } = string.Empty;
    public DateTimeOffset CreatedAtUtc { get; init; }
    public DateTimeOffset UpdatedAtUtc { get; init; }
    public long Revision { get; init; }
    public Guid? OriginalScanId { get; init; }
    public CaseSessionRequirement SessionRequirement { get; init; }
    public int TotalEpisodes { get; init; }
    public List<Guid> PendingPlanIds { get; init; } = [];
    public List<string> Notes { get; set; } = [];
    public List<TelemetryCaseEpisodeSummary> Episodes { get; set; } = [];
}

public sealed class TelemetryCaseEpisodeSummary
{
    public Guid EpisodeId { get; init; }
    public DateTimeOffset StartedAtUtc { get; init; }
    public DateTimeOffset? CompletedAtUtc { get; init; }
    public CaseSessionTransition Transition { get; init; }
    public CaseReverificationState State { get; init; }
    public int SelectedActionCount { get; init; }
    public string Summary { get; init; } = string.Empty;
    public List<CaseActionVerification> NonVerifiedTargets { get; set; } = [];
    public List<DiagnosticCheck> AbnormalChecks { get; set; } = [];
}

#endregion

/// <summary>
/// 诊断上报隐私净化与智能瘦身引擎。
/// 负责路径分类脱敏（彻底抹除 Windows 用户名/计算机名/SID/Steam 账号/口令与 Token、
/// 保留公开工坊路径与已知恶意证据、匿名化个人目录普通文件），并通过分级裁剪确保单包 Brotli 压缩后严格不超过 512 KiB。
/// </summary>
public static partial class TelemetrySanitizer
{
    /// <summary>用户可选备注允许的最大字符数。</summary>
    public const int MaximumUserNoteCharacters = 200;

    /// <summary>附加局部错误日志允许保留的最大份数。</summary>
    public const int MaximumRecentErrorLogs = 2;

    /// <summary>附加局部错误日志默认仅纳入最近 30 天内记录。</summary>
    public static readonly TimeSpan DefaultRecentErrorLogMaxAge = TimeSpan.FromDays(30);

    /// <summary>单次诊断上报经 Brotli 压缩后的严格体积上限（512 KiB）。</summary>
    public const int MaximumCompressedBytes = 512 * 1024;

    [GeneratedRegex(@"(?im)^\s*UTC:\s*(?<ts>\S+)\s*$", RegexOptions.CultureInvariant)]
    private static partial Regex ErrorLogUtcLineRegex();

    [GeneratedRegex(@"(?im)^\s*Version:\s*(?<ver>\d+\.\d+(?:\.\d+)*)\b", RegexOptions.CultureInvariant)]
    private static partial Regex ErrorLogVersionLineRegex();

    [GeneratedRegex(@"(?im)^\s*SteamSentinel\s+(?<ver>\d+\.\d+(?:\.\d+)*)\b", RegexOptions.CultureInvariant)]
    private static partial Regex LegacyErrorLogHeaderVersionRegex();

    [GeneratedRegex(@"^(?<maj>\d+)\.(?<min>\d+)", RegexOptions.CultureInvariant)]
    private static partial Regex MajorMinorVersionRegex();

    /// <summary>解析错误日志文本中的 UTC 时间戳。</summary>
    internal static DateTimeOffset? TryExtractLogTimestamp(string? log)
    {
        if (string.IsNullOrWhiteSpace(log))
        {
            return null;
        }

        Match match = ErrorLogUtcLineRegex().Match(log);
        if (match.Success &&
            DateTimeOffset.TryParse(
                match.Groups["ts"].Value,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out DateTimeOffset parsed))
        {
            return parsed;
        }

        return null;
    }

    /// <summary>提取版本号字符串中的主版本与次版本号（例如 0.5.0 -> 0, 5）。</summary>
    internal static bool TryParseMajorMinor(string? versionText, out int major, out int minor)
    {
        major = 0;
        minor = 0;
        if (string.IsNullOrWhiteSpace(versionText))
        {
            return false;
        }

        Match match = MajorMinorVersionRegex().Match(versionText.Trim());
        return match.Success &&
               int.TryParse(match.Groups["maj"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out major) &&
               int.TryParse(match.Groups["min"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out minor);
    }

    /// <summary>判断错误日志是否属于当前大版本（主次版本一致）且处于允许时间窗口内。</summary>
    public static bool IsErrorLogRelevantForDiagnostic(
        string? logText,
        string? currentVersion,
        DateTimeOffset? referenceUtc,
        TimeSpan maxAge)
    {
        if (string.IsNullOrWhiteSpace(logText))
        {
            return false;
        }

        Match versionMatch = ErrorLogVersionLineRegex().Match(logText);
        if (!versionMatch.Success)
        {
            versionMatch = LegacyErrorLogHeaderVersionRegex().Match(logText);
        }

        if (versionMatch.Success &&
            TryParseMajorMinor(versionMatch.Groups["ver"].Value, out int logMajor, out int logMinor) &&
            TryParseMajorMinor(currentVersion, out int curMajor, out int curMinor) &&
            (logMajor != curMajor || logMinor != curMinor))
        {
            return false;
        }

        if (referenceUtc.HasValue)
        {
            DateTimeOffset? parsedUtc = TryExtractLogTimestamp(logText);
            if (parsedUtc.HasValue)
            {
                TimeSpan effectiveAge = maxAge > TimeSpan.Zero ? maxAge : DefaultRecentErrorLogMaxAge;
                if (parsedUtc.Value < referenceUtc.Value - effectiveAge)
                {
                    return false;
                }
            }
        }

        return true;
    }

    private static readonly JsonSerializerOptions PackageJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        MaxDepth = 32,
        Converters = { new JsonStringEnumConverter() }
    };

    /// <summary>使用独立参数构造脱敏诊断包并执行体积门控瘦身。</summary>
    public static TelemetrySanitizeResult Sanitize(
        ScanReport scanReport,
        RemediationBatchSession? batchSession = null,
        RemediationPlan? plan = null,
        RemediationRunResult? runResult = null,
        RemediationCaseRecord? caseRecord = null,
        SteamLayout? steamLayout = null,
        string? userNote = null,
        IReadOnlyList<string>? recentErrorLogs = null,
        TelemetryEnvironmentOverrides? environmentOverrides = null)
    {
        ArgumentNullException.ThrowIfNull(scanReport);
        return Sanitize(new TelemetrySanitizationInput
        {
            ScanReport = scanReport,
            BatchSession = batchSession,
            Plan = plan,
            RunResult = runResult,
            CaseRecord = caseRecord,
            SteamLayout = steamLayout,
            UserNote = userNote,
            RecentErrorLogs = recentErrorLogs,
            EnvironmentOverrides = environmentOverrides
        });
    }

    /// <summary>执行完整的诊断数据脱敏、折叠统计、ReportPrivacy 二次擦洗与 Brotli 512 KiB 门控瘦身。</summary>
    public static TelemetrySanitizeResult Sanitize(TelemetrySanitizationInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(input.ScanReport);

        using SanitizationContext context = new(input);
        TelemetrySanitizedPackage package = context.BuildSanitizedPackage();
        return EnforceSizeBudget(package, context);
    }

    private static TelemetrySanitizeResult EnforceSizeBudget(
        TelemetrySanitizedPackage package,
        SanitizationContext context)
    {
        // 先按基线折叠（Tier 0）尝试序列化并检查 Brotli 体积。
        if (TrySerializeAndCheck(package, context, out TelemetrySanitizeResult? result))
        {
            return result!;
        }

        // 第 1 级：裁剪次要根目录摘要、样本样例、TrustProxy 原始 DER 证书字节与过长日志。
        ApplySlimmingTier1(package);
        if (TrySerializeAndCheck(package, context, out result))
        {
            return result!;
        }

        // 第 2 级：裁剪非关键关联组件列表、限制异常容器链长度、仅保留处置失败动作。
        ApplySlimmingTier2(package);
        if (TrySerializeAndCheck(package, context, out result))
        {
            return result!;
        }

        // 第 3 级：折叠低危 Findings 与过长附加描述，优先保住中高危与已知恶意检出。
        ApplySlimmingTier3(package);
        if (TrySerializeAndCheck(package, context, out result))
        {
            return result!;
        }

        // 第 4 级：对极端高熵巨型报告按严重度与恶意标志逐步削减保留 Findings 数量，确保绝对 <= 512 KiB。
        if (TryApplySlimmingTier4(package, context, out result))
        {
            return result!;
        }

        throw MessageExceptions.Create(
            MessageText.Create("V050.Telemetry.SanitizeSizeBudgetFailed", MaximumCompressedBytes),
            msg => new InvalidDataException(msg));
    }

    private static bool TrySerializeAndCheck(
        TelemetrySanitizedPackage package,
        SanitizationContext context,
        out TelemetrySanitizeResult? result)
    {
        if (package.SlimmingTier > 0)
        {
            package.Slimmed = true;
            package.SlimmingNotice = DisplayText.Format(
                "V050.Telemetry.SlimmedNotice",
                MaximumCompressedBytes / 1024,
                package.SlimmingTier);
        }

        JsonNode? rootNode = JsonSerializer.SerializeToNode(package, PackageJsonOptions);
        ReportPrivacy.Scrub(rootNode);
        context.ScrubJsonNodeInPlace(rootNode);

        string json = rootNode?.ToJsonString(PackageJsonOptions) ?? "{}";
        byte[] utf8 = Encoding.UTF8.GetBytes(json);
        byte[] compressed = DiagnosticEnvelopeCrypto.CompressBrotli(utf8);

        if (compressed.Length <= MaximumCompressedBytes)
        {
            result = new TelemetrySanitizeResult(
                package,
                json,
                utf8,
                utf8.Length,
                compressed.Length,
                package.Slimmed,
                package.SlimmingTier);
            return true;
        }

        result = null;
        return false;
    }

    private static void ApplySlimmingTier1(TelemetrySanitizedPackage package)
    {
        package.SlimmingTier = 1;
        package.Scan.CandidateRoots.Clear();
        package.Scan.ContentSources.Clear();
        package.Scan.ScopeNotes.Clear();

        if (package.Scan.RootSummaries.Count > 64)
        {
            package.Scan.RootSummaries = package.Scan.RootSummaries
                .OrderByDescending(r => r.KnownThreats)
                .ThenByDescending(r => r.ActionableFindings)
                .Take(64)
                .ToList();
        }

        if (package.Scan.TrustProxy is not null)
        {
            foreach (TelemetryCertificateObservation cert in package.Scan.TrustProxy.AbnormalCertificates)
            {
                cert.DerBase64 = null;
            }
        }

        if (package.Scan.CoverageSummary.Groups.Count > 32)
        {
            package.Scan.CoverageSummary.Groups = package.Scan.CoverageSummary.Groups
                .OrderByDescending(g => g.Count)
                .Take(32)
                .ToList();
        }

        foreach (TelemetryCoverageGroup group in package.Scan.CoverageSummary.Groups)
        {
            if (group.SampleTargets.Count > 2)
            {
                group.SampleTargets = group.SampleTargets.Take(2).ToList();
            }

            if (group.SampleDetails.Count > 2)
            {
                group.SampleDetails = group.SampleDetails.Take(2).ToList();
            }
        }

        foreach (TelemetryFinding finding in package.Scan.Findings)
        {
            if (finding.ConfigurationSnapshot is { Length: > 512 })
            {
                finding.ConfigurationSnapshot = finding.ConfigurationSnapshot[..511] + "…";
            }
        }

        for (int i = 0; i < package.RecentErrorLogs.Count; i++)
        {
            package.RecentErrorLogs[i] = TruncateText(package.RecentErrorLogs[i], 16 * 1024);
        }
    }

    private static void ApplySlimmingTier2(TelemetrySanitizedPackage package)
    {
        package.SlimmingTier = 2;

        if (package.Scan.RelatedComponents is not null)
        {
            package.Scan.RelatedComponents.AbnormalHosts =
                package.Scan.RelatedComponents.AbnormalHosts.Take(16).ToList();
            package.Scan.RelatedComponents.AbnormalCandidates =
                package.Scan.RelatedComponents.AbnormalCandidates.Take(32).ToList();
        }

        if (package.Scan.Containers is not null)
        {
            if (package.Scan.Containers.AbnormalAncestorChains.Count > 100)
            {
                package.Scan.Containers.AbnormalAncestorChains =
                    package.Scan.Containers.AbnormalAncestorChains.Take(100).ToList();
            }

            foreach (TelemetryContainerNode node in package.Scan.Containers.AbnormalAncestorChains)
            {
                if (node.Details.Count > 2)
                {
                    node.Details = node.Details.Take(2).ToList();
                }
            }

            if (package.Scan.Containers.Checks.Count > 16)
            {
                package.Scan.Containers.Checks = package.Scan.Containers.Checks.Take(16).ToList();
            }
        }

        if (package.Scan.TrustProxy is not null && package.Scan.TrustProxy.RelevantRelations.Count > 64)
        {
            package.Scan.TrustProxy.RelevantRelations = package.Scan.TrustProxy.RelevantRelations.Take(64).ToList();
        }

        if (package.Remediation?.Plan is not null && package.Remediation.Plan.Actions.Count > 64)
        {
            package.Remediation.Plan.Actions = package.Remediation.Plan.Actions.Take(64).ToList();
        }

        if (package.Remediation?.CaseRecord is not null)
        {
            foreach (TelemetryCaseEpisodeSummary episode in package.Remediation.CaseRecord.Episodes)
            {
                if (episode.NonVerifiedTargets.Count > 32)
                {
                    episode.NonVerifiedTargets = episode.NonVerifiedTargets.Take(32).ToList();
                }

                if (episode.AbnormalChecks.Count > 16)
                {
                    episode.AbnormalChecks = episode.AbnormalChecks.Take(16).ToList();
                }
            }
        }

        for (int i = 0; i < package.RecentErrorLogs.Count; i++)
        {
            package.RecentErrorLogs[i] = TruncateText(package.RecentErrorLogs[i], 4096);
        }
    }

    private static void ApplySlimmingTier3(TelemetrySanitizedPackage package)
    {
        package.SlimmingTier = 3;

        if (package.Scan.Containers is not null)
        {
            package.Scan.Containers.AbnormalAncestorChains.Clear();
            package.Scan.Containers.Checks.Clear();
        }

        if (package.Scan.RootSummaries.Count > 16)
        {
            package.Scan.RootSummaries = package.Scan.RootSummaries.Take(16).ToList();
        }

        if (package.Scan.WorkerDiagnostics is not null &&
            package.Scan.WorkerDiagnostics.FailureStack is { Length: > 2048 })
        {
            package.Scan.WorkerDiagnostics.FailureStack =
                package.Scan.WorkerDiagnostics.FailureStack[..2047] + "…";
        }

        List<TelemetryFinding> prioritized = [];
        List<TelemetryFinding> excessLow = [];

        foreach (TelemetryFinding finding in package.Scan.Findings
                     .OrderByDescending(f => f.IsKnownMalware)
                     .ThenByDescending(f => f.Severity)
                     .ThenByDescending(f => f.Score))
        {
            if (finding.Severity <= FindingSeverity.Low && !finding.IsKnownMalware)
            {
                if (prioritized.Count(f => f.Severity <= FindingSeverity.Low && !f.IsKnownMalware) >= 200)
                {
                    excessLow.Add(finding);
                    continue;
                }

                finding.DiagnosticObservationIds.Clear();
                finding.AssociationObservationIds.Clear();
                finding.HandlingDetails = TruncateNullable(finding.HandlingDetails, 256);
                finding.Description = TruncateText(finding.Description, 256);
                finding.Evidence = TruncateText(finding.Evidence, 512);
                finding.SteamUiEvidence = null;
            }
            else if (finding.Severity == FindingSeverity.Medium && !finding.IsKnownMalware)
            {
                finding.DiagnosticObservationIds.Clear();
                finding.AssociationObservationIds.Clear();
                finding.HandlingDetails = TruncateNullable(finding.HandlingDetails, 512);
            }

            prioritized.Add(finding);
        }

        package.Scan.Findings = prioritized;
        package.Scan.FoldedLowFindingCount += excessLow.Count;
    }

    private static bool TryApplySlimmingTier4(
        TelemetrySanitizedPackage package,
        SanitizationContext context,
        out TelemetrySanitizeResult? result)
    {
        package.SlimmingTier = 4;

        List<TelemetryFinding> orderedAll = package.Scan.Findings
            .OrderByDescending(f => f.IsKnownMalware)
            .ThenByDescending(f => f.Severity)
            .ThenByDescending(f => f.Score)
            .ToList();

        foreach (TelemetryFinding finding in orderedAll)
        {
            finding.DiagnosticObservationIds.Clear();
            finding.AssociationObservationIds.Clear();
            finding.ConfigurationSnapshot = null;
            finding.HandlingDetails = TruncateNullable(finding.HandlingDetails, 256);
            finding.Description = TruncateText(finding.Description, 512);
            finding.Evidence = TruncateText(finding.Evidence, 512);
            finding.SteamUiEvidence = null;
        }

        package.Scan.RootSummaries.Clear();
        package.Scan.Roots = package.Scan.Roots.Take(8).ToList();

        int[] caps = [500, 250, 120, 60, 25, 10, 0];
        foreach (int cap in caps)
        {
            if (cap <= 60)
            {
                package.Scan.TrustProxy = null;
                package.Scan.RelatedComponents = null;
                package.Scan.CoverageSummary.Groups = package.Scan.CoverageSummary.Groups.Take(8).ToList();
                if (package.Remediation?.Plan is not null)
                {
                    package.Remediation.Plan.Actions.Clear();
                }
            }

            if (cap <= 25)
            {
                package.RecentErrorLogs.Clear();
                package.Scan.WorkerDiagnostics = null;
            }

            List<TelemetryFinding> kept = orderedAll.Take(cap).ToList();
            List<TelemetryFinding> dropped = orderedAll.Skip(cap).ToList();
            package.Scan.Findings = kept;
            package.Scan.DroppedFindingCount = dropped.Count;
            package.Scan.DroppedFindingRuleCounts = dropped.Count == 0
                ? null
                : dropped.GroupBy(f => f.RuleId, StringComparer.OrdinalIgnoreCase)
                    .OrderByDescending(g => g.Count())
                    .Take(32)
                    .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);

            if (TrySerializeAndCheck(package, context, out result))
            {
                return true;
            }
        }

        result = null;
        return false;
    }

    private static string TruncateText(string value, int maxLength)
    {
        if (string.IsNullOrEmpty(value) || value.Length <= maxLength)
        {
            return value;
        }

        int cut = Math.Max(0, maxLength - 1);
        if (cut > 0 && char.IsHighSurrogate(value[cut - 1]))
        {
            cut--;
        }

        return value[..cut] + "…";
    }

    private static string? TruncateNullable(string? value, int maxLength) =>
        value is null ? null : TruncateText(value, maxLength);

    /// <summary>单次打包期间的临时盐与脱敏状态上下文（调用结束后立即销毁 128-bit 随机盐）。</summary>
    private sealed partial class SanitizationContext : IDisposable
    {
        private static readonly HashSet<string> GenericSystemDirectoryTokens = new(StringComparer.OrdinalIgnoreCase)
        {
            "windows", "system32", "syswow64", "program", "programdata", "steam", "steamsentinel",
            "users", "public", "default", "desktop", "downloads", "documents", "appdata",
            "local", "roaming", "locallow", "common", "temp", "tmp", "bin", "config"
        };

        private static readonly HashSet<string> NonUserProfileFolderNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "Public", "Default", "Default User", "All Users"
        };

        private static readonly HashSet<string> PersonalSubfolderMarkers = new(StringComparer.OrdinalIgnoreCase)
        {
            "Desktop", "Downloads", "Documents", "My Documents", "OneDrive",
            "Pictures", "Music", "Videos", "Favorites", "Links", "Saved Games", "Contacts",
            "桌面", "下载", "文档", "图片", "视频", "音乐"
        };

        [GeneratedRegex(@"(?<![A-Za-z0-9])S-1-(?:5-21|12-1)(?:-\d+)+(?![A-Za-z0-9])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
        private static partial Regex UserSidRegex();

        [GeneratedRegex(@"(?<![0-9])7656119\d{10}(?![0-9])", RegexOptions.CultureInvariant)]
        private static partial Regex SteamId64Regex();

        [GeneratedRegex(@"(?i)(?<![A-Za-z0-9])(?<prefix>[A-Za-z]:[\\/])Users[\\/](?<user>[^\\/\r\n<>:""|?*]+)(?:[\\/]AppData[\\/](?<appdata>Local|Roaming|LocalLow))?(?=$|[\\/""'\s;；，。！？\)）\]】])", RegexOptions.CultureInvariant)]
        private static partial Regex WindowsUsersPathRegex();

        [GeneratedRegex(@"(?im)(?<key>(?:authorization|cookie|bearer|api[_-]?key|client[_-]?secret|x-api-key)\s*[:=]\s*|Bearer\s+)[^\r\n""';&]+", RegexOptions.CultureInvariant)]
        private static partial Regex ExtendedHeaderSecretRegex();

        [GeneratedRegex(@"(?i)(?<key>""(?:AccountName|PersonaName)""\s+"")(?:\\.|[^""])*""", RegexOptions.CultureInvariant)]
        private static partial Regex VdfAccountEntryRegex();

        [GeneratedRegex(@"(?i)(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\r\n<>""'|?*;`；，。！？（）【】]+?\.[A-Za-z0-9]{1,12}(?=$|[\s""'<>|;；，。！？\)）\]】!])", RegexOptions.CultureInvariant)]
        private static partial Regex EmbeddedWindowsFilePathRegex();

        [GeneratedRegex(@"(?i)%(?:USERPROFILE|USERROOT_\d+)%[\\/][^\r\n%<>""'|?*;`；，。！？（）【】]+?\.[A-Za-z0-9]{1,12}(?=$|[\s""'<>|;；，。！？\)）\]】!])", RegexOptions.CultureInvariant)]
        private static partial Regex EmbeddedPlaceholderFilePathRegex();

        [GeneratedRegex(@"^[A-Za-z]{1,32}\z", RegexOptions.CultureInvariant)]
        private static partial Regex SafeSignatureStatusNameRegex();

        [GeneratedRegex(@"^0x[0-9A-Fa-f]{8}\z", RegexOptions.CultureInvariant)]
        private static partial Regex SafeWinTrustErrorHexRegex();

        [GeneratedRegex(@"^[A-Za-z0-9_.-]{1,64}\z", RegexOptions.CultureInvariant)]
        private static partial Regex SafeConfigKeyNameRegex();

        [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9_]{0,31}\z", RegexOptions.CultureInvariant)]
        private static partial Regex SafeStoreTokenRegex();

        private readonly TelemetrySanitizationInput _input;
        private readonly byte[] _ephemeralSalt;
        private readonly List<(string Prefix, string Placeholder)> _pathPrefixRules = [];
        private readonly HashSet<string> _knownDirectoryRoots = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _personalRoots = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _mappedSteamRoots = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _personalDirAliases = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _confirmedMalwarePaths = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _sensitiveUserNames = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _sensitiveMachineNames = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _sensitiveAccountAliases = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _sidPseudonyms = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _explicitSidLookup = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _steamIdPseudonyms = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _personalFileAliases = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _personalFileNameAliases = new(StringComparer.OrdinalIgnoreCase);
        private bool _disposed;

        public SanitizationContext(TelemetrySanitizationInput input)
        {
            _input = input;
            IndexBlockerIdentifiers();
            // 单次打包生成 128-bit 临时随机盐，严禁跨包复用或写入输出。
            _ephemeralSalt = RandomNumberGenerator.GetBytes(16);

            InitializeEnvironmentAndRoots();
            IndexConfirmedMalwarePaths();
            CollectLoginUsersSensitiveTokens();
            PreIndexInputPathsAndIdentities();
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            CryptographicOperations.ZeroMemory(_ephemeralSalt);
            _disposed = true;
        }

        public TelemetrySanitizedPackage BuildSanitizedPackage()
        {
            TelemetryEnvironmentOverrides? env = _input.EnvironmentOverrides;
            ScanReport report = _input.ScanReport;

            TelemetryAppMetadata app = new()
            {
                ProductVersion = SanitizeText(env?.AppVersion ?? report.ProductVersion),
                BuildIdentity = SanitizeText(report.BuildIdentity),
                RuleSetVersion = SanitizeText(env?.RuleSetVersion ?? report.RuleSetVersion),
                OsDescription = SanitizeText(env?.OsDescription ?? RuntimeInformation.OSDescription),
                OsVersion = SanitizeText(env?.OsVersion ?? Environment.OSVersion.Version.ToString()),
                Architecture = SanitizeText(env?.Architecture ?? RuntimeInformation.OSArchitecture.ToString()),
                ProcessArchitecture = RuntimeInformation.ProcessArchitecture.ToString()
            };

            string? sanitizedNote = null;
            if (!string.IsNullOrWhiteSpace(_input.UserNote))
            {
                string trimmed = _input.UserNote.Trim();
                sanitizedNote = TruncateText(SanitizeText(trimmed), MaximumUserNoteCharacters);
            }

            TelemetrySanitizedPackage package = new()
            {
                GeneratedAtUtc = DateTimeOffset.UtcNow,
                App = app,
                UserNote = sanitizedNote,
                Scan = BuildScanSection(report),
                Remediation = BuildRemediationSection(),
                RecentErrorLogs = BuildRecentErrorLogs(),
                ClosureBlock = BuildClosureBlock()
            };

            return package;
        }

        public void ScrubJsonNodeInPlace(JsonNode? node)
        {
            if (node is JsonObject obj)
            {
                foreach (string key in obj.Select(pair => pair.Key).ToArray())
                {
                    // This subtree is projected entirely from constants and validated primitives.
                    if (key == "closureBlock" && obj[key] is JsonObject) continue;
                    if (obj[key] is JsonValue value && value.TryGetValue(out string? text) && text is not null)
                    {
                        // 此时结构化字段与路径分类脱敏已完成，仅作兜底密文/用户名/SID/账号擦洗，避免把已确认恶意文件名二次改写。
                        obj[key] = ScrubFreeTextTokens(text, scrubKnownPersonalFilenames: false);
                    }
                    else
                    {
                        ScrubJsonNodeInPlace(obj[key]);
                    }
                }
            }
            else if (node is JsonArray array)
            {
                for (int i = 0; i < array.Count; i++)
                {
                    if (array[i] is JsonValue value && value.TryGetValue(out string? text) && text is not null)
                    {
                        array[i] = ScrubFreeTextTokens(text, scrubKnownPersonalFilenames: false);
                    }
                    else
                    {
                        ScrubJsonNodeInPlace(array[i]);
                    }
                }
            }
        }

        private static readonly HashSet<string> ClosureCodes = new(StringComparer.Ordinal)
        {
            "closure.access_denied", "closure.autostart_limit", "closure.claim_hash_mismatch",
            "closure.claim_invalid", "closure.claim_missing", "closure.embedded_proof_failed",
            "closure.file_changed", "closure.handoff_invalid", "closure.handoff_uncovered",
            "closure.live_process_uncovered", "closure.live_process_unreadable", "closure.missing_quarantine",
            "closure.missing_stop_host", "closure.plan_identity_mismatch", "closure.preflight_failed",
            "closure.reparse_point_rejected",
            "closure.resident_unknown_payload", "closure.run_entry_indirect_mention", "closure.run_entry_uncovered",
            "closure.run_unreadable", "closure.scheduled_tasks_access_denied", "closure.script_host_unreadable",
            "closure.script_limit_or_path", "closure.shortcuts_unreadable", "closure.systray_system_copy"
        };

        private static readonly string[] RegisteredDirectories =
            ["SteamAlertDemo", "DeskMateHost", "DeskMate", "WceStudents", "SteamAlertUpdater", "Updater", "cache", "Caches"];
        private static readonly Lazy<HashSet<string>> RegisteredFiles = new(() =>
        {
            // Only compiled names and the embedded rule catalogue qualify. Report flags are not an allowlist.
            var names = RuleLoader.LoadEmbedded().KnownProcessNames.ToHashSet(StringComparer.OrdinalIgnoreCase);
            names.UnionWith(["systray.exe", "Application Frame Host.exe", "361.exe", "SteamAlertResident.exe",
                "DeskMateResident.exe", "DeskMate.exe", "SteamIfeoLoader.exe", "SA_Setup.exe", "LnkSetup.exe",
                "sa_watch.ps1", "watchdog.ps1", "sa_updater.ps1", "update.ps1", "sa_launch.ps1", "new.exe",
                "SteamAlertCore.dll", "steamwrap.exe", "DuskHaven.dll", "PWLoader.dll"]);
            return names;
        });

        private static string? SafeCode(string? code) => code is null ? null : ClosureCodes.Contains(code) ? code : "closure.other";
        private static string FileToken(string name) => RegisteredFiles.Value.TryGetValue(name, out string? known) ? known : "[UNKNOWN_FILE]";
        private static string Leaf(string path) => path[(path.LastIndexOfAny(['\\', '/']) + 1)..];

        private TelemetryClosureBlockSection? BuildClosureBlock()
        {
            if (_input.ClosurePreflight is not { } snapshot) return null;
            return new()
            {
                IsBlocked = snapshot.IsBlocked,
                SummaryErrorCode = SafeCode(snapshot.SummaryErrorCode),
                IdentifiersIncluded = _input.IncludeBlockerIdentifiers,
                PlaceholderNotes = snapshot.PlaceholderNotes.Select(n => SafeCode(n)!).Distinct().ToList(),
                IncompleteChecks = snapshot.IncompleteChecks.Select(n => SafeCode(n)!).Distinct().ToList(),
                Blockers = snapshot.Blockers.Select(item =>
                {
                    string path = item.LocalPath.Replace('/', '\\');
                    int index = path.LastIndexOf('\\');
                    string parent = index >= 0 ? Leaf(path[..index]) : "";
                    var fp = item.Fingerprint;
                    return new TelemetryClosureBlockerEntry
                    {
                        DirectoryToken = RegisteredDirectories.FirstOrDefault(d => d.Equals(parent, StringComparison.OrdinalIgnoreCase)) ?? "[UNKNOWN_DIR]",
                        FileToken = FileToken(item.FileName),
                        Reason = Enum.IsDefined(item.Reason) ? item.Reason.ToString() : nameof(ClosureBlockReason.Other),
                        ErrorCode = SafeCode(item.ErrorCode)!,
                        IsRunning = item.IsRunning,
                        HasAutostartReference = item.HasAutostartReference,
                        IsSigned = item.IsSigned,
                        SizeBucket = SteamAlertClosurePreflight.BucketFileSize(item.FileSizeBytes),
                        ReadStatus = fp.ReadStatus is "Complete" or "NotPE" or "NativePE" or "InvalidPE" or "TooLarge" or
                            "AccessDenied" or "FileChanged" or "ReparsePointRejected" or "LiveProcessUnreadable" or "Unreadable"
                            ? fp.ReadStatus : "Other",
                        IsManagedPe = fp.IsManagedPe,
                        ManifestResourceCount = Math.Max(0, fp.ManifestResourceCount),
                        PInvokeHits = ClosureFileFingerprint.ImportNames.Intersect(fp.PInvokeHits, StringComparer.Ordinal).ToList(),
                        LoadsSiblingAssembly = fp.LoadsSiblingAssembly,
                        FamilyTokenIds = ClosureFileFingerprint.FamilyTokens.Intersect(fp.FamilyTokenIds, StringComparer.Ordinal).ToList(),
                        Sha256 = _input.IncludeBlockerIdentifiers && item.Reason != ClosureBlockReason.ReparsePointRejected &&
                            Validation.IsHexSha256(item.Sha256) ? item.Sha256 : null
                    };
                }).ToList()
            };
        }

        // A blocker can also occur in an existing finding, a preparation note or a log.
        // The opt-in covers its dedicated digest field only.
        private readonly HashSet<string> _blockerPaths = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _blockerHashes = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _blockerReplacements = new(StringComparer.OrdinalIgnoreCase);

        private void IndexBlockerIdentifiers()
        {
            if (_input.ClosurePreflight is not { } snapshot) return;
            foreach (var item in snapshot.Blockers)
            {
                foreach (string path in new[] { item.LocalPath, item.DisplayPath }.Where(p => !string.IsNullOrWhiteSpace(p)))
                {
                    _blockerPaths.Add(NormalizePathLookupKey(path));
                    _blockerReplacements[path] = "[BLOCKER_PATH]";
                    _blockerReplacements[path.Replace('\\', '/')] = "[BLOCKER_PATH]";
                }
                if (Validation.IsHexSha256(item.Sha256))
                {
                    _blockerHashes.Add(item.Sha256!);
                    _blockerReplacements[item.Sha256!] = "[REDACTED]";
                }
                foreach (string leaf in new[] { item.FileName, Leaf(item.LocalPath) })
                    if (leaf.Length > 0 && !RegisteredFiles.Value.Contains(leaf))
                        _blockerReplacements[leaf] = leaf.StartsWith("cs_", StringComparison.OrdinalIgnoreCase) ? "cs_[REDACTED]" : "[UNKNOWN_FILE]";
            }
        }

        private bool MatchesBlocker(string? path, string? hash = null) =>
            _blockerPaths.Count > 0 && path is not null && _blockerPaths.Contains(NormalizePathLookupKey(path)) ||
            hash is not null && _blockerHashes.Contains(hash);

        [GeneratedRegex(@"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}(?![A-Za-z0-9_%+-])", RegexOptions.CultureInvariant)]
        private static partial Regex GenericEmailRegex();

        [GeneratedRegex(@"(?i)(?<![a-z0-9_])cs_(?!\[REDACTED\])[^\\/:*?""<>|\r\n,;；，。\]\)]+?\.[A-Za-z0-9]{1,16}(?=$|[\s""'<>|,.;；，。！？\)）\]】])", RegexOptions.CultureInvariant)]
        private static partial Regex SpacedCacheFileRegex();

        [GeneratedRegex(@"(?i)(?<![a-z0-9_])cs_(?!\[REDACTED\])[^\s\\/:*?""<>|;，。；\]\)]+", RegexOptions.CultureInvariant)]
        private static partial Regex CacheFileRegex();

        private static string StripBidiAndUnsafeControls(string text)
        {
            if (string.IsNullOrEmpty(text)) return text;
            bool needsClean = false;
            foreach (char c in text)
            {
                if ((char.IsControl(c) && c is not ('\r' or '\n' or '\t')) ||
                    c is '\u061c' or '\u200e' or '\u200f' or >= '\u202a' and <= '\u202e' or >= '\u2066' and <= '\u2069')
                {
                    needsClean = true;
                    break;
                }
            }
            if (!needsClean) return text;
            StringBuilder sb = new(text.Length);
            foreach (char c in text)
            {
                if ((char.IsControl(c) && c is not ('\r' or '\n' or '\t')) ||
                    c is '\u061c' or '\u200e' or '\u200f' or >= '\u202a' and <= '\u202e' or >= '\u2066' and <= '\u2069')
                    continue;
                sb.Append(c);
            }
            return sb.ToString();
        }

        private string ScrubBlockerText(string text)
        {
            // 按键长降序执行替换，防止短文件名后缀（如 helper.exe）抢先替换导致长文件名（SecretCorp_helper.exe）泄露自定义前缀。
            foreach (var pair in _blockerReplacements.OrderByDescending(p => p.Key.Length))
                text = text.Replace(pair.Key, pair.Value, StringComparison.OrdinalIgnoreCase);
            text = SpacedCacheFileRegex().Replace(text, match =>
                RegisteredFiles.Value.Contains(match.Value) ? match.Value : "cs_[REDACTED]");
            return CacheFileRegex().Replace(text, match =>
                RegisteredFiles.Value.Contains(match.Value) ? match.Value : "cs_[REDACTED]");
        }

        private void InitializeEnvironmentAndRoots()
        {
            TelemetryEnvironmentOverrides? env = _input.EnvironmentOverrides;
            ScanReport report = _input.ScanReport;

            RegisterSensitiveMachineName(Environment.MachineName);
            RegisterSensitiveMachineName(report.MachineName);
            RegisterSensitiveMachineName(env?.MachineName);
            RegisterSensitiveMachineName(_input.CaseRecord?.BaselineSession?.MachineName);

            RegisterSensitiveUserName(Environment.UserName);
            RegisterSensitiveUserName(report.UserName);
            RegisterSensitiveUserName(_input.Plan?.RequestedBy);
            RegisterSensitiveUserName(env?.UserName);

            // SteamRoots 与 LibraryRoots 优先映射，避免 Steam 位于用户目录下时先被 %USERPROFILE% 掩盖。
            if (_input.SteamLayout is { } layout)
            {
                for (int i = 0; i < layout.SteamRoots.Count; i++)
                {
                    string normalized = NormalizeDirectoryPath(layout.SteamRoots[i]);
                    if (string.IsNullOrEmpty(normalized) || !_mappedSteamRoots.Add(normalized))
                    {
                        continue;
                    }

                    string placeholder = i == 0 ? "%STEAMROOT%" : $"%STEAMROOT_{i + 1}%";
                    AddPrefixRule(normalized, placeholder);
                    _knownDirectoryRoots.Add(normalized);
                    ExtractUsernameFromPath(normalized);
                }

                int libIndex = 1;
                foreach (string libRoot in layout.LibraryRoots)
                {
                    string normalized = NormalizeDirectoryPath(libRoot);
                    if (string.IsNullOrEmpty(normalized) || !_mappedSteamRoots.Add(normalized))
                    {
                        continue;
                    }

                    AddPrefixRule(normalized, $"%STEAMLIB_{libIndex++}%");
                    _knownDirectoryRoots.Add(normalized);
                    ExtractUsernameFromPath(normalized);
                }

                foreach (string workshopRoot in layout.WorkshopRoots)
                {
                    string normalized = NormalizeDirectoryPath(workshopRoot);
                    if (!string.IsNullOrEmpty(normalized))
                    {
                        _mappedSteamRoots.Add(normalized);
                        _knownDirectoryRoots.Add(normalized);
                    }
                }
            }

            string? userProfile = ResolveFolder(env?.UserProfileDirectory, Environment.SpecialFolder.UserProfile);
            string? localAppData = ResolveFolder(env?.LocalAppDataDirectory, Environment.SpecialFolder.LocalApplicationData);
            string? appData = ResolveFolder(env?.AppDataDirectory, Environment.SpecialFolder.ApplicationData);
            string? programData = ResolveFolder(env?.ProgramDataDirectory, Environment.SpecialFolder.CommonApplicationData);

            if (!string.IsNullOrEmpty(localAppData))
            {
                AddPrefixRule(localAppData, "%LOCALAPPDATA%");
                _knownDirectoryRoots.Add(localAppData);
                ExtractUsernameFromPath(localAppData);
            }

            if (!string.IsNullOrEmpty(appData))
            {
                AddPrefixRule(appData, "%APPDATA%");
                _knownDirectoryRoots.Add(appData);
                ExtractUsernameFromPath(appData);
            }

            if (!string.IsNullOrEmpty(userProfile))
            {
                AddPrefixRule(Path.Combine(userProfile, "AppData", "Local"), "%LOCALAPPDATA%");
                AddPrefixRule(Path.Combine(userProfile, "AppData", "Roaming"), "%APPDATA%");
                AddPrefixRule(Path.Combine(userProfile, "AppData", "LocalLow"), @"%USERPROFILE%\AppData\LocalLow");
                AddPrefixRule(userProfile, "%USERPROFILE%");
                _knownDirectoryRoots.Add(userProfile);
                ExtractUsernameFromPath(userProfile);

                foreach (string sub in PersonalSubfolderMarkers)
                {
                    string subPath = NormalizeDirectoryPath(Path.Combine(userProfile, sub));
                    _knownDirectoryRoots.Add(subPath);
                    _personalRoots.Add(subPath);
                }
            }

            if (!string.IsNullOrEmpty(programData))
            {
                AddPrefixRule(programData, "%PROGRAMDATA%");
                _knownDirectoryRoots.Add(programData);
            }

            foreach (Environment.SpecialFolder specialFolder in new[]
                     {
                         Environment.SpecialFolder.Desktop,
                         Environment.SpecialFolder.DesktopDirectory,
                         Environment.SpecialFolder.MyDocuments,
                         Environment.SpecialFolder.MyPictures,
                         Environment.SpecialFolder.MyMusic,
                         Environment.SpecialFolder.MyVideos
                     })
            {
                string folder = NormalizeDirectoryPath(Environment.GetFolderPath(specialFolder));
                if (!string.IsNullOrEmpty(folder))
                {
                    _knownDirectoryRoots.Add(folder);
                    _personalRoots.Add(folder);
                }
            }

            int customIndex = 1;
            if (env?.ExtraUserRoots is not null)
            {
                foreach (string root in env.ExtraUserRoots)
                {
                    string normalized = NormalizeDirectoryPath(root);
                    if (string.IsNullOrEmpty(normalized))
                    {
                        continue;
                    }

                    AddPrefixRule(normalized, $"%USERROOT_{customIndex++}%");
                    _knownDirectoryRoots.Add(normalized);
                    _personalRoots.Add(normalized);
                    ExtractUsernameFromPath(normalized);
                }
            }

            if (env?.ExtraPersonalRoots is not null)
            {
                foreach (string root in env.ExtraPersonalRoots)
                {
                    string normalized = NormalizeDirectoryPath(root);
                    if (!string.IsNullOrEmpty(normalized))
                    {
                        _knownDirectoryRoots.Add(normalized);
                        _personalRoots.Add(normalized);
                        ExtractUsernameFromPath(normalized);
                    }
                }
            }

            HashSet<string> knownFileTargets = CollectKnownFileTargets(report);
            IEnumerable<string> customAndScanRoots = (report.ContentScanSettings?.CustomRoots ?? Enumerable.Empty<string>())
                .Concat(report.Roots);
            foreach (string rawRoot in customAndScanRoots)
            {
                string normalized = NormalizeDirectoryPath(rawRoot);
                if (string.IsNullOrEmpty(normalized))
                {
                    continue;
                }

                bool isSingleFile = File.Exists(normalized) ||
                    (!Directory.Exists(normalized) &&
                     (knownFileTargets.Contains(normalized) || LooksLikeSingleFilePath(normalized)));
                if (isSingleFile)
                {
                    normalized = NormalizeDirectoryPath(Path.GetDirectoryName(normalized));
                }

                if (ShouldRegisterAsCustomUserRoot(normalized, userProfile, localAppData, appData, programData))
                {
                    AddPrefixRule(normalized, $"%USERROOT_{customIndex++}%");
                    _knownDirectoryRoots.Add(normalized);
                    _personalRoots.Add(normalized);
                    ExtractUsernameFromPath(normalized);
                }
            }

            if (env?.KnownAccountAliases is not null)
            {
                foreach (string alias in env.KnownAccountAliases)
                {
                    RegisterSensitiveAccountAlias(alias);
                }
            }

            foreach (string root in report.Roots.Concat(report.CandidateRoots))
            {
                string normalized = NormalizeDirectoryPath(root);
                if (!string.IsNullOrEmpty(normalized))
                {
                    _knownDirectoryRoots.Add(normalized);
                    ExtractUsernameFromPath(normalized);
                }
            }

            // 前缀规则按长度降序排列，确保最精确路径优先匹配。
            _pathPrefixRules.Sort((left, right) => right.Prefix.Length.CompareTo(left.Prefix.Length));
        }

        private void IndexConfirmedMalwarePaths()
        {
            foreach (Finding finding in _input.ScanReport.Findings)
            {
                if (!finding.IsKnownMalware)
                {
                    continue;
                }

                AddConfirmedMalwarePath(finding.Target);
                AddConfirmedMalwarePath(finding.ContentPath);
                AddConfirmedMalwarePath(finding.RelatedFilePath);
            }

            if (_input.Plan is not null)
            {
                foreach (RemediationAction action in _input.Plan.Actions.Where(a => a.IsKnownMalware))
                {
                    AddConfirmedMalwarePath(action.Target);
                    AddConfirmedMalwarePath(action.RelatedFilePath);
                }
            }

            if (_input.BatchSession is not null)
            {
                foreach (RemediationAction action in _input.BatchSession.Plans.SelectMany(p => p.Actions).Where(a => a.IsKnownMalware))
                {
                    AddConfirmedMalwarePath(action.Target);
                    AddConfirmedMalwarePath(action.RelatedFilePath);
                }
            }

            if (_input.CaseRecord is not null)
            {
                foreach (RemediationAction action in _input.CaseRecord.Plans.SelectMany(p => p.Actions).Where(a => a.IsKnownMalware))
                {
                    AddConfirmedMalwarePath(action.Target);
                    AddConfirmedMalwarePath(action.RelatedFilePath);
                }
            }
        }

        private void CollectLoginUsersSensitiveTokens()
        {
            if (_input.SteamLayout is null)
            {
                return;
            }

            foreach (string steamRoot in _input.SteamLayout.SteamRoots)
            {
                if (string.IsNullOrWhiteSpace(steamRoot) || !ContentDiscovery.IsLocalSafePath(steamRoot))
                {
                    continue;
                }

                try
                {
                    string fullRoot = Path.GetFullPath(steamRoot);
                    if (Validation.ContainsReparsePoint(fullRoot))
                    {
                        continue;
                    }

                    string vdfPath = Path.Combine(fullRoot, "config", "loginusers.vdf");
                    if (!File.Exists(vdfPath) || Validation.ContainsReparsePoint(vdfPath))
                    {
                        continue;
                    }

                    FileInfo info = new(vdfPath);
                    if (info.Length <= 0 || info.Length > SteamAccountExposureAssessor.MaximumLoginUsersBytes)
                    {
                        continue;
                    }

                    string content = File.ReadAllText(vdfPath, Encoding.UTF8);
                    foreach (Match match in VdfAccountEntryRegex().Matches(content))
                    {
                        string rawLine = match.Value;
                        int lastQuote = rawLine.LastIndexOf('"');
                        int prevQuote = lastQuote > 0 ? rawLine.LastIndexOf('"', lastQuote - 1) : -1;
                        if (prevQuote >= 0 && lastQuote > prevQuote + 1)
                        {
                            string value = rawLine[(prevQuote + 1)..lastQuote];
                            RegisterSensitiveAccountAlias(value);
                        }
                    }

                    foreach (Match idMatch in SteamId64Regex().Matches(content))
                    {
                        _ = MapSteamId64(idMatch.Value);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
                {
                    // 忽略不可读或损坏的本地 loginusers.vdf，绝不阻断诊断打包。
                }
            }
        }

        private void PreIndexInputPathsAndIdentities()
        {
            // 先索引显式 SID，再预扫描所有路径以提取隐藏的用户名及个人目录文件匿名映射。
            RegisterExplicitSid(_input.Plan?.RequestedBySid);
            RegisterExplicitSid(_input.CaseRecord?.UserSid);
            RegisterExplicitSid(_input.CaseRecord?.BaselineSession?.UserSid);
            RegisterExplicitSid(_input.ScanReport.TrustProxyDiagnostics?.TargetUserSid);
            RegisterExplicitSid(_input.ScanReport.RelatedComponentDiagnostics?.TargetUserSid);

            if (_input.ScanReport.TrustProxyDiagnostics is { } tp)
            {
                foreach (ProxyConfigurationObservation p in tp.Proxies)
                {
                    RegisterExplicitSid(p.UserSid);
                }

                foreach (CertificateStoreObservation s in tp.CertificateStores)
                {
                    RegisterExplicitSid(s.UserSid);
                    ExtractUsernameFromPath(s.Scope);
                    ExtractUsernameFromPath(s.StoreName);
                }
            }

            foreach (Finding f in _input.ScanReport.Findings)
            {
                PreInspectPath(f.Target, f.IsKnownMalware, treatLeafAsFile: true);
                PreInspectPath(f.ContentPath, f.IsKnownMalware, treatLeafAsFile: true);
                PreInspectPath(f.RelatedFilePath, f.IsKnownMalware, treatLeafAsFile: true);
                ExtractUsernameFromPath(f.PeFileVersion);
                ExtractUsernameFromPath(f.PeProductName);
                ExtractUsernameFromPath(f.PeCompanyName);
            }

            foreach (CoverageNotice notice in _input.ScanReport.CoverageNotices)
            {
                PreInspectPath(notice.Target, isKnownMalware: false, treatLeafAsFile: true);
            }

            foreach (CoverageAggregate agg in _input.ScanReport.CoverageAggregates)
            {
                PreInspectPath(agg.Root, isKnownMalware: false, treatLeafAsFile: false);
                foreach (string example in agg.Examples)
                {
                    PreInspectPath(example, isKnownMalware: false, treatLeafAsFile: true);
                }
            }

            if (_input.ScanReport.WorkerDiagnostics is { } wd)
            {
                PreInspectPath(wd.LastPath, isKnownMalware: false, treatLeafAsFile: true);
            }

            if (_input.ScanReport.Containers is { } containers)
            {
                foreach (ContainerScanNode node in containers.Nodes)
                {
                    PreInspectPath(node.OriginalTarget, isKnownMalware: false, treatLeafAsFile: true);
                    PreInspectPath(node.DisplayPath, isKnownMalware: false, treatLeafAsFile: true);
                }
            }
        }

        private void PreInspectPath(string? path, bool isKnownMalware, bool treatLeafAsFile)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return;
            }

            ExtractUsernameFromPath(path);
            _ = SanitizePath(path, isKnownMalware, treatLeafAsFile);
        }

        private TelemetryScanSection BuildScanSection(ScanReport report)
        {
            List<TelemetryFinding> retainedFindings = [];
            List<Finding> coverageOrInfoFindings = [];

            foreach (Finding finding in report.Findings)
            {
                if (finding.Category == FindingCategory.Coverage || finding.Severity <= FindingSeverity.Information)
                {
                    coverageOrInfoFindings.Add(finding);
                    continue;
                }

                bool blocker = MatchesBlocker(finding.Target, finding.TargetSha256) ||
                    MatchesBlocker(finding.ContentPath, finding.Sha256) ||
                    MatchesBlocker(finding.RelatedFilePath, finding.RelatedFileSha256);
                retainedFindings.Add(new TelemetryFinding
                {
                    Id = SanitizeText(finding.Id),
                    RuleId = SanitizeText(finding.RuleId),
                    Category = finding.Category,
                    Severity = finding.Severity,
                    Score = finding.Score,
                    Title = SanitizeText(finding.Title),
                    Description = blocker ? string.Empty : SanitizeText(finding.Description, finding.IsKnownMalware),
                    Target = SanitizePath(finding.Target, finding.IsKnownMalware, treatLeafAsFile: true),
                    Evidence = blocker ? string.Empty : SanitizeText(finding.Evidence, finding.IsKnownMalware),
                    ReasonCode = SanitizeNullableText(finding.ReasonCode),
                    Sha256 = blocker ? null : finding.Sha256,
                    ContentPath = SanitizeNullablePath(finding.ContentPath, finding.IsKnownMalware, treatLeafAsFile: true),
                    TargetSha256 = blocker ? null : finding.TargetSha256,
                    ProcessId = finding.ProcessId,
                    RelatedFilePath = SanitizeNullablePath(finding.RelatedFilePath, finding.IsKnownMalware, treatLeafAsFile: true),
                    RelatedFileSha256 = blocker ? null : finding.RelatedFileSha256,
                    ConfigurationKind = SanitizeNullableText(finding.ConfigurationKind),
                    ConfigurationSnapshot = blocker ? null : SanitizeNullableText(finding.ConfigurationSnapshot),
                    RegistryHive = SanitizeNullableText(finding.RegistryHive),
                    RegistryView = SanitizeNullableText(finding.RegistryView),
                    RegistryKey = SanitizeNullableText(finding.RegistryKey),
                    RegistryValueName = SanitizeNullableText(finding.RegistryValueName),
                    WorkshopId = finding.WorkshopId,
                    AppId = finding.AppId,
                    SourceKind = SanitizeNullableText(finding.SourceKind),
                    SteamUiEvidence = blocker ? null : SanitizeSteamUiEvidence(finding.SteamUiEvidence),
                    IsKnownMalware = finding.IsKnownMalware,
                    CanRemediate = finding.CanRemediate,
                    HandlingReason = finding.HandlingReason,
                    HandlingDetails = blocker ? null : SanitizeNullableText(finding.HandlingDetails, finding.IsKnownMalware),
                    DiagnosticObservationIds = finding.DiagnosticObservationIds.Select(s => SanitizeText(s)).ToList(),
                    AssociationObservationIds = finding.AssociationObservationIds.Select(s => SanitizeText(s)).ToList(),
                    AssociationEvidenceTier = finding.AssociationEvidenceTier,
                    SuggestedActions = finding.SuggestedActions.ToArray(),
                    DetectedAtUtc = finding.DetectedAtUtc,
                    FileSize = !blocker && finding.FileSize is >= 0 ? finding.FileSize : null,
                    FileLastWriteTimeUtc = blocker ? null : finding.FileLastWriteTimeUtc?.ToUniversalTime(),
                    PeFileVersion = blocker ? null : SanitizePeMetadataText(finding.PeFileVersion),
                    PeProductName = blocker ? null : SanitizePeMetadataText(finding.PeProductName),
                    PeCompanyName = blocker ? null : SanitizePeMetadataText(finding.PeCompanyName),
                    SignatureStatusName = SanitizeSignatureStatusName(finding.SignatureStatusName),
                    WinTrustErrorHex = SanitizeWinTrustErrorHex(finding.WinTrustErrorHex),
                    ConfigKeyNames = SanitizeConfigKeyNames(finding.ConfigKeyNames)
                });
            }

            return new TelemetryScanSection
            {
                ScanId = report.ScanId,
                StartedAtUtc = report.StartedAtUtc,
                CompletedAtUtc = report.CompletedAtUtc,
                MachineName = "[REDACTED_HOST]",
                UserName = "[REDACTED_USER]",
                Mode = report.Mode,
                Coverage = report.Coverage,
                StatusSchemaVersion = report.StatusSchemaVersion,
                ExecutionState = report.ExecutionState,
                ExecutionReasonCode = SanitizeNullableText(report.ExecutionReasonCode),
                LegacyExecutionStatus = SanitizeNullableText(report.LegacyExecutionStatus),
                RiskFindingCount = report.RiskFindingCount,
                Metrics = report.Metrics,
                ContentScanSettings = BuildScanOptions(report.ContentScanSettings),
                Roots = report.Roots.Select(r => SanitizePath(r, isKnownMalware: false, treatLeafAsFile: false)).ToList(),
                CandidateRoots = report.CandidateRoots.Select(r => SanitizePath(r, isKnownMalware: false, treatLeafAsFile: false)).ToList(),
                ContentSources = report.ContentSources.Select(s => SanitizeText(s)).ToList(),
                ScopeNotes = report.ScopeNotes.Select(s => SanitizeText(s)).ToList(),
                RootSummaries = report.RootSummaries
                    .Select(r => new ScanRootSummary(
                        SanitizePath(r.Path, isKnownMalware: false, treatLeafAsFile: false),
                        r.Coverage,
                        r.KnownThreats,
                        r.ActionableFindings,
                        r.FilesVisited))
                    .ToList(),
                Findings = retainedFindings,
                CoverageSummary = BuildCoverageSummary(report, coverageOrInfoFindings),
                WorkerDiagnostics = BuildWorkerDiagnostics(report.WorkerDiagnostics),
                TrustProxy = BuildTrustProxySummary(report.TrustProxyDiagnostics),
                RelatedComponents = BuildRelatedComponentsSummary(report.RelatedComponentDiagnostics),
                Containers = BuildContainersSummary(report.Containers)
            };
        }

        private TelemetryScanOptions? BuildScanOptions(ScanOptions? options)
        {
            if (options is null)
            {
                return null;
            }

            return new TelemetryScanOptions
            {
                Mode = options.Mode,
                IncludeSystem = options.IncludeSystem,
                IncludeSteam = options.IncludeSteam,
                IncludeWorkshop = options.IncludeWorkshop,
                IncludeRelatedContent = options.IncludeRelatedContent,
                IncludeDownloadLocations = options.IncludeDownloadLocations,
                IncludeExecutionHistory = options.IncludeExecutionHistory,
                InspectArchives = options.InspectArchives,
                UseAmsi = options.UseAmsi,
                HashEveryFile = options.HashEveryFile,
                InspectDeepSignatures = options.InspectDeepSignatures,
                PerformanceMode = options.PerformanceMode,
                MaximumArchiveDepth = options.MaximumArchiveDepth,
                MaximumContentBytes = options.MaximumContentBytes,
                CustomRoots = options.CustomRoots.Select(p => SanitizePath(p, false, false)).ToList(),
                ExcludedRoots = options.ExcludedRoots.Select(p => SanitizePath(p, false, false)).ToList(),
                RelatedRoots = options.RelatedRoots.Select(p => SanitizePath(p, false, false)).ToList(),
                WorkshopAppIds = options.WorkshopAppIds.ToList()
            };
        }

        private TelemetryCoverageSummary BuildCoverageSummary(ScanReport report, List<Finding> coverageOrInfoFindings)
        {
            Dictionary<(string Kind, string RuleId, string ReasonCode), CoverageGroupAccumulator> groups = new();

            CoverageGroupAccumulator GetGroup(string kind, string ruleId, string? reasonCode)
            {
                string normalizedRule = string.IsNullOrWhiteSpace(ruleId) ? "UNSPECIFIED" : ruleId;
                string normalizedReason = string.IsNullOrWhiteSpace(reasonCode) ? string.Empty : reasonCode;
                var key = (kind, normalizedRule, normalizedReason);
                if (!groups.TryGetValue(key, out CoverageGroupAccumulator? acc))
                {
                    acc = new CoverageGroupAccumulator(kind, normalizedRule, string.IsNullOrEmpty(normalizedReason) ? null : normalizedReason);
                    groups[key] = acc;
                }

                return acc;
            }

            int coverageFindingCount = 0;
            int infoFindingCount = 0;

            foreach (Finding finding in coverageOrInfoFindings)
            {
                bool isCoverage = finding.Category == FindingCategory.Coverage;
                if (isCoverage)
                {
                    coverageFindingCount++;
                }
                else
                {
                    infoFindingCount++;
                }

                CoverageGroupAccumulator acc = GetGroup(
                    isCoverage ? "CoverageFinding" : "InformationalFinding",
                    SanitizeText(finding.RuleId),
                    SanitizeNullableText(finding.ReasonCode));
                acc.Count++;
                acc.AddSampleTarget(SanitizePath(finding.Target, finding.IsKnownMalware, treatLeafAsFile: true));
                acc.AddSampleDetail(SanitizeText(
                    !string.IsNullOrWhiteSpace(finding.Description) ? finding.Description : finding.Evidence,
                    finding.IsKnownMalware));
            }

            foreach (CoverageNotice notice in report.CoverageNotices)
            {
                CoverageGroupAccumulator acc = GetGroup("CoverageNotice", notice.ReasonCode, notice.ReasonCode);
                acc.Count++;
                if (!string.IsNullOrWhiteSpace(notice.Target))
                {
                    acc.AddSampleTarget(SanitizePath(notice.Target, isKnownMalware: false, treatLeafAsFile: true));
                }

                acc.AddSampleDetail(SanitizeText(notice.Detail));
            }

            long aggregateOccurrences = 0;
            foreach (CoverageAggregate aggregate in report.CoverageAggregates)
            {
                aggregateOccurrences += Math.Max(0, aggregate.Count);
                CoverageGroupAccumulator acc = GetGroup("CoverageAggregate", SanitizeText(aggregate.RuleId), null);
                acc.Count += Math.Max(1, aggregate.Count);
                acc.AddSampleTarget(SanitizePath(aggregate.Root, isKnownMalware: false, treatLeafAsFile: false));
                foreach (string example in aggregate.Examples)
                {
                    acc.AddSampleTarget(SanitizePath(example, isKnownMalware: false, treatLeafAsFile: true));
                }
            }

            if (report.CoverageNotes.Count > 0)
            {
                CoverageGroupAccumulator acc = GetGroup("CoverageNote", "COVERAGE-NOTE", null);
                acc.Count = report.CoverageNotes.Count;
                foreach (string note in report.CoverageNotes.Take(3))
                {
                    acc.AddSampleDetail(SanitizeText(note));
                }
            }

            return new TelemetryCoverageSummary
            {
                TotalCoverageFindings = coverageFindingCount,
                TotalInformationalFindings = infoFindingCount,
                TotalCoverageNotices = report.CoverageNotices.Count,
                TotalCoverageAggregates = report.CoverageAggregates.Count,
                TotalCoverageNotes = report.CoverageNotes.Count,
                TotalAggregateOccurrences = aggregateOccurrences,
                Groups = groups.Values
                    .OrderByDescending(g => g.Count)
                    .Select(g => g.ToDto())
                    .ToList()
            };
        }

        private TelemetryWorkerDiagnostics? BuildWorkerDiagnostics(WorkerDiagnostics? diagnostics)
        {
            if (diagnostics is null)
            {
                return null;
            }

            return new TelemetryWorkerDiagnostics
            {
                Stage = SanitizeText(diagnostics.Stage),
                LastPath = SanitizePath(diagnostics.LastPath, isKnownMalware: false, treatLeafAsFile: true),
                Operation = SanitizeText(diagnostics.Operation),
                PrivateBytes = diagnostics.PrivateBytes,
                PeakPrivateBytes = diagnostics.PeakPrivateBytes,
                ManagedBytes = diagnostics.ManagedBytes,
                CapturedAtUtc = diagnostics.CapturedAtUtc,
                FailureType = SanitizeNullableText(diagnostics.FailureType),
                FailureStack = SanitizeNullableText(diagnostics.FailureStack),
                LauncherIntegrity = SanitizeNullableText(diagnostics.LauncherIntegrity)
            };
        }

        private TelemetryTrustProxySummary? BuildTrustProxySummary(TrustProxyDiagnosticReport? report)
        {
            if (report is null)
            {
                return null;
            }

            List<TelemetryProxyObservation> abnormalProxies = [];
            HashSet<string> retainedIds = new(StringComparer.Ordinal);

            foreach (ProxyConfigurationObservation proxy in report.Proxies)
            {
                bool isAbnormal = proxy.ProxyEnabled == true ||
                                  !string.IsNullOrWhiteSpace(proxy.ProxyServer) ||
                                  !string.IsNullOrWhiteSpace(proxy.AutoConfigUrl) ||
                                  proxy.Status is not DiagnosticReadStatus.Complete and not DiagnosticReadStatus.NotPresent;
                if (!isAbnormal)
                {
                    continue;
                }

                retainedIds.Add(proxy.Id);
                abnormalProxies.Add(new TelemetryProxyObservation
                {
                    Id = SanitizeText(proxy.Id),
                    Source = SanitizeText(proxy.Source),
                    Scope = SanitizeText(proxy.Scope),
                    UserSid = MapSidOrNull(proxy.UserSid),
                    Location = SanitizeText(proxy.Location),
                    Status = proxy.Status,
                    Detail = SanitizeText(proxy.Detail),
                    ProxyEnabled = proxy.ProxyEnabled,
                    AutoDetect = proxy.AutoDetect,
                    ProxyServer = SanitizeNullableText(proxy.ProxyServer),
                    ProxyBypass = SanitizeNullableText(proxy.ProxyBypass),
                    AutoConfigUrl = SanitizeNullableText(proxy.AutoConfigUrl)
                });
            }

            Dictionary<string, CertificateStoreObservation> storesById = new(StringComparer.Ordinal);
            foreach (CertificateStoreObservation store in report.CertificateStores)
            {
                if (!string.IsNullOrWhiteSpace(store.Id))
                {
                    storesById.TryAdd(store.Id, store);
                }
            }

            List<TelemetryCertStoreObservation> abnormalStores = [];
            foreach (CertificateStoreObservation store in report.CertificateStores)
            {
                if (store.Status is DiagnosticReadStatus.Complete or DiagnosticReadStatus.NotPresent)
                {
                    continue;
                }

                retainedIds.Add(store.Id);
                abnormalStores.Add(new TelemetryCertStoreObservation
                {
                    Id = SanitizeText(store.Id),
                    Scope = SanitizeText(store.Scope),
                    StoreName = SanitizeText(store.StoreName),
                    Provider = SanitizeText(store.Provider),
                    UserSid = MapSidOrNull(store.UserSid),
                    Status = store.Status,
                    Detail = SanitizeText(store.Detail),
                    CertificatesRead = store.CertificatesRead
                });
            }

            List<DiagnosticCheck> abnormalChecks = [];
            foreach (DiagnosticCheck check in report.Checks)
            {
                if (check.Status is DiagnosticReadStatus.Complete or DiagnosticReadStatus.NotPresent)
                {
                    continue;
                }

                retainedIds.Add(check.Id);
                if (!string.IsNullOrEmpty(check.ObservationId))
                {
                    retainedIds.Add(check.ObservationId);
                }

                abnormalChecks.Add(new DiagnosticCheck
                {
                    CheckCode = SanitizeNullableText(check.CheckCode),
                    Id = SanitizeText(check.Id),
                    ObservationId = SanitizeNullableText(check.ObservationId),
                    Name = SanitizeText(check.Name),
                    Status = check.Status,
                    Required = check.Required,
                    Detail = SanitizeText(check.Detail)
                });
            }

            List<TelemetryCertificateObservation> abnormalCertificates = [];
            foreach (CertificateObservation cert in report.Certificates)
            {
                bool isAbnormal = cert.SelfSignatureVerified == true ||
                                  cert.SubjectEqualsIssuer ||
                                  cert.ChainStatus != DiagnosticReadStatus.Complete ||
                                  cert.ChainFlags.Count > 0 ||
                                  retainedIds.Contains(cert.Id);
                if (!isAbnormal)
                {
                    continue;
                }

                retainedIds.Add(cert.Id);
                CertificateStoreObservation? matchedStore = !string.IsNullOrWhiteSpace(cert.StoreObservationId) &&
                    storesById.TryGetValue(cert.StoreObservationId, out CertificateStoreObservation? foundStore)
                    ? foundStore
                    : null;
                abnormalCertificates.Add(new TelemetryCertificateObservation
                {
                    Id = SanitizeText(cert.Id),
                    StoreObservationId = SanitizeText(cert.StoreObservationId),
                    DerSha256 = cert.DerSha256,
                    Sha1Thumbprint = cert.Sha1Thumbprint,
                    DerBase64 = cert.DerBase64.Length <= 8192 ? cert.DerBase64 : null,
                    Subject = SanitizeText(cert.Subject),
                    Issuer = SanitizeText(cert.Issuer),
                    NotBeforeUtc = cert.NotBeforeUtc,
                    NotAfterUtc = cert.NotAfterUtc,
                    SubjectEqualsIssuer = cert.SubjectEqualsIssuer,
                    SelfSignatureVerified = cert.SelfSignatureVerified,
                    IsCertificateAuthority = cert.IsCertificateAuthority,
                    KeyUsage = SanitizeNullableText(cert.KeyUsage),
                    EnhancedKeyUsages = cert.EnhancedKeyUsages.Select(s => SanitizeText(s)).ToList(),
                    ChainStatus = cert.ChainStatus,
                    ChainFlags = cert.ChainFlags.Select(s => SanitizeText(s)).ToList(),
                    ChainDetail = SanitizeText(cert.ChainDetail),
                    StoreLocation = SanitizeSafeStoreToken(matchedStore?.Scope),
                    StoreName = SanitizeSafeStoreToken(matchedStore?.StoreName)
                });
            }

            List<DiagnosticRelation> relevantRelations = report.Relations
                .Where(rel => retainedIds.Contains(rel.FromId) || retainedIds.Contains(rel.ToId))
                .Select(rel => new DiagnosticRelation(
                    SanitizeText(rel.FromId),
                    SanitizeText(rel.ToId),
                    SanitizeText(rel.Kind),
                    SanitizeText(rel.Evidence)))
                .ToList();

            return new TelemetryTrustProxySummary
            {
                TargetUserSid = MapSidOrEmpty(report.TargetUserSid),
                TotalProxies = report.Proxies.Count,
                TotalCertificateStores = report.CertificateStores.Count,
                TotalCertificates = report.Certificates.Count,
                TotalChecks = report.Checks.Count,
                AbnormalProxies = abnormalProxies,
                AbnormalStores = abnormalStores,
                AbnormalCertificates = abnormalCertificates,
                AbnormalChecks = abnormalChecks,
                RelevantRelations = relevantRelations
            };
        }

        private TelemetryRelatedComponentsSummary? BuildRelatedComponentsSummary(RelatedComponentDiagnosticReport? report)
        {
            if (report is null)
            {
                return null;
            }

            List<RelatedHostObservation> abnormalHosts = report.Hosts
                .Where(h => h.Status is not DiagnosticReadStatus.Complete and not DiagnosticReadStatus.NotPresent ||
                            !string.Equals(h.SignatureStatus, "Valid", StringComparison.OrdinalIgnoreCase))
                .Select(h => new RelatedHostObservation
                {
                    Id = SanitizeText(h.Id),
                    ProcessId = h.ProcessId,
                    StartedAtUtc = h.StartedAtUtc,
                    ImagePath = SanitizePath(h.ImagePath, isKnownMalware: false, treatLeafAsFile: true),
                    CommandLine = SanitizeNullableText(h.CommandLine),
                    WorkingDirectory = SanitizeNullablePath(h.WorkingDirectory, isKnownMalware: false, treatLeafAsFile: false),
                    ImageSha256 = MatchesBlocker(h.ImagePath, h.ImageSha256) ? null : h.ImageSha256,
                    SignatureStatus = SanitizeText(h.SignatureStatus),
                    SignatureDetail = SanitizeText(h.SignatureDetail),
                    Status = h.Status,
                    Detail = SanitizeText(h.Detail),
                    SourceObservationIds = h.SourceObservationIds.Select(s => SanitizeText(s)).ToList()
                })
                .ToList();

            List<RelatedComponentCandidate> abnormalCandidates = report.Candidates
                .Where(c => c.Status is not DiagnosticReadStatus.Complete and not DiagnosticReadStatus.NotPresent ||
                            c.ContentStatus is not DiagnosticReadStatus.Complete and not DiagnosticReadStatus.NotChecked)
                .Select(c => new RelatedComponentCandidate
                {
                    Id = SanitizeText(c.Id),
                    Path = SanitizePath(c.Path, isKnownMalware: false, treatLeafAsFile: true),
                    Reason = SanitizeText(c.Reason),
                    Status = c.Status,
                    Detail = SanitizeText(c.Detail),
                    Sha256 = MatchesBlocker(c.Path, c.Sha256) ? null : c.Sha256,
                    Length = MatchesBlocker(c.Path, c.Sha256) ? 0 : c.Length,
                    VerifiedAtUtc = c.VerifiedAtUtc,
                    ContentStatus = c.ContentStatus,
                    ContentDetail = SanitizeText(c.ContentDetail),
                    SourceObservationIds = c.SourceObservationIds.Select(s => SanitizeText(s)).ToList(),
                    HostObservationIds = c.HostObservationIds.Select(s => SanitizeText(s)).ToList(),
                    EvidenceObservationIds = c.EvidenceObservationIds.Select(s => SanitizeText(s)).ToList()
                })
                .ToList();

            List<DiagnosticCheck> abnormalChecks = report.Checks
                .Where(c => c.Status is not DiagnosticReadStatus.Complete and not DiagnosticReadStatus.NotPresent)
                .Select(c => new DiagnosticCheck
                {
                    CheckCode = SanitizeNullableText(c.CheckCode),
                    Id = SanitizeText(c.Id),
                    ObservationId = SanitizeNullableText(c.ObservationId),
                    Name = SanitizeText(c.Name),
                    Status = c.Status,
                    Required = c.Required,
                    Detail = SanitizeText(c.Detail)
                })
                .ToList();

            return new TelemetryRelatedComponentsSummary
            {
                TargetUserSid = MapSidOrEmpty(report.TargetUserSid),
                TotalSources = report.Sources.Count,
                TotalHosts = report.Hosts.Count,
                TotalCandidates = report.Candidates.Count,
                TotalRounds = report.Rounds.Count,
                AbnormalHosts = abnormalHosts,
                AbnormalCandidates = abnormalCandidates,
                AbnormalChecks = abnormalChecks
            };
        }

        private TelemetryContainersSummary? BuildContainersSummary(ContainerScanReport? containers)
        {
            if (containers is null)
            {
                return null;
            }

            Dictionary<Guid, ContainerScanNode> byId = new();
            foreach (ContainerScanNode node in containers.Nodes)
            {
                byId[node.NodeId] = node;
            }

            Dictionary<string, int> abnormalStatusCounts = new(StringComparer.Ordinal);
            HashSet<Guid> retainedIds = [];
            int completedNodes = 0;
            int abnormalNodesCount = 0;

            foreach (ContainerScanNode node in containers.Nodes)
            {
                if (!IsAbnormalContainerNode(node))
                {
                    completedNodes++;
                    continue;
                }

                abnormalNodesCount++;
                string statusKey = node.Overall.ToString();
                abnormalStatusCounts[statusKey] = abnormalStatusCounts.GetValueOrDefault(statusKey) + 1;

                // 沿 ParentId 向上回溯并保留完整异常顶层容器链，防循环引用。
                ContainerScanNode? cursor = node;
                HashSet<Guid> visited = [];
                while (cursor is not null && visited.Add(cursor.NodeId))
                {
                    retainedIds.Add(cursor.NodeId);
                    cursor = cursor.ParentId is { } parentId && byId.TryGetValue(parentId, out ContainerScanNode? parent)
                        ? parent
                        : null;
                }
            }

            List<TelemetryContainerNode> chains = [];
            foreach (ContainerScanNode node in containers.Nodes)
            {
                if (!retainedIds.Contains(node.NodeId))
                {
                    continue;
                }

                bool nodeBlocker = MatchesBlocker(node.DisplayPath, node.Sha256) ||
                    MatchesBlocker(node.OriginalTarget, node.OriginalTargetSha256);
                chains.Add(new TelemetryContainerNode
                {
                    NodeId = node.NodeId,
                    ParentId = node.ParentId,
                    Kind = node.Kind,
                    DisplayPath = SanitizePath(node.DisplayPath, isKnownMalware: false, treatLeafAsFile: true),
                    OriginalTarget = SanitizePath(node.OriginalTarget, isKnownMalware: false, treatLeafAsFile: true),
                    OriginalTargetSha256 = nodeBlocker ? null : node.OriginalTargetSha256,
                    Format = SanitizeText(node.Format),
                    Depth = node.Depth,
                    Length = nodeBlocker ? 0 : node.Length,
                    Sha256 = nodeBlocker ? null : node.Sha256,
                    Recognition = node.Recognition,
                    DirectoryRead = node.DirectoryRead,
                    Decryption = node.Decryption,
                    Integrity = node.Integrity,
                    ContentCheck = node.ContentCheck,
                    Overall = node.Overall,
                    Signature = node.Signature,
                    Engines = node.Engines.Select(e => new ContainerEngineObservation
                    {
                        Engine = SanitizeText(e.Engine),
                        Status = e.Status,
                        Offset = nodeBlocker ? 0 : e.Offset,
                        Length = nodeBlocker ? 0 : e.Length,
                        Detail = nodeBlocker ? string.Empty : SanitizeText(e.Detail),
                        AmsiDiagnostics = nodeBlocker ? null : e.AmsiDiagnostics
                    }).ToList(),
                    VPetFamily = nodeBlocker ? null : SanitizeVPetEvidence(node.VPetFamily),
                    Details = nodeBlocker ? [] : node.Details.Select(d => SanitizeText(d)).ToList()
                });
            }

            return new TelemetryContainersSummary
            {
                SchemaVersion = containers.SchemaVersion,
                Complete = containers.Complete,
                TotalNodes = containers.Nodes.Count,
                CompletedNodes = completedNodes,
                AbnormalNodesCount = abnormalNodesCount,
                AbnormalStatusCounts = abnormalStatusCounts,
                Resources = containers.Resources,
                AbnormalAncestorChains = chains,
                Checks = containers.Checks.Select(c => SanitizeText(c)).ToList()
            };
        }

        private static bool IsAbnormalContainerNode(ContainerScanNode node) =>
            node.Overall is not ContainerStageStatus.Complete and not ContainerStageStatus.NotRequested ||
            node.Recognition is not ContainerStageStatus.Complete and not ContainerStageStatus.NotRequested ||
            node.DirectoryRead is not ContainerStageStatus.Complete and not ContainerStageStatus.NotRequested ||
            node.Decryption is not ContainerStageStatus.Complete and not ContainerStageStatus.NotRequested ||
            node.Integrity is not ContainerStageStatus.Complete and not ContainerStageStatus.NotRequested ||
            node.ContentCheck is not ContainerStageStatus.Complete and not ContainerStageStatus.NotRequested ||
            node.Signature is not ContentSignatureStatus.NotChecked and not ContentSignatureStatus.Valid and not ContentSignatureStatus.NotSigned ||
            node.VPetFamily is not null ||
            node.Details.Count > 0 ||
            node.Engines.Any(e => e.Status is not ContainerStageStatus.Complete and not ContainerStageStatus.NotRequested);

        private TelemetryRemediationSection? BuildRemediationSection()
        {
            if (_input.Plan is null && _input.BatchSession is null && _input.RunResult is null && _input.CaseRecord is null)
            {
                return null;
            }

            return new TelemetryRemediationSection
            {
                Plan = BuildPlanSummary(_input.Plan),
                BatchSession = BuildBatchSummary(_input.BatchSession),
                RunResult = BuildRunSummary(_input.RunResult),
                CaseRecord = BuildCaseSummary(_input.CaseRecord)
            };
        }

        private TelemetryRemediationPlanSummary? BuildPlanSummary(RemediationPlan? plan)
        {
            if (plan is null)
            {
                return null;
            }

            return new TelemetryRemediationPlanSummary
            {
                PlanId = plan.PlanId,
                SchemaVersion = plan.SchemaVersion,
                Mode = plan.Mode,
                CreatedAtUtc = plan.CreatedAtUtc,
                ExpiresAtUtc = plan.ExpiresAtUtc,
                RequestedBy = "[REDACTED_USER]",
                RequestedBySid = MapSidOrEmpty(plan.RequestedBySid),
                ExplicitFileTargetsRequested = plan.ExplicitFileTargetsRequested,
                TotalActionCount = plan.Actions.Count,
                Actions = plan.Actions.Select(a => new TelemetryRemediationAction
                {
                    ActionId = a.ActionId,
                    Type = a.Type,
                    DisplayName = SanitizeText(a.DisplayName, a.IsKnownMalware),
                    Target = SanitizePath(a.Target, a.IsKnownMalware, treatLeafAsFile: true),
                    ExpectedSha256 = MatchesBlocker(a.Target, a.ExpectedSha256) ? null : a.ExpectedSha256,
                    RepairedSha256 = MatchesBlocker(a.Target, a.RepairedSha256) ? null : a.RepairedSha256,
                    IsKnownMalware = a.IsKnownMalware,
                    ConfidenceScore = a.ConfidenceScore,
                    RelatedFilePath = SanitizeNullablePath(a.RelatedFilePath, a.IsKnownMalware, treatLeafAsFile: true),
                    RelatedFileSha256 = MatchesBlocker(a.RelatedFilePath, a.RelatedFileSha256) ? null : a.RelatedFileSha256,
                    RegistryHive = SanitizeNullableText(a.RegistryHive),
                    RegistryView = SanitizeNullableText(a.RegistryView),
                    RegistryKey = SanitizeNullableText(a.RegistryKey),
                    RegistryValueName = SanitizeNullableText(a.RegistryValueName),
                    TaskName = SanitizeNullableText(a.TaskName),
                    ConfigurationKind = SanitizeNullableText(a.ConfigurationKind),
                    ContentEvidenceRuleId = SanitizeNullableText(a.ContentEvidenceRuleId),
                    TargetUserSid = MapSidOrNull(a.BoundCertificate?.TargetUserSid ?? a.BoundProxy?.TargetUserSid)
                }).ToList()
            };
        }

        private TelemetryRemediationBatchSummary? BuildBatchSummary(RemediationBatchSession? batch)
        {
            if (batch is null)
            {
                return null;
            }

            List<TelemetryRemediationTargetFailure> nonCompleted = batch.Targets
                .Where(t => t.State != RemediationTargetState.Completed)
                .Select(t => new TelemetryRemediationTargetFailure
                {
                    Key = SanitizeText(t.Key),
                    Target = SanitizePath(t.Target, isKnownMalware: false, treatLeafAsFile: true),
                    AddedByAssociation = t.AddedByAssociation,
                    State = t.State,
                    ReasonCode = SanitizeNullableText(t.ReasonCode),
                    ReasonDetails = SanitizeNullableText(t.ReasonDetails),
                    RequiredActions = t.RequiredActions.Select(s => SanitizeText(s)).ToList(),
                    MissingActions = t.MissingActions.Select(s => SanitizeText(s)).ToList()
                })
                .ToList();

            List<TelemetryRemediationRunSummary> failedRuns = batch.Results
                .Where(r => !r.Success ||
                            r.Disposition != RemediationRunDisposition.Completed ||
                            r.Errors.Count > 0 ||
                            r.Actions.Any(IsNonSucceededAction))
                .Select(r => BuildRunSummary(r)!)
                .ToList();

            return new TelemetryRemediationBatchSummary
            {
                SessionId = batch.SessionId,
                SelectedFindingCount = batch.SelectedFindingCount,
                PlannedCount = batch.PlannedCount,
                SelectedTargetCount = batch.SelectedTargetCount,
                CompletedCount = batch.CompletedCount,
                ReviewRequiredCount = batch.ReviewRequiredCount,
                FailedCount = batch.FailedCount,
                UnfinishedCount = batch.UnfinishedCount,
                ExecutionStarted = batch.ExecutionStarted,
                ExecutionFinished = batch.ExecutionFinished,
                Interruption = SanitizeNullableText(batch.Interruption),
                InterruptionReasonCode = SanitizeNullableText(batch.InterruptionReasonCode),
                Notes = batch.Notes.Select(n => SanitizeText(n)).ToList(),
                PreparationNotes = batch.PreparationNotes
                    .Select(n => new RemediationPreparationNote(
                        SanitizePath(n.Target, isKnownMalware: false, treatLeafAsFile: true),
                        n.ReasonCode,
                        SanitizeText(n.Detail)))
                    .ToList(),
                NonCompletedTargets = nonCompleted,
                FailedOrIncompleteRuns = failedRuns
            };
        }

        private TelemetryRemediationRunSummary? BuildRunSummary(RemediationRunResult? run)
        {
            if (run is null)
            {
                return null;
            }

            List<TelemetryRemediationActionFailure> failedActions = run.Actions
                .Where(IsNonSucceededAction)
                .Select(a => new TelemetryRemediationActionFailure
                {
                    ActionId = a.ActionId,
                    Type = a.Type,
                    Target = SanitizePath(a.Target, isKnownMalware: false, treatLeafAsFile: true),
                    Success = a.Success,
                    ExecutionStatus = a.ExecutionStatus,
                    Message = SanitizeText(a.Message),
                    VerificationStatus = a.VerificationStatus,
                    VerificationSummary = SanitizeText(a.VerificationSummary),
                    Occupancy = a.Occupancy is null
                        ? null
                        : new FileOccupancyResult
                        {
                            Status = a.Occupancy.Status,
                            Truncated = a.Occupancy.Truncated,
                            Diagnostic = SanitizeText(a.Occupancy.Diagnostic),
                            Processes = a.Occupancy.Processes
                        }
                })
                .ToList();

            return new TelemetryRemediationRunSummary
            {
                PlanId = run.PlanId,
                PlanIdentitySha256 = run.PlanIdentitySha256,
                IncidentId = run.IncidentId,
                StartedAtUtc = run.StartedAtUtc,
                CompletedAtUtc = run.CompletedAtUtc,
                Success = run.Success,
                Disposition = run.Disposition,
                VerificationStatus = run.VerificationStatus,
                VerificationSummary = SanitizeText(run.VerificationSummary),
                ManifestPath = SanitizeNullablePath(run.ManifestPath, isKnownMalware: false, treatLeafAsFile: true),
                TotalActions = run.Actions.Count,
                SucceededActions = run.Actions.Count(a => !IsNonSucceededAction(a)),
                Errors = run.Errors.Select(e => SanitizeText(e)).ToList(),
                NonSucceededActions = failedActions
            };
        }

        private static bool IsNonSucceededAction(RemediationActionResult action) =>
            !action.Success ||
            action.ExecutionStatus != RemediationExecutionStatus.Succeeded ||
            action.VerificationStatus is RemediationVerificationStatus.ResidualDetected
                or RemediationVerificationStatus.Reappeared
                or RemediationVerificationStatus.Unknown;

        private TelemetryRemediationCaseSummary? BuildCaseSummary(RemediationCaseRecord? record)
        {
            if (record is null)
            {
                return null;
            }

            return new TelemetryRemediationCaseSummary
            {
                CaseId = record.CaseId,
                UserSid = MapSidOrEmpty(record.UserSid),
                CreatedAtUtc = record.CreatedAtUtc,
                UpdatedAtUtc = record.UpdatedAtUtc,
                Revision = record.Revision,
                OriginalScanId = record.OriginalScan?.ScanId,
                SessionRequirement = record.SessionRequirement,
                TotalEpisodes = record.Episodes.Count,
                PendingPlanIds = record.PendingPlanIds.ToList(),
                Notes = record.Notes.Select(n => SanitizeText(n)).ToList(),
                Episodes = record.Episodes
                    .Select(ep => new TelemetryCaseEpisodeSummary
                    {
                        EpisodeId = ep.EpisodeId,
                        StartedAtUtc = ep.StartedAtUtc,
                        CompletedAtUtc = ep.CompletedAtUtc,
                        Transition = ep.Transition,
                        State = ep.State,
                        SelectedActionCount = ep.SelectedActionCount,
                        Summary = SanitizeText(ep.Summary),
                        NonVerifiedTargets = ep.Targets
                            .Where(t => !t.ExecutionSucceeded ||
                                        t.Status is not RemediationVerificationStatus.Verified and not RemediationVerificationStatus.NoResidual)
                            .Select(t => new CaseActionVerification
                            {
                                PlanId = t.PlanId,
                                ActionId = t.ActionId,
                                IncidentId = t.IncidentId,
                                Type = t.Type,
                                Target = SanitizePath(t.Target, isKnownMalware: false, treatLeafAsFile: true),
                                ExecutionSucceeded = t.ExecutionSucceeded,
                                CheckedAtUtc = t.CheckedAtUtc,
                                Status = t.Status,
                                Message = SanitizeText(t.Message),
                                ReenumeratedBoundInstances = t.ReenumeratedBoundInstances
                            }).ToList(),
                        AbnormalChecks = ep.Checks
                            .Where(c => c.Status is not DiagnosticReadStatus.Complete and not DiagnosticReadStatus.NotPresent)
                            .Select(c => new DiagnosticCheck
                            {
                                CheckCode = SanitizeNullableText(c.CheckCode),
                                Id = SanitizeText(c.Id),
                                ObservationId = SanitizeNullableText(c.ObservationId),
                                Name = SanitizeText(c.Name),
                                Status = c.Status,
                                Required = c.Required,
                                Detail = SanitizeText(c.Detail)
                            }).ToList()
                    }).ToList()
            };
        }

        private List<string> BuildRecentErrorLogs()
        {
            if (_input.RecentErrorLogs is null || _input.RecentErrorLogs.Count == 0)
            {
                return [];
            }

            List<(DateTimeOffset? Timestamp, int Index, string Text)> candidates = [];
            for (int i = 0; i < _input.RecentErrorLogs.Count; i++)
            {
                string raw = _input.RecentErrorLogs[i];
                if (!IsErrorLogRelevantForDiagnostic(
                        raw,
                        _input.ScanReport.ProductVersion,
                        _input.ScanReport.CompletedAtUtc,
                        DefaultRecentErrorLogMaxAge))
                {
                    continue;
                }

                DateTimeOffset? parsedUtc = TryExtractLogTimestamp(raw);
                candidates.Add((parsedUtc, i, raw));
            }

            IEnumerable<string> selected;
            if (candidates.Any(c => c.Timestamp.HasValue))
            {
                // 若存在 UTC 时间戳，严格按最新时间降序选取最近 2 份日志。
                selected = candidates
                    .OrderByDescending(c => c.Timestamp ?? DateTimeOffset.MinValue)
                    .ThenBy(c => c.Index)
                    .Take(MaximumRecentErrorLogs)
                    .Select(c => c.Text);
            }
            else
            {
                selected = candidates
                    .Take(MaximumRecentErrorLogs)
                    .Select(c => c.Text);
            }

            return selected
                .Select(log => SanitizeText(log))
                .ToList();
        }

        private SteamUiEvidence? SanitizeSteamUiEvidence(SteamUiEvidence? evidence)
        {
            if (evidence is null)
            {
                return null;
            }

            return new SteamUiEvidence
            {
                DetectorId = SanitizeText(evidence.DetectorId),
                EntryReferenceVerified = evidence.EntryReferenceVerified,
                SupportRoutesLinked = evidence.SupportRoutesLinked,
                ActivationGateObserved = evidence.ActivationGateObserved,
                Signals = evidence.Signals.Select(s => SanitizeText(s)).ToList(),
                Files = evidence.Files
                    .Select(f => new SteamUiEvidenceFile(
                        SanitizePath(f.RelativePath, isKnownMalware: false, treatLeafAsFile: false),
                        f.Sha256,
                        f.Signals.Select(s => SanitizeText(s)).ToArray()))
                    .ToList()
            };
        }

        private VPetFamilyEvidence? SanitizeVPetEvidence(VPetFamilyEvidence? evidence)
        {
            if (evidence is null)
            {
                return null;
            }

            return new VPetFamilyEvidence
            {
                DecoderId = SanitizeText(evidence.DecoderId),
                ReasonCode = SanitizeText(evidence.ReasonCode),
                Status = evidence.Status,
                Role = evidence.Role,
                SourceSha256 = evidence.SourceSha256,
                CodeSha256 = evidence.CodeSha256,
                DerivedSha256 = evidence.DerivedSha256,
                DerivedLength = evidence.DerivedLength,
                FooterOffset = evidence.FooterOffset,
                FooterLength = evidence.FooterLength,
                EnvelopeValidated = evidence.EnvelopeValidated,
                ExportModule = SanitizeNullableText(evidence.ExportModule),
                Regions = evidence.Regions.ToList(),
                Signals = evidence.Signals.Select(s => SanitizeText(s)).ToList(),
                RelatedNames = evidence.RelatedNames.Select(s => SanitizeText(s)).ToList(),
                RelatedNodeIds = evidence.RelatedNodeIds.ToList()
            };
        }

        private string? SanitizeNullablePath(string? path, bool isKnownMalware, bool treatLeafAsFile) =>
            path is null ? null : SanitizePath(path, isKnownMalware, treatLeafAsFile);

        private string SanitizePath(string? rawPath, bool isKnownMalware, bool treatLeafAsFile)
        {
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                return string.Empty;
            }

            // 拆分容器内部嵌套路径（例如 archive.rar!/inner/entry.dll）。
            int splitIndex = rawPath.IndexOf("!/", StringComparison.Ordinal);
            string outerPart = splitIndex >= 0 ? rawPath[..splitIndex] : rawPath;
            string innerPart = splitIndex >= 0 ? rawPath[splitIndex..] : string.Empty;

            ExtractUsernameFromPath(outerPart);

            string normalizedOuter = outerPart.Replace('/', '\\');
            if (MatchesBlocker(normalizedOuter)) return "[BLOCKER_PATH]";
            string leaf = Leaf(normalizedOuter);
            if (leaf.StartsWith("cs_", StringComparison.OrdinalIgnoreCase) && !RegisteredFiles.Value.Contains(leaf))
                normalizedOuter = normalizedOuter[..^leaf.Length] + "cs_[REDACTED]";
            bool effectiveIsMalware = isKnownMalware || IsConfirmedMalwarePath(normalizedOuter);
            string sanitizedOuter;

            // 1. 公开创意工坊路径（steamapps\workshop\content\<AppId>\<WorkshopId>\...）保留完整相对路径。
            if (TrySplitWorkshopPath(normalizedOuter, out string steamPrefix, out string workshopTail))
            {
                string sanitizedPrefix = string.IsNullOrEmpty(steamPrefix)
                    ? string.Empty
                    : ReplacePathPrefixes(steamPrefix);
                sanitizedOuter = string.IsNullOrEmpty(sanitizedPrefix)
                    ? workshopTail
                    : $"{sanitizedPrefix.TrimEnd('\\')}\\{workshopTail}";
                string workshopCombined = string.IsNullOrEmpty(innerPart)
                    ? sanitizedOuter
                    : sanitizedOuter + innerPart;
                return ScrubFreeTextTokens(workshopCombined, scrubKnownPersonalFilenames: false);
            }

            // 2. 确定是否位于桌面/下载/文档/非工坊个人目录，并对非系统非 Steam 的非 ASCII 目录段做确定性匿名化。
            bool isPersonalDir = IsPersonalNonWorkshopPath(normalizedOuter);
            bool isRootDirectory = IsKnownDirectoryPath(normalizedOuter);
            sanitizedOuter = ReplacePathPrefixes(normalizedOuter);

            if (!IsUnderSystemOrSteamPath(normalizedOuter))
            {
                sanitizedOuter = AnonymizeNonAsciiDirectorySegments(
                    sanitizedOuter,
                    hasFileLeaf: treatLeafAsFile && !isRootDirectory,
                    out bool hadNonAsciiDirectory);
                if (hadNonAsciiDirectory)
                {
                    isPersonalDir = true;
                }
            }

            if (isPersonalDir && !effectiveIsMalware && treatLeafAsFile && !isRootDirectory)
            {
                sanitizedOuter = AnonymizePersonalFileLeaf(normalizedOuter, sanitizedOuter);
            }

            string sanitizedInner = innerPart;
            if (!string.IsNullOrEmpty(innerPart) && isPersonalDir && !effectiveIsMalware)
            {
                sanitizedInner = AnonymizePersonalInnerContainerChain(normalizedOuter, innerPart);
            }

            string combined = string.IsNullOrEmpty(sanitizedInner)
                ? sanitizedOuter
                : sanitizedOuter + sanitizedInner;

            return ScrubFreeTextTokens(combined, scrubKnownPersonalFilenames: !effectiveIsMalware);
        }

        private string? SanitizeNullableText(string? value, bool isKnownMalwareContext = false) =>
            value is null ? null : SanitizeText(value, isKnownMalwareContext);

        /// <summary>
        /// 清洗 PE 版本/产品/公司文本：剥离控制字符与换行、执行用户名/计算机名与本地路径脱敏，并裁剪至最多 128 字符。
        /// </summary>
        private string? SanitizePeMetadataText(string? value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return null;
            }

            // 先剥离控制字符，并将换行/制表符折算为单个空格以避免字段粘连。
            StringBuilder cleanedBuilder = new(Math.Min(value.Length, 4096));
            bool previousWasSpace = false;
            foreach (char ch in value)
            {
                if (ch is '\r' or '\n' or '\t' or '\u2028' or '\u2029')
                {
                    if (cleanedBuilder.Length > 0 && !previousWasSpace)
                    {
                        cleanedBuilder.Append(' ');
                        previousWasSpace = true;
                    }

                    continue;
                }

                if (char.IsControl(ch))
                {
                    continue;
                }

                previousWasSpace = ch == ' ';
                cleanedBuilder.Append(ch);

                // 防止超长畸形 PE 字符串触发过高正则开销（最终输出严格裁剪至 128 字符）。
                if (cleanedBuilder.Length >= 4096)
                {
                    if (char.IsHighSurrogate(cleanedBuilder[^1]))
                    {
                        cleanedBuilder.Length--;
                    }

                    break;
                }
            }

            string cleaned = cleanedBuilder.ToString().Trim();
            if (cleaned.Length == 0)
            {
                return null;
            }

            string sanitized = SanitizeText(cleaned, isKnownMalwareContext: false).Trim();
            if (sanitized.Length == 0)
            {
                return null;
            }

            string truncated = TruncateText(sanitized, 128).Trim();
            return truncated.Length == 0 ? null : truncated;
        }

        /// <summary>严格校验签名状态枚举名（仅允许 1..32 位 ASCII 字母，否则置空）。</summary>
        private static string? SanitizeSignatureStatusName(string? value) =>
            !string.IsNullOrEmpty(value) && SafeSignatureStatusNameRegex().IsMatch(value)
                ? value
                : null;

        /// <summary>严格校验 WinTrust 十六进制错误码（仅允许 0x + 8 位十六进制，否则置空）。</summary>
        private static string? SanitizeWinTrustErrorHex(string? value) =>
            !string.IsNullOrEmpty(value) && SafeWinTrustErrorHexRegex().IsMatch(value)
                ? value
                : null;

        /// <summary>过滤并去重 steam.cfg 配置键名（最多 64 个，绝不透传配置值；为空时返回 null）。</summary>
        private static List<string>? SanitizeConfigKeyNames(IReadOnlyList<string>? keyNames)
        {
            if (keyNames is null || keyNames.Count == 0)
            {
                return null;
            }

            List<string> sanitized = [];
            HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
            foreach (string? rawKey in keyNames)
            {
                if (string.IsNullOrEmpty(rawKey) || !SafeConfigKeyNameRegex().IsMatch(rawKey))
                {
                    continue;
                }

                if (seen.Add(rawKey))
                {
                    sanitized.Add(rawKey);
                    if (sanitized.Count >= 64)
                    {
                        break;
                    }
                }
            }

            return sanitized.Count == 0 ? null : sanitized;
        }

        /// <summary>仅保留安全的证书存储区枚举令牌（禁止路径分隔符、SID 与控制字符）。</summary>
        private static string? SanitizeSafeStoreToken(string? value)
        {
            if (string.IsNullOrWhiteSpace(value) || value.Any(char.IsControl))
            {
                return null;
            }

            string trimmed = value.Trim();
            return SafeStoreTokenRegex().IsMatch(trimmed) ? trimmed : null;
        }

        private string SanitizeText(string? value, bool isKnownMalwareContext = false)
        {
            if (string.IsNullOrEmpty(value))
            {
                return string.Empty;
            }

            string current = ScrubBlockerText(value);

            // 1. 先处理文本中内嵌的完整 Windows 文件路径（避免吞掉路径后的英文描述词）。
            current = EmbeddedWindowsFilePathRegex().Replace(current, match =>
            {
                string matched = match.Value;
                return SanitizePath(matched, isKnownMalwareContext, treatLeafAsFile: true);
            });

            // 2. 对其余未带扩展名或目录型的路径前缀做标准占位符替换与用户名提取。
            if (current.Contains(":\\", StringComparison.Ordinal) || current.Contains(":/", StringComparison.Ordinal))
            {
                current = ReplaceEmbeddedPrefixes(NormalizeEmbeddedSlashes(current));
            }

            // 3. 若出现 %USERPROFILE%\Desktop\xxx.rar 等占位路径，确保非恶意个人文件被匿名化。
            current = EmbeddedPlaceholderFilePathRegex().Replace(current, match =>
            {
                string normalized = match.Value.Replace('/', '\\');
                if (!isKnownMalwareContext &&
                    !TrySplitWorkshopPath(normalized, out _, out _) &&
                    IsPersonalPlaceholderPath(normalized) &&
                    !IsConfirmedMalwarePlaceholderOrName(normalized))
                {
                    return AnonymizePersonalFileLeaf(normalized, normalized);
                }

                return match.Value;
            });

            return ScrubFreeTextTokens(current, scrubKnownPersonalFilenames: !isKnownMalwareContext);
        }

        private static string NormalizeEmbeddedSlashes(string text) =>
            WindowsUsersPathRegex().Replace(text, m => m.Value.Replace('/', '\\'));

        private bool IsConfirmedMalwarePlaceholderOrName(string normalizedPlaceholderPath)
        {
            string leaf = Path.GetFileName(normalizedPlaceholderPath);
            if (string.IsNullOrEmpty(leaf))
            {
                return false;
            }

            return _confirmedMalwarePaths.Any(p =>
                p.EndsWith("\\" + leaf.ToUpperInvariant(), StringComparison.Ordinal));
        }

        private string ScrubFreeTextTokens(string text, bool scrubKnownPersonalFilenames)
        {
            if (string.IsNullOrEmpty(text))
            {
                return string.Empty;
            }

            string current = StripBidiAndUnsafeControls(ScrubBlockerText(text));

            // 1. 统一替换显式记录的用户 SID 与所有 S-1-5-21 / S-1-12-1 SID。
            foreach ((string rawSid, string mappedSid) in _explicitSidLookup)
            {
                current = current.Replace(rawSid, mappedSid, StringComparison.OrdinalIgnoreCase);
            }

            current = UserSidRegex().Replace(current, match => MapSidOrEmpty(match.Value));

            // 2. 替换 SteamID64、通用邮箱与 VDF 账号键字段。
            current = SteamId64Regex().Replace(current, match => MapSteamId64(match.Value));
            current = GenericEmailRegex().Replace(current, "[EMAIL_REDACTED]");
            current = VdfAccountEntryRegex().Replace(current, match => $"{match.Groups["key"].Value}[REDACTED_ACCOUNT]\"");

            // 3. 替换已识别的个人目录非恶意文件名（即使在日志/描述中仅以裸文件名出现）。
            if (scrubKnownPersonalFilenames && _personalFileNameAliases.Count > 0)
            {
                foreach ((string originalFileName, string alias) in _personalFileNameAliases
                             .OrderByDescending(kv => kv.Key.Length))
                {
                    current = current.Replace(originalFileName, alias, StringComparison.OrdinalIgnoreCase);
                }
            }

            // 4. 彻底抹除 Windows 用户名、计算机名与 loginusers.vdf 账号昵称。
            current = ReplaceSensitiveIdentifiers(current, _sensitiveAccountAliases, "[REDACTED_ACCOUNT]");
            current = ReplaceSensitiveIdentifiers(current, _sensitiveUserNames, "[REDACTED_USER]");
            current = ReplaceSensitiveIdentifiers(current, _sensitiveMachineNames, "[REDACTED_HOST]");

            // 5. 叠加 ReportPrivacy / ScriptSignals 口令与扩展请求头脱敏。
            current = ScriptSignals.RedactSecrets(current);
            current = ExtendedHeaderSecretRegex().Replace(current, "${key}[REDACTED]");

            return current;
        }

        private string ReplaceEmbeddedPrefixes(string text)
        {
            string current = text;
            foreach ((string prefix, string placeholder) in _pathPrefixRules)
            {
                string pattern = $"(?<![A-Za-z0-9]){Regex.Escape(prefix)}(?=$|[\\\\/\\r\\n\"'\\s;；，。！？\\)）\\]】])";
                current = Regex.Replace(
                    current,
                    pattern,
                    placeholder,
                    RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                    TimeSpan.FromMilliseconds(100));
            }

            return ReplaceWindowsUsersPattern(current);
        }

        private string ReplacePathPrefixes(string normalizedPath)
        {
            string trimmed = normalizedPath.TrimEnd('\\');
            foreach ((string prefix, string placeholder) in _pathPrefixRules)
            {
                if (string.Equals(trimmed, prefix, StringComparison.OrdinalIgnoreCase))
                {
                    return placeholder;
                }

                if (normalizedPath.Length > prefix.Length &&
                    normalizedPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
                    normalizedPath[prefix.Length] == '\\')
                {
                    return placeholder + normalizedPath[prefix.Length..];
                }
            }

            return ReplaceWindowsUsersPattern(normalizedPath);
        }

        private string ReplaceWindowsUsersPattern(string text) =>
            WindowsUsersPathRegex().Replace(text, match =>
            {
                string user = match.Groups["user"].Value;
                if (NonUserProfileFolderNames.Contains(user))
                {
                    return match.Value;
                }

                RegisterSensitiveUserName(user);
                return match.Groups["appdata"].Value.ToUpperInvariant() switch
                {
                    "LOCAL" => "%LOCALAPPDATA%",
                    "ROAMING" => "%APPDATA%",
                    "LOCALLOW" => @"%USERPROFILE%\AppData\LocalLow",
                    _ => "%USERPROFILE%"
                };
            });

        private string AnonymizePersonalFileLeaf(string rawKeyPath, string sanitizedPath)
        {
            int lastSlash = sanitizedPath.LastIndexOf('\\');
            string parent = lastSlash >= 0 ? sanitizedPath[..(lastSlash + 1)] : string.Empty;
            string leaf = lastSlash >= 0 ? sanitizedPath[(lastSlash + 1)..] : sanitizedPath;
            if (string.IsNullOrWhiteSpace(leaf) || leaf.StartsWith("[USER_FILE_#", StringComparison.Ordinal) ||
                leaf == "cs_[REDACTED]" || RegisteredFiles.Value.Contains(leaf))
            {
                return sanitizedPath;
            }

            string normalizedLookupKey = NormalizePathLookupKey(rawKeyPath);
            if (!_personalFileAliases.TryGetValue(normalizedLookupKey, out string? alias))
            {
                string ext = Path.GetExtension(leaf);
                int index = _personalFileAliases.Count + 1;
                alias = $"[USER_FILE_#{index}]{ext}";
                _personalFileAliases[normalizedLookupKey] = alias;

                if (leaf.Length >= 3 && !GenericSystemDirectoryTokens.Contains(leaf))
                {
                    _personalFileNameAliases.TryAdd(leaf, alias);
                }
            }

            return parent + alias;
        }

        private string AnonymizePersonalInnerContainerChain(string outerRawPath, string innerChain)
        {
            string[] segments = innerChain.Split("!/", StringSplitOptions.None);
            for (int i = 1; i < segments.Length; i++)
            {
                string entry = segments[i];
                if (string.IsNullOrWhiteSpace(entry) || entry.StartsWith('@'))
                {
                    continue;
                }

                string normalizedEntry = entry.Replace('\\', '/');
                int slash = normalizedEntry.LastIndexOf('/');
                string innerDir = slash >= 0 ? normalizedEntry[..(slash + 1)] : string.Empty;
                string innerLeaf = slash >= 0 ? normalizedEntry[(slash + 1)..] : normalizedEntry;
                if (string.IsNullOrWhiteSpace(innerLeaf))
                {
                    continue;
                }

                string compositeKey = NormalizePathLookupKey($"{outerRawPath}!/{normalizedEntry}");
                if (!_personalFileAliases.TryGetValue(compositeKey, out string? alias))
                {
                    string ext = Path.GetExtension(innerLeaf);
                    int index = _personalFileAliases.Count + 1;
                    alias = $"[USER_FILE_#{index}]{ext}";
                    _personalFileAliases[compositeKey] = alias;

                    if (innerLeaf.Length >= 3 && !GenericSystemDirectoryTokens.Contains(innerLeaf))
                    {
                        _personalFileNameAliases.TryAdd(innerLeaf, alias);
                    }
                }

                segments[i] = innerDir + alias;
            }

            return string.Join("!/", segments);
        }

        private bool IsPersonalNonWorkshopPath(string normalizedPath)
        {
            if (string.IsNullOrWhiteSpace(normalizedPath))
            {
                return false;
            }

            // 1. 命中已登记的桌面/下载/文档/自定义个人根目录。
            foreach (string personalRoot in _personalRoots)
            {
                if (IsPathWithin(normalizedPath, personalRoot))
                {
                    return true;
                }
            }

            // 2. 处于任意 Windows 用户目录（C:\Users\<name>\...）且不属于 AppData 或公开用户目录。
            Match usersMatch = WindowsUsersPathRegex().Match(normalizedPath);
            if (usersMatch.Success)
            {
                string user = usersMatch.Groups["user"].Value;
                if (!NonUserProfileFolderNames.Contains(user))
                {
                    string rest = normalizedPath[(usersMatch.Index + usersMatch.Length)..].TrimStart('\\');
                    if (!rest.StartsWith(@"AppData\", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(rest, "AppData", StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }

            // 3. 路径包含显式个人目录段（除非位于系统/AppData/ProgramData 下）。
            string[] parts = normalizedPath.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            bool underSystemRoot = parts.Any(p =>
                p.Equals("Windows", StringComparison.OrdinalIgnoreCase) ||
                p.Equals("Program Files", StringComparison.OrdinalIgnoreCase) ||
                p.Equals("Program Files (x86)", StringComparison.OrdinalIgnoreCase) ||
                p.Equals("ProgramData", StringComparison.OrdinalIgnoreCase) ||
                p.Equals("AppData", StringComparison.OrdinalIgnoreCase));
            if (!underSystemRoot && parts.Any(PersonalSubfolderMarkers.Contains))
            {
                return true;
            }

            return false;
        }

        private static bool IsPersonalPlaceholderPath(string normalizedPlaceholderPath)
        {
            if (normalizedPlaceholderPath.StartsWith("%USERROOT_", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (normalizedPlaceholderPath.StartsWith(@"%USERPROFILE%\", StringComparison.OrdinalIgnoreCase))
            {
                string rest = normalizedPlaceholderPath[@"%USERPROFILE%\".Length..];
                return !rest.StartsWith(@"AppData\", StringComparison.OrdinalIgnoreCase);
            }

            return false;
        }

        private bool IsConfirmedMalwarePath(string normalizedPath)
        {
            string lookup = NormalizePathLookupKey(normalizedPath);
            if (_confirmedMalwarePaths.Contains(lookup))
            {
                return true;
            }

            int split = lookup.IndexOf("!/", StringComparison.Ordinal);
            return split > 0 && _confirmedMalwarePaths.Contains(lookup[..split]);
        }

        private void AddConfirmedMalwarePath(string? path)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return;
            }

            string normalized = NormalizePathLookupKey(path);
            _confirmedMalwarePaths.Add(normalized);
            int split = normalized.IndexOf("!/", StringComparison.Ordinal);
            if (split > 0)
            {
                _confirmedMalwarePaths.Add(normalized[..split]);
            }
        }

        private bool IsKnownDirectoryPath(string normalizedPath)
        {
            string trimmed = normalizedPath.TrimEnd('\\');
            if (normalizedPath.EndsWith('\\'))
            {
                return true;
            }

            return _knownDirectoryRoots.Contains(trimmed);
        }

        private static bool TrySplitWorkshopPath(string normalizedPath, out string prefix, out string workshopTail)
        {
            prefix = string.Empty;
            workshopTail = string.Empty;

            // 查找 steamapps\workshop\content\<AppId>\<WorkshopId>\... 结构。
            int searchStart = 0;
            while (searchStart < normalizedPath.Length)
            {
                int idx = normalizedPath.IndexOf("steamapps\\workshop\\content\\", searchStart, StringComparison.OrdinalIgnoreCase);
                if (idx < 0)
                {
                    return false;
                }

                if (idx > 0 && normalizedPath[idx - 1] != '\\' && normalizedPath[idx - 1] != ':')
                {
                    searchStart = idx + 1;
                    continue;
                }

                string tail = normalizedPath[idx..];
                string[] parts = tail.Split('\\', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 5 &&
                    parts[0].Equals("steamapps", StringComparison.OrdinalIgnoreCase) &&
                    parts[1].Equals("workshop", StringComparison.OrdinalIgnoreCase) &&
                    parts[2].Equals("content", StringComparison.OrdinalIgnoreCase) &&
                    IsAsciiDigits(parts[3]) &&
                    IsAsciiDigits(parts[4]))
                {
                    prefix = idx > 0 ? normalizedPath[..idx].TrimEnd('\\') : string.Empty;
                    workshopTail = tail;
                    return true;
                }

                searchStart = idx + 1;
            }

            return false;
        }

        private static bool IsAsciiDigits(string value) =>
            value.Length > 0 && value.All(char.IsAsciiDigit);

        private string? MapSidOrNull(string? sid) =>
            string.IsNullOrWhiteSpace(sid) ? null : MapSidOrEmpty(sid);

        private string MapSidOrEmpty(string? sid)
        {
            if (string.IsNullOrWhiteSpace(sid))
            {
                return string.Empty;
            }

            string normalized = sid.Trim().ToUpperInvariant();
            if (_explicitSidLookup.TryGetValue(normalized, out string? cached))
            {
                return cached;
            }

            // 使用单次打包临时 128-bit 盐计算 HMAC-SHA256，映射为确定性假名 SID#1(RID:xxxx)。
            byte[] mac = HMACSHA256.HashData(_ephemeralSalt, Encoding.UTF8.GetBytes(normalized));
            string hmacKey = Convert.ToHexString(mac);

            if (!_sidPseudonyms.TryGetValue(hmacKey, out string? pseudonym))
            {
                int index = _sidPseudonyms.Count + 1;
                string rid = ExtractSidRid(normalized);
                pseudonym = $"SID#{index}(RID:{rid})";
                _sidPseudonyms[hmacKey] = pseudonym;
            }

            _explicitSidLookup[normalized] = pseudonym;
            return pseudonym;
        }

        private void RegisterExplicitSid(string? sid)
        {
            if (!string.IsNullOrWhiteSpace(sid))
            {
                _ = MapSidOrEmpty(sid);
            }
        }

        private static string ExtractSidRid(string normalizedSid)
        {
            int dash = normalizedSid.LastIndexOf('-');
            if (dash >= 0 && dash + 1 < normalizedSid.Length)
            {
                string tail = normalizedSid[(dash + 1)..];
                if (IsAsciiDigits(tail))
                {
                    return tail;
                }
            }

            return "0";
        }

        private string MapSteamId64(string steamId)
        {
            string normalized = steamId.Trim();
            byte[] mac = HMACSHA256.HashData(_ephemeralSalt, Encoding.UTF8.GetBytes("STEAMID64:" + normalized));
            string hmacKey = Convert.ToHexString(mac);
            if (!_steamIdPseudonyms.TryGetValue(hmacKey, out string? alias))
            {
                alias = $"[STEAMID_#{_steamIdPseudonyms.Count + 1}]";
                _steamIdPseudonyms[hmacKey] = alias;
            }

            return alias;
        }

        private void ExtractUsernameFromPath(string? path)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return;
            }

            foreach (Match match in WindowsUsersPathRegex().Matches(path))
            {
                string user = match.Groups["user"].Value;
                if (!NonUserProfileFolderNames.Contains(user))
                {
                    RegisterSensitiveUserName(user);
                }
            }
        }

        private void RegisterSensitiveUserName(string? name)
        {
            if (string.IsNullOrWhiteSpace(name))
            {
                return;
            }

            string trimmed = name.Trim();
            if (trimmed.Length >= 2)
            {
                _sensitiveUserNames.Add(trimmed);
            }
        }

        private void RegisterSensitiveMachineName(string? name)
        {
            if (string.IsNullOrWhiteSpace(name))
            {
                return;
            }

            string trimmed = name.Trim();
            if (trimmed.Length >= 2)
            {
                _sensitiveMachineNames.Add(trimmed);
            }
        }

        private void RegisterSensitiveAccountAlias(string? alias)
        {
            if (string.IsNullOrWhiteSpace(alias))
            {
                return;
            }

            string trimmed = alias.Trim();
            if (trimmed.Length >= 3)
            {
                _sensitiveAccountAliases.Add(trimmed);
            }
        }

        private static string ReplaceSensitiveIdentifiers(
            string text,
            HashSet<string> identifiers,
            string replacement)
        {
            if (identifiers.Count == 0 || string.IsNullOrEmpty(text))
            {
                return text;
            }

            string current = text;
            foreach (string token in identifiers.OrderByDescending(t => t.Length))
            {
                if (token.Length < 2)
                {
                    continue;
                }

                // 避免把常见短技术词在非分隔上下文误替换（例如将 BuiltinAdministratorsSid 里的 Administrator 误伤）。
                if (GenericSystemDirectoryTokens.Contains(token) && token.Length < 12)
                {
                    continue;
                }

                string pattern = $"(?<![A-Za-z0-9]){Regex.Escape(token)}(?![A-Za-z0-9])";
                current = Regex.Replace(
                    current,
                    pattern,
                    replacement,
                    RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                    TimeSpan.FromMilliseconds(100));
            }

            return current;
        }

        private static bool IsDriveRootOnly(string normalizedPath) =>
            normalizedPath.Length == 2 && char.IsAsciiLetter(normalizedPath[0]) && normalizedPath[1] == ':';

        private static bool LooksLikeSingleFilePath(string normalizedPath)
        {
            string ext = Path.GetExtension(normalizedPath);
            if (ext.Length is < 2 or > 8)
            {
                return false;
            }

            bool hasLetter = false;
            for (int i = 1; i < ext.Length; i++)
            {
                char ch = ext[i];
                if (!char.IsAsciiLetterOrDigit(ch))
                {
                    return false;
                }
                if (char.IsAsciiLetter(ch))
                {
                    hasLetter = true;
                }
            }

            return hasLetter;
        }

        private static HashSet<string> CollectKnownFileTargets(ScanReport report)
        {
            HashSet<string> targets = new(StringComparer.OrdinalIgnoreCase);

            void AddOuter(string? raw)
            {
                if (string.IsNullOrWhiteSpace(raw))
                {
                    return;
                }

                int split = raw.IndexOf("!/", StringComparison.Ordinal);
                string outer = split >= 0 ? raw[..split] : raw;
                string normalized = NormalizeDirectoryPath(outer);
                if (!string.IsNullOrEmpty(normalized))
                {
                    targets.Add(normalized);
                }
            }

            foreach (Finding f in report.Findings)
            {
                AddOuter(f.Target);
                AddOuter(f.ContentPath);
                AddOuter(f.RelatedFilePath);
            }

            if (report.Containers is { } containers)
            {
                foreach (ContainerScanNode node in containers.Nodes)
                {
                    AddOuter(node.OriginalTarget);
                }
            }

            return targets;
        }

        private bool ShouldRegisterAsCustomUserRoot(
            string normalized,
            string? userProfile,
            string? localAppData,
            string? appData,
            string? programData)
        {
            if (string.IsNullOrEmpty(normalized) ||
                !Path.IsPathFullyQualified(normalized) ||
                normalized.StartsWith(@"\\", StringComparison.Ordinal) ||
                IsDriveRootOnly(normalized) ||
                WindowsUsersPathRegex().IsMatch(normalized) ||
                IsUnderSystemOrSteamPath(normalized))
            {
                return false;
            }

            if ((!string.IsNullOrEmpty(userProfile) && IsPathWithin(normalized, userProfile)) ||
                (!string.IsNullOrEmpty(localAppData) && IsPathWithin(normalized, localAppData)) ||
                (!string.IsNullOrEmpty(appData) && IsPathWithin(normalized, appData)) ||
                (!string.IsNullOrEmpty(programData) && IsPathWithin(normalized, programData)))
            {
                return false;
            }

            return !_pathPrefixRules.Any(r =>
                string.Equals(r.Prefix, normalized, StringComparison.OrdinalIgnoreCase) ||
                IsPathWithin(normalized, r.Prefix));
        }

        private bool IsUnderSystemOrSteamPath(string normalizedPath)
        {
            if (_mappedSteamRoots.Any(r => IsPathWithin(normalizedPath, r)))
            {
                return true;
            }

            string[] parts = normalizedPath.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            return parts.Any(p =>
                p.Equals("Windows", StringComparison.OrdinalIgnoreCase) ||
                p.Equals("Program Files", StringComparison.OrdinalIgnoreCase) ||
                p.Equals("Program Files (x86)", StringComparison.OrdinalIgnoreCase) ||
                p.Equals("ProgramData", StringComparison.OrdinalIgnoreCase) ||
                p.Equals("AppData", StringComparison.OrdinalIgnoreCase) ||
                p.Equals("$Recycle.Bin", StringComparison.OrdinalIgnoreCase) ||
                p.Equals("System Volume Information", StringComparison.OrdinalIgnoreCase) ||
                p.Equals("steamapps", StringComparison.OrdinalIgnoreCase));
        }

        private string AnonymizeNonAsciiDirectorySegments(
            string sanitizedOuter,
            bool hasFileLeaf,
            out bool hadNonAsciiDirectory)
        {
            hadNonAsciiDirectory = false;
            if (string.IsNullOrEmpty(sanitizedOuter))
            {
                return sanitizedOuter;
            }

            bool uncPrefix = sanitizedOuter.StartsWith(@"\\", StringComparison.Ordinal);
            bool trailingSlash = sanitizedOuter.EndsWith('\\');
            string[] segments = sanitizedOuter.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            if (segments.Length == 0)
            {
                return sanitizedOuter;
            }

            int lastDirIndex = hasFileLeaf ? segments.Length - 2 : segments.Length - 1;
            if (lastDirIndex < 0)
            {
                return sanitizedOuter;
            }

            bool changed = false;
            StringBuilder keyBuilder = new();
            for (int i = 0; i <= lastDirIndex; i++)
            {
                string segment = segments[i];
                if (keyBuilder.Length > 0)
                {
                    keyBuilder.Append('\\');
                }
                keyBuilder.Append(segment);

                if ((!uncPrefix && i == 0 && IsDriveRootOnly(segment)) ||
                    (segment.StartsWith('%') && segment.EndsWith('%')) ||
                    segment.StartsWith("[USER_DIR_#", StringComparison.Ordinal))
                {
                    continue;
                }

                if (segment.Any(ch => ch > 0x7F))
                {
                    string dirKey = NormalizePathLookupKey(keyBuilder.ToString());
                    if (!_personalDirAliases.TryGetValue(dirKey, out string? alias))
                    {
                        alias = $"[USER_DIR_#{_personalDirAliases.Count + 1}]";
                        _personalDirAliases[dirKey] = alias;
                    }

                    segments[i] = alias;
                    hadNonAsciiDirectory = true;
                    changed = true;
                }
            }

            if (!changed)
            {
                return sanitizedOuter;
            }

            string rebuilt = (uncPrefix ? @"\\" : string.Empty) + string.Join('\\', segments);
            return trailingSlash ? rebuilt + "\\" : rebuilt;
        }

        private void AddPrefixRule(string path, string placeholder)
        {
            string normalized = NormalizeDirectoryPath(path);
            if (string.IsNullOrEmpty(normalized))
            {
                return;
            }

            if (_pathPrefixRules.Any(r => string.Equals(r.Prefix, normalized, StringComparison.OrdinalIgnoreCase)))
            {
                return;
            }

            _pathPrefixRules.Add((normalized, placeholder));
        }

        private static string ResolveFolder(string? overridePath, Environment.SpecialFolder folder)
        {
            string raw = !string.IsNullOrWhiteSpace(overridePath)
                ? overridePath
                : Environment.GetFolderPath(folder);
            return NormalizeDirectoryPath(raw);
        }

        private static string NormalizeDirectoryPath(string? path)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return string.Empty;
            }

            return path.Trim().Replace('/', '\\').TrimEnd('\\');
        }

        private static string NormalizePathLookupKey(string path) =>
            path.Trim().Replace('/', '\\').ToUpperInvariant();

        private static bool IsPathWithin(string path, string root)
        {
            string trimmedRoot = root.TrimEnd('\\');
            if (string.IsNullOrEmpty(trimmedRoot))
            {
                return false;
            }

            if (string.Equals(path.TrimEnd('\\'), trimmedRoot, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            return path.Length > trimmedRoot.Length &&
                   path.StartsWith(trimmedRoot, StringComparison.OrdinalIgnoreCase) &&
                   path[trimmedRoot.Length] == '\\';
        }

        private sealed class CoverageGroupAccumulator(string kind, string ruleId, string? reasonCode)
        {
            private const int MaxSampleTargets = 5;
            private const int MaxSampleDetails = 3;

            public string Kind { get; } = kind;
            public string RuleId { get; } = ruleId;
            public string? ReasonCode { get; } = reasonCode;
            public long Count { get; set; }
            private readonly List<string> _sampleTargets = [];
            private readonly List<string> _sampleDetails = [];

            public void AddSampleTarget(string target)
            {
                if (!string.IsNullOrWhiteSpace(target) &&
                    _sampleTargets.Count < MaxSampleTargets &&
                    !_sampleTargets.Contains(target, StringComparer.Ordinal))
                {
                    _sampleTargets.Add(target);
                }
            }

            public void AddSampleDetail(string detail)
            {
                if (!string.IsNullOrWhiteSpace(detail) &&
                    _sampleDetails.Count < MaxSampleDetails &&
                    !_sampleDetails.Contains(detail, StringComparer.Ordinal))
                {
                    _sampleDetails.Add(detail);
                }
            }

            public TelemetryCoverageGroup ToDto() => new()
            {
                Kind = Kind,
                RuleId = RuleId,
                ReasonCode = ReasonCode,
                Count = Count,
                SampleTargets = _sampleTargets,
                SampleDetails = _sampleDetails
            };
        }
    }
}
