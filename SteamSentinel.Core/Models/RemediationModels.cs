using System.Security.Principal;
using System.Text.Json.Serialization;

namespace SteamSentinel.Core.Models;

public enum RemediationActionType
{
    StopProcess,
    RemoveRegistryValue,
    RemoveScheduledTask,
    RemoveDefenderExclusion,
    QuarantineFile,
    QuarantineDirectory,
    AddProgramFirewallBlock,
    BlockKnownDomains,
    RestoreSecurityControls,
    RollbackIncident,
    DeleteIncident,
    StopHostProcess,
    DisableService,
    RemoveRelatedDefenderExclusion,
    DisableRelatedFirewallRule,
    RemoveBoundCertificate,
    RestoreBoundProxyConfiguration,
    RepairSteamConfiguration,
    PromoteRulePackage
}

public enum RemediationMode { Conservative, Aggressive }

public sealed class RemediationPlan
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public RemediationMode Mode { get; init; }
    [JsonRequired]
    public string SchemaVersion { get; init; } = "1";
    [JsonRequired]
    public Guid PlanId { get; init; } = Guid.NewGuid();
    [JsonRequired]
    public DateTimeOffset CreatedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    [JsonRequired]
    public DateTimeOffset ExpiresAtUtc { get; init; } = DateTimeOffset.UtcNow.AddMinutes(60);
    [JsonRequired]
    public string RequestedBy { get; init; } = Environment.UserName;
    [JsonRequired]
    public string RequestedBySid { get; init; } = WindowsIdentity.GetCurrent().User?.Value ?? string.Empty;
    // Request only. The Broker grants authority only after its own checks and ordinary confirmation.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool ExplicitFileTargetsRequested { get; init; }
    [JsonRequired]
    public List<RemediationAction> Actions { get; init; } = [];
}

public sealed partial class RemediationAction
{
    // A request to act on the user's selection, never an assertion that the content is malware.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool UserSelectedRisk { get; init; }
    // Requested verifier only. The Broker independently proves it from the locked file bytes.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ContentEvidenceRuleId { get; init; }
    public Guid ActionId { get; init; } = Guid.NewGuid();
    public RemediationActionType Type { get; init; }
    public string DisplayName { get; init; } = string.Empty;
    public string Target { get; init; } = string.Empty;
    public string? ExpectedSha256 { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RepairedSha256 { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ExpectedFileIdentity { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ExpectedParentIdentity { get; init; }
    public string? ExpectedValueData { get; init; }
    public bool IsKnownMalware { get; init; }
    public int ConfidenceScore { get; init; }
    public int? ProcessId { get; init; }
    public DateTimeOffset? ProcessStartedAtUtc { get; init; }
    public string? RelatedFilePath { get; init; }
    public string? RelatedFileSha256 { get; init; }
    public string? ConfigurationKind { get; init; }
    public string? ConfigurationSnapshot { get; init; }
    public string? RegistryHive { get; init; }
    public string? RegistryView { get; init; }
    public string? RegistryKey { get; init; }
    public string? RegistryValueName { get; init; }
    public List<string> Domains { get; init; } = [];
    public string? IncidentId { get; init; }
    public string? TaskName { get; init; }
    public Guid? ChainId { get; set; }
    public List<Guid> DependsOnActionIds { get; init; } = [];
    public string? ConfigurationEvidenceRuleId { get; init; }
    public BoundCertificateTarget? BoundCertificate { get; init; }
    public BoundProxyTarget? BoundProxy { get; init; }
}

public sealed partial class RemediationRunResult
{
    public Guid PlanId { get; init; }
    public string PlanIdentitySha256 { get; init; } = string.Empty;
    public Guid IncidentId { get; init; } = Guid.NewGuid();
    public DateTimeOffset StartedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? CompletedAtUtc { get; set; }
    public bool Success { get; set; }
    public RemediationRunDisposition Disposition { get; set; }
    public List<RemediationActionResult> Actions { get; init; } = [];
    public List<string> Errors { get; init; } = [];
    public string? ManifestPath { get; set; }
    // Success remains the legacy action-execution outcome, never a clean-machine assertion.
    public RemediationVerificationStatus VerificationStatus { get; set; }
    public string VerificationSummary { get; set; } = string.Empty;
    public DateTimeOffset? VerificationCompletedAtUtc { get; set; }
}

public sealed partial class RemediationActionResult
{
    public Guid ActionId { get; init; }
    public RemediationActionType Type { get; init; }
    public string Target { get; init; } = string.Empty;
    public bool Success { get; set; }
    public RemediationExecutionStatus ExecutionStatus { get; set; }
    public string Message { get; set; } = string.Empty;
    public RemediationVerificationStatus VerificationStatus { get; set; }
    public string VerificationSummary { get; set; } = string.Empty;
    public List<RemediationVerificationObservation> Verifications { get; init; } = [];
    public FileOccupancyResult? Occupancy { get; set; }
}

public enum RemediationRunDisposition { LegacyUnknown, Completed, NotStarted, ExecutionUnknown }

public enum RemediationExecutionStatus { NotStarted, Succeeded, Failed, SkippedDependency, ExecutionUnknown }

public enum RemediationVerificationStatus
{
    NotChecked, Verified, NoResidual, PendingReboot, Unknown, ResidualDetected, Reappeared
}

public sealed partial class RemediationVerificationObservation
{
    public int Pass { get; init; }
    public DateTimeOffset CheckedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public RemediationVerificationStatus Status { get; init; }
    public string Message { get; init; } = string.Empty;
}

public enum FileOccupancyStatus { Unknown, NoLocksReported, LocksReported }

public sealed partial class FileOccupancyResult
{
    public FileOccupancyStatus Status { get; init; }
    public List<FileOccupancyProcess> Processes { get; init; } = [];
    public string Diagnostic { get; init; } = string.Empty;
    public bool Truncated { get; init; }
}

public sealed class FileOccupancyProcess
{
    public int ProcessId { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public DateTimeOffset? StartedAtUtc { get; init; }
    public string? ServiceName { get; init; }
}

public sealed class QuarantineManifest
{
    public string SchemaVersion { get; init; } = "1";
    public Guid IncidentId { get; init; }
    public Guid PlanId { get; init; }
    public Guid TrustId { get; init; }
    public string RequestedBySid { get; init; } = string.Empty;
    public DateTimeOffset CreatedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset MachineBootTimeUtc { get; init; } = DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);
    public List<Guid> ActionOrder { get; init; } = [];
    public List<QuarantineRecord> Records { get; init; } = [];
}

public sealed class QuarantineRecord
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool UserSelectedRisk { get; init; }
    // These fields are trusted only inside a Broker-protected, authenticated quarantine manifest.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool ExplicitFileAuthorization { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? OriginalFileIdentity { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? OriginalParentIdentity { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? OriginalSecurityDescriptor { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? OriginalAttributes { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? OriginalCreationTimeUtc { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? OriginalLastWriteTimeUtc { get; init; }
    public Guid ActionId { get; init; }
    public RemediationActionType Type { get; init; }
    public string OriginalTarget { get; init; } = string.Empty;
    public string? QuarantinedPath { get; init; }
    public string? Sha256 { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RepairedSha256 { get; init; }
    public string? RegistryHive { get; init; }
    public string? RegistryView { get; init; }
    public string? RegistryKey { get; init; }
    public string? RegistryValueName { get; init; }
    public string? RegistryValueData { get; init; }
    public int? RegistryValueKind { get; init; }
    public string? FirewallRuleName { get; init; }
    public string? TaskName { get; init; }
    public string? DefenderExclusionPath { get; init; }
    public List<string> HostsDomains { get; init; } = [];
    public bool RolledBack { get; set; }
    public bool MutationConfirmed { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool FileMutationAttempted { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool FileRollbackAttempted { get; set; }
    public string? RelatedFilePath { get; init; }
    public string? RelatedFileSha256 { get; init; }
    public string? ConfigurationKind { get; init; }
    public string? ConfigurationSnapshot { get; init; }
    // Broker-computed proof, never copied from request confidence or a finding label.
    public string? VerifiedContentRuleId { get; init; }
    public string? ConfigurationBackupPath { get; set; }
    public string? ConfigurationBackupSha256 { get; set; }
    public string? ConfigurationEvidenceRuleId { get; init; }
    public bool ConfigurationMutationAttempted { get; set; }
}
