using SteamSentinel.Core.Reporting;
using System.Text.Json.Serialization;

namespace SteamSentinel.Core.Models;

public enum FindingSeverity
{
    Information = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
}

public enum FindingCategory
{
    File,
    Archive,
    Process,
    Persistence,
    Steam,
    WallpaperEngine,
    Network,
    Certificate,
    SecurityControl,
    Coverage
}

public enum ScanCoverage
{
    Complete,
    Partial,
    Skipped
}

public enum ScanMode
{
    Quick,
    Full,
    Custom
}

public enum SuggestedActionKind
{
    None,
    StopProcess,
    RemoveRegistryValue,
    RemoveScheduledTask,
    RemoveDefenderExclusion,
    QuarantineFile,
    QuarantineDirectory,
    AddProgramFirewallBlock,
    BlockKnownDomains,
    RestoreSecurityControls,
    ReviewOnly,
    StopHostProcess,
    DisableService,
    RemoveRelatedDefenderExclusion,
    DisableRelatedFirewallRule,
    RepairSteamConfiguration
}

public sealed partial class Finding
{
    // Ephemeral presentation/preparation projection. Reports cannot supply this authorization hint.
    [JsonIgnore]
    public bool UserSelectedRisk { get; init; }
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    public string RuleId { get; init; } = string.Empty;
    public FindingCategory Category { get; init; }
    public FindingSeverity Severity { get; init; }
    public int Score { get; init; }
    public string Title { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public string Target { get; init; } = string.Empty;
    public string Evidence { get; init; } = string.Empty;
    public string? ReasonCode { get; init; }
    public string? Sha256 { get; init; }
    public string? ContentPath { get; set; }
    public string? TargetSha256 { get; set; }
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
    public string? WorkshopId { get; init; }
    public string? AppId { get; set; }
    public string? SourceKind { get; set; }
    public SteamUiEvidence? SteamUiEvidence { get; init; }
    public bool IsKnownMalware { get; init; }
    public bool CanRemediate { get; init; }
    public FindingHandlingReason HandlingReason { get; init; }
    public string? HandlingDetails { get; init; }
    public List<string> DiagnosticObservationIds { get; init; } = [];
    public List<string> AssociationObservationIds { get; init; } = [];
    public RelatedEvidenceTier? AssociationEvidenceTier { get; set; }
    public IReadOnlyList<SuggestedActionKind> SuggestedActions { get; init; } = [];
    public DateTimeOffset DetectedAtUtc { get; init; } = DateTimeOffset.UtcNow;

    /// <summary>目标文件字节大小（零隐私排障元数据，仅非负值有效）。</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? FileSize { get; init; }

    /// <summary>目标文件最近写入时间（UTC，零隐私排障元数据）。</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? FileLastWriteTimeUtc { get; init; }

    /// <summary>PE 版本资源中的文件版本号（零隐私排障元数据）。</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PeFileVersion { get; init; }

    /// <summary>PE 版本资源中的产品名称（零隐私排障元数据）。</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PeProductName { get; init; }

    /// <summary>PE 版本资源中的公司名称（零隐私排障元数据）。</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PeCompanyName { get; init; }

    /// <summary>数字签名状态枚举名（零隐私排障元数据）。</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? SignatureStatusName { get; init; }

    /// <summary>WinTrust 校验十六进制错误码（例如 0x800B0109，零隐私排障元数据）。</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? WinTrustErrorHex { get; init; }

    /// <summary>steam.cfg 配置项键名列表（仅含键名，绝不包含配置值）。</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<string>? ConfigKeyNames { get; init; }
}

public sealed class ScanMetrics
{
    public long FilesVisited { get; set; }
    public long BytesHashed { get; set; }
    public long QuickPriorityBytesHashed { get; set; }
    public long MediaStructuresChecked { get; set; }
    public long ArchiveEntriesVisited { get; set; }
    public long ArchiveBytesExpanded { get; set; }
    public long ProcessesVisited { get; set; }
    public long PersistenceItemsVisited { get; set; }
    public long WorkshopItemsVisited { get; set; }
}

public sealed partial class ScanReport
{
    public string ProductVersion { get; init; } = ProductInfo.Version;
    public string BuildIdentity { get; init; } = ProductInfo.BuildIdentity;
    public string RuleSetVersion { get; set; } = string.Empty;
    public Guid ScanId { get; init; } = Guid.NewGuid();
    public DateTimeOffset StartedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? CompletedAtUtc { get; set; }
    public string MachineName { get; init; } = Environment.MachineName;
    public string UserName { get; init; } = Environment.UserName;
    public ScanMode Mode { get; init; }
    public ScanCoverage Coverage { get; set; } = ScanCoverage.Complete;
    // Missing fields in old reports stay Unknown; timestamps and prose are not proof.
    public int StatusSchemaVersion { get; set; }
    public ScanExecutionState ExecutionState { get; set; }
    public string? ExecutionReasonCode { get; set; }
    [JsonPropertyName("ExecutionStatus")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? LegacyExecutionStatus { get; set; }
    public List<string> Roots { get; init; } = [];
    public List<string> CoverageNotes { get; init; } = [];
    public List<CoverageNotice> CoverageNotices { get; init; } = [];
    public List<CoverageAggregate> CoverageAggregates { get; init; } = [];
    public List<Finding> Findings { get; init; } = [];
    public List<ScanRootSummary> RootSummaries { get; init; } = [];
    public List<string> CandidateRoots { get; init; } = [];
    public List<string> ContentSources { get; init; } = [];
    public ScanMetrics Metrics { get; init; } = new();
    public ScanOptions? ContentScanSettings { get; set; }
    public WorkerDiagnostics? WorkerDiagnostics { get; set; }
    public TrustProxyDiagnosticReport? TrustProxyDiagnostics { get; set; }
    public RelatedComponentDiagnosticReport? RelatedComponentDiagnostics { get; set; }
    public ContainerScanReport? Containers { get; set; }

    [JsonIgnore]
    public FindingSeverity HighestSeverity => Findings.Where(f => f.Category != FindingCategory.Coverage)
        .Select(f => f.Severity).DefaultIfEmpty(FindingSeverity.Information).Max();

    public int RiskFindingCount => Findings.Count(f => f.Category != FindingCategory.Coverage);
    [JsonIgnore]
    public string ExecutionStatus => Reporting.StatusPresentation.Scan(this);
    public List<string> ScopeNotes { get; init; } = [];
}

public sealed record ScanRootSummary(string Path, ScanCoverage Coverage, int KnownThreats, int ActionableFindings, long FilesVisited);

public sealed class ScanOptions
{
    private bool _useAmsi;
    private int? _maximumArchiveDepth;
    private long? _maximumEntryBytes, _maximumExpandedBytes;
    public ScanMode Mode { get; init; } = ScanMode.Quick;
    public bool IncludeSystem { get; init; } = true;
    public bool IncludeSteam { get; init; } = true;
    public bool IncludeWorkshop { get; init; } = true;
    public bool IncludeRelatedContent { get; init; }
    public bool IncludeDownloadLocations { get; init; }
    public bool IncludeExecutionHistory { get; init; }
    public List<string> RelatedRoots { get; init; } = [];
    public List<string> RelatedSignaturePaths { get; init; } = [];
    public long MaximumRelatedSignatureBytes { get; init; }
    public List<string> WorkshopAppIds { get; init; } = [];
    public long MaximumContentBytes { get; init; } = long.MaxValue;
    public long MaximumQuickFileBytes { get; init; } = 256L * 1024 * 1024;
    public long MaximumQuickPriorityBytes { get; init; } = 128L * 1024 * 1024;
    public long MaximumQuickPriorityFileBytes { get; init; } = 8L * 1024 * 1024;
    public long MaximumStringScanBytes { get; init; } = 32L * 1024 * 1024;
    public long MaximumAmsiBytes { get; init; } = 32L * 1024 * 1024;
    public long MaximumWorkerMemoryBytes { get; init; } = 1024L * 1024 * 1024;
    public int MaximumReportRecords { get; init; } = 20_000;
    public long MaximumReportTextCharacters { get; init; } = 8 * 1024 * 1024;
    public int MaximumStructureDurationSeconds { get; init; } = 15;
    public bool AllowResourceDecisions { get; init; }
    public int MaximumParallelFiles { get; init; } = 1;
    public ScanPerformanceMode PerformanceMode { get; init; } = ScanPerformanceMode.Automatic;
    public ContainerRangeLimits? RangeLimits { get; init; }
    public bool InspectArchives { get; init; } = true;
    public bool UseAmsi { get => _useAmsi; init => _useAmsi = value; }
    public bool HashEveryFile { get; init; }
    public int MaximumArchiveDepth { get => _maximumArchiveDepth ?? (Mode == ScanMode.Quick ? 4 : 12); init => _maximumArchiveDepth = value; }
    public long MaximumEntryBytes { get => _maximumEntryBytes ?? (Mode == ScanMode.Quick ? 256L * 1024 * 1024 : 8L * 1024 * 1024 * 1024); init => _maximumEntryBytes = value; }
    public long MaximumExpandedBytes { get => _maximumExpandedBytes ?? (Mode == ScanMode.Quick ? 2L * 1024 * 1024 * 1024 : 32L * 1024 * 1024 * 1024); init => _maximumExpandedBytes = value; }
    public ContainerResourceLimits? ContainerLimits { get; init; }
    public bool InspectDeepSignatures { get; init; } = true;
    public List<string> SupplementalVolumeDirectories { get; init; } = [];
    public string? RecoveryOutputDirectory { get; init; }
    public int MaximumArchiveEntries { get; init; } = 20_000;
    public double MaximumCompressionRatio { get; init; } = 500;
    public int MaximumFiles { get; init; } = 200_000;
    public List<string> CustomRoots { get; init; } = [];
    public List<string> ExcludedRoots { get; init; } = [];

    internal ScanOptions CopyWithAmsi(bool useAmsi)
    {
        ScanOptions copy = (ScanOptions)MemberwiseClone();
        copy._useAmsi = useAmsi;
        return copy;
    }
}

[method: JsonConstructor]
public sealed record ScanProgress(
    string Stage,
    string CurrentItem,
    long Completed,
    long? Total,
    string Message)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DisplayMessage? StageMessage { get => SteamSentinel.Core.Reporting.MessageText.BoundDescriptor(field, Stage); init => field = value; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DisplayMessage? DetailMessage { get => SteamSentinel.Core.Reporting.MessageText.BoundDescriptor(field, Message); init => field = value; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DisplayMessage? CurrentItemMessage { get => SteamSentinel.Core.Reporting.MessageText.BoundDescriptor(field, CurrentItem); init => field = value; }
    public ScanProgress(Reporting.MessageText stage, string currentItem, long completed, long? total, Reporting.MessageText message)
        : this(stage.OriginalText, currentItem, completed, total, message.OriginalText)
    { StageMessage = stage.Message; DetailMessage = message.Message; }
    public ScanProgress(Reporting.MessageText stage, Reporting.MessageText currentItem, long completed, long? total, Reporting.MessageText message)
        : this(stage, currentItem.OriginalText, completed, total, message) { CurrentItemMessage = currentItem.Message; }
    [JsonIgnore] public string DisplayStage => Reporting.MessageText.Render(StageMessage, Stage);
    [JsonIgnore] public string DisplayDetail => Reporting.MessageText.Render(DetailMessage, Message);
    [JsonIgnore] public string DisplayCurrentItem => Reporting.MessageText.Render(CurrentItemMessage, CurrentItem);
    public void ValidateDisplayMessages() { StageMessage?.Validate(); DetailMessage?.Validate(); CurrentItemMessage?.Validate(); }
}

public sealed record ArchivePasswordRequest(
    string RequestId,
    string ArchivePath,
    string ArchiveSha256,
    string Format,
    int Depth,
    string? WorkshopId,
    string Reason,
    ArchivePasswordReuseScope PreferredReuseScope = ArchivePasswordReuseScope.ArchiveTree,
    ArchivePasswordPromptKind PromptKind = ArchivePasswordPromptKind.Needed)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DisplayMessage? ReasonMessage { get => SteamSentinel.Core.Reporting.MessageText.BoundDescriptor(field, Reason); init => field = value; }
    [JsonIgnore] public Reporting.MessageText ReasonText => new(Reason, ReasonMessage);
}

public sealed record ArchivePasswordResponse(
    string RequestId,
    bool Cancelled,
    string? Password,
    bool ReuseForSession,
    ArchivePasswordReuseScope ReuseScope = ArchivePasswordReuseScope.CurrentOnly,
    IReadOnlyList<string>? Passwords = null,
    bool SkipAllEncrypted = false);

public static class ArchivePasswordInput
{
    public const int MaximumPasswords = 16;
    public const int MaximumPasswordCharacters = 1024;

    /// <summary>
    /// Validates an untrusted provider response and returns its effective password candidates.
    /// A non-empty ordered batch takes precedence over the legacy single-password field.
    /// Password text is never trimmed or included in validation errors.
    /// </summary>
    public static IReadOnlyList<string> ValidateAndGetPasswords(ArchivePasswordResponse response)
    {
        ArgumentNullException.ThrowIfNull(response);
        if (!Enum.IsDefined(response.ReuseScope))
            throw MessageExceptions.Create(MessageText.Create("Backend.Core.ScanModels.ValidateAndGetPasswords.01"), sourceText => new ArgumentException(sourceText, nameof(response)));
        if (response.Password is { Length: > MaximumPasswordCharacters })
            throw MessageExceptions.Create(MessageText.Create("Backend.Core.ScanModels.ValidateAndGetPasswords.02", (MaximumPasswordCharacters)), sourceText => new ArgumentException(sourceText, nameof(response)));

        if (response.Passwords is { } supplied)
        {
            if (supplied.Count > MaximumPasswords)
                throw MessageExceptions.Create(MessageText.Create("Backend.Core.ScanModels.ValidateAndGetPasswords.03", (MaximumPasswords)), sourceText => new ArgumentException(sourceText, nameof(response)));
            List<string> ordered = [];
            HashSet<string> seen = new(StringComparer.Ordinal);
            for (int index = 0; index < supplied.Count; index++)
            {
                string? value = supplied[index];
                if (string.IsNullOrEmpty(value)) continue;
                if (value.Length > MaximumPasswordCharacters)
                    throw MessageExceptions.Create(MessageText.Create("Backend.Core.ScanModels.ValidateAndGetPasswords.04", (MaximumPasswordCharacters)), sourceText => new ArgumentException(sourceText, nameof(response)));
                if (seen.Add(value)) ordered.Add(value);
            }
            if (ordered.Count > 0) return ordered;
        }

        return string.IsNullOrEmpty(response.Password) ? [] : [response.Password];
    }
}

public enum ArchivePasswordReuseScope { CurrentOnly, ArchiveTree, Session }

public enum ArchivePasswordPromptKind { Needed, CachedPasswordFailed, EnteredPasswordFailed, RepeatedPassword }

public interface IArchivePasswordProvider
{
    Task<ArchivePasswordResponse> RequestPasswordAsync(
        ArchivePasswordRequest request,
        CancellationToken cancellationToken);
}

public sealed class NullPasswordProvider : IArchivePasswordProvider
{
    public Task<ArchivePasswordResponse> RequestPasswordAsync(
        ArchivePasswordRequest request,
        CancellationToken cancellationToken) =>
        Task.FromResult(new ArchivePasswordResponse(request.RequestId, true, null, false));
}

public static class ProductInfo
{
    public const string Name = "SteamSentinel Steam 红信安全工具";
    public static string BuildIdentity { get; } = typeof(ProductInfo).Assembly
        .GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
        .OfType<System.Reflection.AssemblyInformationalVersionAttribute>().SingleOrDefault()?.InformationalVersion
        ?? "unknown";
    public static string Version { get; } = BuildIdentity.Split('+')[0];
}
