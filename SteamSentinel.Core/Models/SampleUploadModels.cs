namespace SteamSentinel.Core.Models;

public enum SampleCandidateSkipReason
{
    None = 0,
    UnsupportedReason = 1,
    UnsafePath = 2,
    EmptyOrMissing = 3,
    TooLarge = 4,
    HashChanged = 5,
    Unreadable = 6,
    TotalBudgetExceeded = 7,
    ReparsePointRejected = 8,
    NotDiskFile = 9
}

/// <summary>仅供本地选择和复核，禁止将含有原始路径的候选项写入清单。</summary>
public sealed record ClosureSampleCandidate(
    string LocalPath,
    string MaskedPath,
    string SanitizedFileName,
    long FileSizeBytes,
    string? ExpectedSha256,
    string ClosureErrorCode);

public sealed record SkippedSampleItem(string MaskedPath, SampleCandidateSkipReason Reason);

public sealed record CollectedSampleEntry(
    string EntryName,
    string Sha256,
    long SizeBytes,
    string MaskedPath,
    string SanitizedFileName,
    string ClosureReason,
    string ClosureErrorCode,
    string? ManagedCodeFingerprint);

public sealed record SamplePackageManifest(
    int SchemaVersion,
    string TicketCode,
    string AppVersion,
    DateTimeOffset CreatedAtUtc,
    IReadOnlyList<CollectedSampleEntry> Samples);

public sealed record SampleCollectionResult(
    byte[] EnvelopeBytes,
    SamplePackageManifest Manifest,
    IReadOnlyList<SkippedSampleItem> SkippedItems,
    int TotalRawBytes);
