namespace SteamSentinel.Core.Models;

public enum ClosureBlockReason
{
    UnknownPayload = 0,
    AccessDenied = 1,
    FileChanged = 2,
    ReparsePointRejected = 3,
    LiveProcessUnreadable = 4,
    Other = 5
}

public sealed record ClosureBlockerFingerprint(
    bool IsManagedPe,
    int ManifestResourceCount,
    IReadOnlyList<string> PInvokeHits,
    bool LoadsSiblingAssembly,
    IReadOnlyList<string> FamilyTokenIds,
    string ReadStatus,
    string SizeBucket);

public sealed record ClosureBlockerItem(
    string DisplayPath,
    string LocalPath,
    string FileName,
    ClosureBlockReason Reason,
    string ErrorCode,
    bool IsRunning,
    bool HasAutostartReference,
    bool IsSigned,
    long FileSizeBytes,
    string? Sha256,
    ClosureBlockerFingerprint Fingerprint);

public sealed record ClosurePreflightSnapshot(
    bool IsBlocked,
    string? SummaryErrorCode,
    IReadOnlyList<ClosureBlockerItem> Blockers,
    IReadOnlyList<string> PlaceholderNotes,
    IReadOnlyList<string> IncompleteChecks,
    DateTimeOffset CheckedAtUtc);

public sealed class ClosureBlockedException : InvalidOperationException
{
    public ClosurePreflightSnapshot Snapshot { get; }
    public string DiagnosticCode { get; }
    public ClosureBlockedException(string message, string diagnosticCode, ClosurePreflightSnapshot snapshot, Exception? innerException = null)
        : base(message, innerException)
    {
        DiagnosticCode = diagnosticCode;
        Snapshot = snapshot;
    }
}
