using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.Core.Remediation;

/// <summary>A read-only observation of an image at an already approved exact path.</summary>
public sealed record SteamAlertImageObservation(int ProcessId, DateTimeOffset? StartedAtUtc,
    string? ImagePath, bool Readable, bool Exited = false, bool IsProtectedSystemProcess = false);

/// <summary>Injection boundary for tests; production never creates or terminates processes here.</summary>
public interface ISteamAlertWatchdogStateSource
{
    IReadOnlyList<PowerShellScriptHostSnapshot> ReadScriptHosts(CancellationToken token);
    IReadOnlyList<PowerShellScriptHostSnapshot> ReadHandoffHosts(CancellationToken token);
    IReadOnlyList<SteamAlertImageObservation> ReadImageInstances(string exactPath, CancellationToken token);
    Task<string?> ReadFileHashAsync(string exactPath, CancellationToken token);
}

/// <summary>
/// Re-enumerates the approved target, not just its old PID. A script can remain in an
/// interpreter after its file has gone; file absence must never imply interpreter absence.
/// This observer reports a replacement instance and never extends termination authority.
/// </summary>
public sealed class SteamAlertWatchdogStateProbe(ISteamAlertWatchdogStateSource? source = null, RuleSet? rules = null)
{
    private readonly ISteamAlertWatchdogStateSource _source = source ?? new WindowsWatchdogStateSource();
    public const int MaximumInstances = 256;

    public static bool IsFamilyTargetAction(RemediationAction action) => IsFamilyTargetAction(action, null);
    public static bool IsFamilyTargetAction(RemediationAction action, RuleSet? rules) => TryTarget(action, rules, out _, out _);

    private static bool TryTarget(RemediationAction action, RuleSet? rules, out string path, out string hash)
    {
        path = hash = string.Empty;
        if (action.ContentEvidenceRuleId == SteamAlertUpdateHandoff.RuleId &&
            (action.Type == RemediationActionType.QuarantineFile || action.Type == RemediationActionType.StopHostProcess &&
                action.ConfigurationKind == SteamAlertUpdateHandoff.ScriptHostKind))
        {
            path = action.Type == RemediationActionType.QuarantineFile ? action.Target : action.RelatedFilePath ?? string.Empty;
            hash = (action.Type == RemediationActionType.QuarantineFile ? action.ExpectedSha256 : action.RelatedFileSha256) ?? string.Empty;
        }
        else if (action.Type == RemediationActionType.StopHostProcess &&
            action.ConfigurationKind == SteamAlertWatchdog.ScriptHostKind &&
            SteamAlertInstallation.IsScriptHash(action.RelatedFileSha256, rules))
        {
            path = action.RelatedFilePath ?? string.Empty;
            hash = action.RelatedFileSha256!;
        }
        else if (action.Type is RemediationActionType.StopProcess or RemediationActionType.QuarantineFile &&
                 SteamAlertInstallation.IsFamilyHash(action.ExpectedSha256, rules))
        {
            path = action.Target;
            hash = action.ExpectedSha256!;
        }
        else if (IsEmbeddedImageQuarantine(action))
        {
            // 重编译内嵌核心 .exe 宿主按精确镜像路径与哈希观察复活实例；.exe.bak/.exe.old 不会作为镜像执行，不建立观察目标。
            path = action.Target;
            hash = action.ExpectedSha256 ?? string.Empty;
        }
        return FileScopeSafety.IsLocalFilePath(path) && Validation.IsHexSha256(hash);
    }

    /// <summary>判定动作是否为请求内嵌核心证据的 .exe 宿主隔离（仅建立只读观察目标，绝不扩展终止权限）。</summary>
    private static bool IsEmbeddedImageQuarantine(RemediationAction action) =>
        action.Type == RemediationActionType.QuarantineFile && action.ContentEvidenceRuleId == SteamAlertEmbeddedEvidence.RuleId &&
        action.Target.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);

    public Task<RemediationVerificationObservation> ObserveAsync(RemediationAction action,
        CancellationToken token = default) => ObserveUnexpectedInstancesAsync(action, [], token);

    /// <summary>
    /// An action-boundary check may allow only exact instances already approved for a later
    /// Stop. A new PID, creation time or command line is never absorbed into that authority.
    /// File existence is intentionally separate, so this can run before a quarantine.
    /// </summary>
    public async Task<RemediationVerificationObservation> ObserveUnexpectedInstancesAsync(RemediationAction action,
        IReadOnlyCollection<RemediationAction> pendingStops, CancellationToken token = default)
    {
        if (pendingStops.Count > 64) return State(RemediationVerificationStatus.Unknown, "Watchdog.ReadLimit");
        if (!TryTarget(action, rules, out string path, out string expectedHash))
            return State(RemediationVerificationStatus.Unknown, "Watchdog.InvalidBinding");
        token.ThrowIfCancellationRequested();
        try
        {
            return action.ContentEvidenceRuleId == SteamAlertUpdateHandoff.RuleId || SteamAlertInstallation.IsScriptHash(expectedHash, rules)
                ? await ObserveScriptAsync(action, path, expectedHash, token,
                    action.ContentEvidenceRuleId == SteamAlertUpdateHandoff.RuleId, pendingStops).ConfigureAwait(false)
                : await ObserveImageAsync(action, path, expectedHash, token, pendingStops).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return new()
            {
                Status = RemediationVerificationStatus.Unknown,
                MessageText = MessageText.Create("Watchdog.ReadIncomplete", MessageExceptions.Describe(ex)).Limit(512)
            };
        }
    }

    private async Task<RemediationVerificationObservation> ObserveScriptAsync(RemediationAction action,
        string path, string expectedHash, CancellationToken token, bool handoff,
        IReadOnlyCollection<RemediationAction> pendingStops)
    {
        IReadOnlyList<PowerShellScriptHostSnapshot> snapshots = handoff ? _source.ReadHandoffHosts(token) : _source.ReadScriptHosts(token);
        if (snapshots.Count > MaximumInstances)
            return State(RemediationVerificationStatus.Unknown, "Watchdog.ReadLimit");
        bool incomplete = false;
        List<PowerShellScriptHostSnapshot> matching = [];
        foreach (PowerShellScriptHostSnapshot snapshot in snapshots)
        {
            token.ThrowIfCancellationRequested();
            if (snapshot.Status == ScriptHostReadStatus.Exited) continue;
            if (!snapshot.IsReadable)
            {
                // 忽略已确认的受保护系统账户或内核保护进程，避免无关 SYSTEM/PPL 进程触发误不完整
                if (!snapshot.IsProtectedSystemProcess) incomplete = true;
                continue;
            }
            if (!(handoff ? SteamAlertUpdateHandoff.IsTrustedImagePath(snapshot.ImagePath)
                    : PowerShellScriptHost.IsTrustedImagePath(snapshot.ImagePath))) continue;
            string? scriptPath;
            bool parsed;
            if (handoff) parsed = SteamAlertUpdateHandoff.TryParseCommandLine(snapshot.CommandLine, out scriptPath);
            else
            {
                parsed = PowerShellScriptHost.TryParse(snapshot.CommandLine, out PowerShellScriptInvocation? invocation);
                scriptPath = invocation?.ScriptPath;
            }
            if (!parsed)
            {
                // Malformed/unsupported syntax is never authorization. If it names our exact
                // script, preserve uncertainty instead of reporting a falsely clean chain.
                if (snapshot.CommandLine?.Contains(path, StringComparison.OrdinalIgnoreCase) == true)
                    incomplete = true;
                continue;
            }
            if (SamePath(scriptPath, path)) matching.Add(snapshot);
        }
        matching.RemoveAll(snapshot => pendingStops.Any(pending => pending.Type == RemediationActionType.StopHostProcess &&
            pending.ConfigurationKind == (handoff ? SteamAlertUpdateHandoff.ScriptHostKind : SteamAlertWatchdog.ScriptHostKind) &&
            (!handoff || pending.ContentEvidenceRuleId == SteamAlertUpdateHandoff.RuleId) &&
            SamePath(pending.RelatedFilePath, path) && string.Equals(pending.RelatedFileSha256, expectedHash, StringComparison.OrdinalIgnoreCase) &&
            pending.ProcessId == snapshot.ProcessId && pending.ProcessStartedAtUtc == snapshot.StartedAtUtc &&
            SamePath(pending.Target, snapshot.ImagePath!) &&
            string.Equals(pending.ConfigurationSnapshot, snapshot.CommandLine, StringComparison.Ordinal)));
        if (matching.Count > 0)
        {
            string? currentHash = await _source.ReadFileHashAsync(path, token).ConfigureAwait(false);
            // A missing script may already be loaded. A changed script cannot prove what a
            // still running interpreter loaded, and must remain unresolved.
            if (currentHash is not null && !currentHash.Equals(expectedHash, StringComparison.OrdinalIgnoreCase))
                return State(RemediationVerificationStatus.Unknown, "Watchdog.ScriptChanged");
            bool replacement = action.ProcessId is null || matching.Any(item =>
                item.ProcessId != action.ProcessId || item.StartedAtUtc != action.ProcessStartedAtUtc);
            return State(replacement ? RemediationVerificationStatus.Reappeared : RemediationVerificationStatus.ResidualDetected,
                "Watchdog.ScriptStillRunning", string.Join(", ", matching.Select(item => item.ProcessId).Distinct()));
        }
        return incomplete ? State(RemediationVerificationStatus.Unknown, "Watchdog.ReadIncomplete", string.Empty)
            : State(RemediationVerificationStatus.NoResidual, "Watchdog.NoBoundInstance");
    }

    private async Task<RemediationVerificationObservation> ObserveImageAsync(RemediationAction action,
        string path, string expectedHash, CancellationToken token, IReadOnlyCollection<RemediationAction> pendingStops)
    {
        IReadOnlyList<SteamAlertImageObservation> snapshots = _source.ReadImageInstances(path, token);
        if (snapshots.Count > MaximumInstances)
            return State(RemediationVerificationStatus.Unknown, "Watchdog.ReadLimit");
        bool incomplete = snapshots.Any(item => !item.Exited && !item.Readable && !item.IsProtectedSystemProcess);
        // 待执行 StopProcess 仅按类型、精确镜像路径、哈希、PID 与启动时间豁免原实例；内嵌宿主的 StopProcess 不携带 ContentEvidenceRuleId，亦不以此为前提。
        SteamAlertImageObservation[] matching = snapshots.Where(item => !item.Exited && item.Readable &&
            SamePath(item.ImagePath, path) && !pendingStops.Any(pending => pending.Type == RemediationActionType.StopProcess &&
                SamePath(pending.Target, path) && string.Equals(pending.ExpectedSha256, expectedHash, StringComparison.OrdinalIgnoreCase) &&
                pending.ProcessId == item.ProcessId && pending.ProcessStartedAtUtc == item.StartedAtUtc)).ToArray();
        if (matching.Length > 0)
        {
            string? currentHash = await _source.ReadFileHashAsync(path, token).ConfigureAwait(false);
            if (currentHash is not null && !currentHash.Equals(expectedHash, StringComparison.OrdinalIgnoreCase))
                return State(RemediationVerificationStatus.Unknown, "Watchdog.ImageChanged");
            bool replacement = action.ProcessId is null || matching.Any(item =>
                item.ProcessId != action.ProcessId || item.StartedAtUtc != action.ProcessStartedAtUtc);
            return State(replacement ? RemediationVerificationStatus.Reappeared : RemediationVerificationStatus.ResidualDetected,
                "Watchdog.ImageStillRunning", string.Join(", ", matching.Select(item => item.ProcessId).Distinct()));
        }
        return incomplete ? State(RemediationVerificationStatus.Unknown, "Watchdog.ReadIncomplete", string.Empty)
            : State(RemediationVerificationStatus.NoResidual, "Watchdog.NoBoundInstance");
    }

    private static bool SamePath(string? first, string second)
    {
        try { return first is not null && Path.GetFullPath(first).Equals(Path.GetFullPath(second), StringComparison.OrdinalIgnoreCase); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return false; }
    }

    private static RemediationVerificationObservation State(RemediationVerificationStatus status, string key,
        params object?[] arguments) => new() { Status = status, MessageText = MessageText.Create(key, arguments) };

    internal sealed class WindowsWatchdogStateSource : ISteamAlertWatchdogStateSource
    {
        public IReadOnlyList<PowerShellScriptHostSnapshot> ReadScriptHosts(CancellationToken token) =>
            PowerShellScriptHost.ReadAll(token);

        public IReadOnlyList<PowerShellScriptHostSnapshot> ReadHandoffHosts(CancellationToken token) =>
            PowerShellScriptHost.ReadAllByNames(["cmd"], token);

        public IReadOnlyList<SteamAlertImageObservation> ReadImageInstances(string exactPath, CancellationToken token)
        {
            List<SteamAlertImageObservation> observations = [];
            Process[] processes = Process.GetProcessesByName(Path.GetFileNameWithoutExtension(exactPath));
            try
            {
                foreach (Process process in processes.Take(MaximumInstances + 1))
                {
                    token.ThrowIfCancellationRequested();
                    try
                    {
                        int pid = process.Id;
                        if (PowerShellScriptHost.TryReadProcessImage(pid, out string? image, out DateTimeOffset started, out bool exited, out bool protectedSystem))
                        {
                            observations.Add(new(pid, started, image, true, false, protectedSystem));
                        }
                        else if (exited)
                        {
                            observations.Add(new(pid, null, null, false, Exited: true, IsProtectedSystemProcess: protectedSystem));
                        }
                        else
                        {
                            observations.Add(new(pid, null, null, false, Exited: false, IsProtectedSystemProcess: protectedSystem));
                        }
                    }
                    catch (ArgumentException) { }
                    catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or UnauthorizedAccessException)
                    { observations.Add(new(process.Id, null, null, false)); }
                }
                return observations;
            }
            finally { foreach (Process process in processes) process.Dispose(); }
        }

        public async Task<string?> ReadFileHashAsync(string exactPath, CancellationToken token)
        {
            try
            {
                await using FileStream stream = new(exactPath, FileMode.Open, FileAccess.Read, FileShare.Read,
                    64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
                FileScopeSafety.ValidateHandlePath(stream.SafeFileHandle, exactPath);
                if (stream.Length > 64 * 1024 * 1024) throw new IOException("Bound image size limit.");
                string hash = Convert.ToHexString(await SHA256.HashDataAsync(stream, token).ConfigureAwait(false));
                FileScopeSafety.ValidateHandlePath(stream.SafeFileHandle, exactPath);
                return hash;
            }
            catch (FileNotFoundException) { return null; }
            catch (DirectoryNotFoundException) { return null; }
        }
    }
}
