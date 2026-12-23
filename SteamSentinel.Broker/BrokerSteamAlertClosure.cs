using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using Microsoft.Win32;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Rules;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.Broker;

internal sealed partial class BrokerEngine
{
    private const int MaximumClosureFiles = 128;
    private const int MaximumClosureScripts = 32;
    private const int MaximumClosureHandoffs = 16;
    private const long MaximumClosureBytes = 64L * 1024 * 1024;

    // 执行任何动作或预览前的只读闭包校验：不得只清理旧载荷而遗漏新部署的更新脚本或运行中的宿主。
    internal void RequireSteamAlertClosure(RemediationPlan plan, bool duringExecution = false) =>
        RequireSteamAlertClosureCore(plan, duringExecution, testEnvironment: null);

    /// <summary>仅供内部测试注入隔离目录、宿主机快照与内嵌证据规则集；生产路径始终传入 null。</summary>
    internal void ValidateSteamAlertClosureForTesting(RemediationPlan plan, SteamAlertClosureTestEnvironment environment, bool duringExecution = false)
    {
        ArgumentNullException.ThrowIfNull(environment);
        RequireSteamAlertClosureCore(plan, duringExecution, environment);
    }

    private void RequireSteamAlertClosureCore(RemediationPlan plan, bool duringExecution, SteamAlertClosureTestEnvironment? testEnvironment)
    {
        RuleSet familyRules = testEnvironment?.FamilyRules ?? _rules;
        IReadOnlyDictionary<string, string>? folderOverrides = testEnvironment?.DeclarativeFolderOverrides;
        RemediationAction[] family = plan.Actions.Where(action => RemediationDependencies.IsSteamAlertChainAction(action, familyRules)).ToArray();
        if (family.Length == 0) return;
        HashSet<Guid> completed = [];
        if (duringExecution)
        {
            if (_result is null || _result.PlanId != plan.PlanId ||
                _result.PlanIdentitySha256 != RemediationPlanIdentity.Fingerprint(plan)) throw WatchdogClosureFailure("closure.plan_identity_mismatch");
            completed.UnionWith(_result.Actions.Where(result => result.Success && result.ExecutionStatus == RemediationExecutionStatus.Succeeded)
                .Select(result => result.ActionId));
        }
        string resident = testEnvironment?.ResidentDirectory ?? SteamAlertInstallation.ResidentDirectory;
        string updater = testEnvironment?.UpdaterDirectory ?? SteamAlertInstallation.UpdaterDirectory;
        string? deskMate = testEnvironment is null ? SteamAlertInstallation.DeskMateDirectory : testEnvironment.DeskMateDirectory;
        string? caches = testEnvironment is null ? SteamAlertInstallation.CachesDirectory : testEnvironment.CachesDirectory;
        SteamAlertClosurePreflight.Collector collector = new(new ScanReport(), familyRules,
            testEnvironment is null ? null : new ClosurePreflightEnvironment
            {
                System32Directory = testEnvironment.System32Directory,
                EmbeddedEvidenceRules = testEnvironment.EmbeddedEvidenceRules,
                ProcessOverrides = testEnvironment.ProcessOverrides,
                SkipLiveProcessProbe = testEnvironment.SkipLiveProcessProbe,
                RunEntries = testEnvironment.RunEntries?.Select(e => (e.Hive, e.View, e.Key, e.Name, e.Command)).ToArray(),
                ScheduledTasksAccessDenied = testEnvironment.ScheduledTasksAccessDenied
            });
        Func<string, string?>? hashOverride = testEnvironment?.FileHashOverride;
        Dictionary<string, string> claims = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> embeddedPayloadPaths = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> embeddedClaims = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> embeddedSeedPaths = new(StringComparer.OrdinalIgnoreCase);
        foreach (RemediationAction action in family)
        {
            // Inspect both bindings. A caller's UserSelectedRisk or unrelated RelatedFile
            // field must not hide a compiled family hash on the actual file target.
            if (SteamAlertInstallation.IsFamilyHash(action.ExpectedSha256, familyRules) && FileScopeSafety.IsLocalFilePath(action.Target))
                AddClaim(action.Target, action.ExpectedSha256!);
            if (SteamAlertInstallation.IsFamilyHash(action.RelatedFileSha256, familyRules))
                AddClaim(action.RelatedFilePath ?? string.Empty, action.RelatedFileSha256!);
            if (action.ContentEvidenceRuleId == SteamAlertEmbeddedEvidence.RuleId &&
                action.Type == RemediationActionType.QuarantineFile &&
                Validation.IsHexSha256(action.ExpectedSha256) &&
                FileScopeSafety.IsLocalFilePath(action.Target))
            {
                AddClaim(action.Target, action.ExpectedSha256!);
                embeddedClaims.Add(Path.GetFullPath(action.Target));
            }
        }
        Dictionary<string, string> identities = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, string> scopeSeeds = new(StringComparer.OrdinalIgnoreCase);
        long bytes = 0;
        foreach ((string path, string expected) in claims)
        {
            bool embedded = embeddedClaims.Contains(path) && !SteamAlertInstallation.IsFamilyHash(expected, familyRules);
            bool quarantined = WasQuarantined(path, expected);
            string? hash = collector.Inspect(path, ref bytes, expected, required: !quarantined,
                requireEmbedded: embedded, hashOverride: hashOverride);
            // 若本批已确认隔离删除该路径，而执行期复检发现磁盘上同路径重新存在（即便哈希相同），说明发生复活/重现，必须阻断。
            if (quarantined && hash is not null)
            {
                collector.Block(path, ClosureBlockReason.FileChanged, "closure.file_changed");
                continue;
            }
            // Keep a completed quarantine as a historical installation seed. A rejected claim
            // can only widen read-only diagnostics: the entire plan stops before coverage.
            scopeSeeds[path] = expected;
            if (embedded) embeddedSeedPaths.Add(path);
            if (hash is null) continue;
            identities[path] = hash;
            if (embedded) embeddedPayloadPaths.Add(path);
        }
        SteamAlertClosureScope scope = BuildSteamAlertClosureScope(scopeSeeds, _steamLayout, resident, updater,
            directory => collector.Enumerate(directory, "*.ps1", MaximumClosureScripts),
            deskMate, caches, embeddedSeedPaths, familyRules, folderOverrides,
            directory => collector.Enumerate(directory, "*", MaximumClosureFiles), collector);
        foreach (string path in scope.CandidateFiles)
        {
            // 若首轮因“本批已隔离允许缺失”未写入 identities，仅在复核发现磁盘文件确实重新出现（或链接/拒访）时阻断，
            // 确证 FileNotFound/DirectoryNotFound 的已隔离历史路径正常放行，避免多动作执行期误断。
            if (claims.ContainsKey(path))
            {
                if (!identities.ContainsKey(path))
                {
                    if (!collector.SafePath(path)) continue;
                    try
                    {
                        _ = File.GetAttributes(path);
                        collector.Block(path, ClosureBlockReason.FileChanged, "closure.file_changed");
                    }
                    catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or Win32Exception or ArgumentException or InvalidOperationException or NotSupportedException or InvalidDataException) { collector.RecordFailure(path, ex); }
                }
                continue;
            }
            string? hash = collector.Inspect(path, ref bytes, hashOverride: hashOverride);
            if (hash is null) continue;
            identities[path] = hash;
            if (!SteamAlertInstallation.IsFamilyHash(hash, familyRules)) embeddedPayloadPaths.Add(path);
        }
        if (scope.Installed)
            CollectResurrectionCacheClosureCore(scope.CachesDirectory, identities, ref bytes, embeddedPayloadPaths,
                hashOverride, familyRules, collector, claims);
        bool inspectRuntime = scope.Installed || family.Any(action => action.Type is RemediationActionType.StopProcess or RemediationActionType.StopHostProcess);
        IReadOnlyList<PowerShellScriptHostSnapshot> hosts = inspectRuntime &&
            identities.Values.Concat(scopeSeeds.Values).Any(hash => SteamAlertInstallation.IsScriptHash(hash, familyRules))
            ? (testEnvironment is not null ? testEnvironment.ScriptHosts ?? [] : PowerShellScriptHost.ReadAll()) : [];
        Dictionary<string, string> handoffClaims = new(StringComparer.OrdinalIgnoreCase);
        foreach (RemediationAction action in family.Where(action => action.ContentEvidenceRuleId == SteamAlertUpdateHandoff.RuleId ||
            action.ConfigurationKind == SteamAlertUpdateHandoff.ScriptHostKind))
        {
            string path = action.Type == RemediationActionType.StopHostProcess ? action.RelatedFilePath ?? string.Empty : action.Target;
            string? hash = action.Type == RemediationActionType.StopHostProcess ? action.RelatedFileSha256 : action.ExpectedSha256;
            if (!FileScopeSafety.IsLocalFilePath(path) || !Validation.IsHexSha256(hash)) throw WatchdogClosureFailure("closure.handoff_invalid");
            path = Path.GetFullPath(path);
            if (handoffClaims.TryGetValue(path, out string? previous) && !previous.Equals(hash, StringComparison.OrdinalIgnoreCase)) throw WatchdogClosureFailure("closure.handoff_invalid");
            handoffClaims[path] = hash!;
        }
        IReadOnlyList<PowerShellScriptHostSnapshot> cmdHosts = inspectRuntime || handoffClaims.Count > 0
            ? (testEnvironment is not null ? testEnvironment.CmdHosts ?? [] : PowerShellScriptHost.ReadAllByNames(["cmd"])) : [];
        HashSet<string> handoffCandidates = handoffClaims.Keys.ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (inspectRuntime && testEnvironment is null) handoffCandidates.UnionWith(collector.Enumerate(Path.GetTempPath(), "sa_update_*.cmd", MaximumClosureHandoffs));
        foreach (PowerShellScriptHostSnapshot host in cmdHosts)
            if (host.IsReadable && SteamAlertUpdateHandoff.IsTrustedImagePath(host.ImagePath) &&
                SteamAlertUpdateHandoff.TryParseCommandLine(host.CommandLine, out string? script) &&
                (inspectRuntime || handoffClaims.ContainsKey(script))) handoffCandidates.Add(script);
        if (handoffCandidates.Count > MaximumClosureHandoffs) throw WatchdogClosureFailure("closure.script_limit_or_path");
        List<SteamAlertUpdateHandoffProof> handoffs = [];
        foreach (string script in handoffCandidates)
        {
            ClosureFileRead? current = ReadHandoffScript(script, ref bytes, collector);
            bool selected = handoffClaims.TryGetValue(script, out string? expected);
            if (current is null)
            {
                if (selected && !WasQuarantined(script, expected!) || cmdHosts.Any(host => host.IsReadable && SteamAlertUpdateHandoff.TryParseCommandLine(host.CommandLine, out string? path) &&
                    PathsEquivalent(path, script))) collector.Block(script, ClosureBlockReason.FileChanged, "closure.handoff_invalid");
                continue;
            }
            if (selected && !current.Hash.Equals(expected, StringComparison.OrdinalIgnoreCase))
            {
                collector.Block(script, ClosureBlockReason.FileChanged, "closure.claim_hash_mismatch");
                continue;
            }
            if (!SteamAlertUpdateHandoff.TryParse(current.Content, script, out SteamAlertUpdateHandoffDescriptor? descriptor))
            {
                if (selected || ReferencesClosurePaths(current.Content, identities.Keys.Concat(scopeSeeds.Keys)))
                    collector.Block(script, ClosureBlockReason.FileChanged, "closure.handoff_invalid");
                continue; // A readable, unrelated temporary CMD is not evidence of this installation.
            }
            if (!IsSteamAlertHandoffInScope(descriptor, scopeSeeds, scope, _steamLayout, embeddedSeedPaths))
            {
                if (selected) collector.Block(script, ClosureBlockReason.FileChanged, "closure.handoff_invalid");
                continue;
            }
            long repeatedBytes = current.Length;
            foreach (string payload in new[] { descriptor.TargetExe, descriptor.StagedExe, descriptor.BackupExe })
            {
                // Read every present restore source, including unknown or unreadable .bak/.new
                // files; VerifyAsync's positive proof alone cannot certify absent restore gaps.
                long before = bytes;
                string? hash = collector.Inspect(payload, ref bytes, identities.GetValueOrDefault(payload));
                repeatedBytes += bytes - before;
                if (hash is null) continue;
                if (SteamAlertInstallation.RoleForHash(hash, familyRules) != SteamAlertWatchdog.PayloadRole)
                    collector.Block(payload, ClosureBlockReason.UnknownPayload, "closure.resident_unknown_payload");
                else identities[payload] = hash;
            }
            if (collector.IsBlocked) continue;
            bytes += repeatedBytes; // VerifyAsync independently rereads the script and payload bytes.
            if (bytes > MaximumClosureBytes)
            {
                collector.Block(script, ClosureBlockReason.Other, "closure.script_limit_or_path");
                continue;
            }
            SteamAlertUpdateHandoffProof? proof = SteamAlertUpdateHandoff.VerifyAsync(script, current.Hash, rules: familyRules).GetAwaiter().GetResult();
            if (proof is null || proof.Descriptor != descriptor || proof.Payloads.Any(payload =>
                !identities.TryGetValue(payload.Path, out string? observed) || !observed.Equals(payload.Sha256, StringComparison.OrdinalIgnoreCase)))
            {
                collector.Block(script, ClosureBlockReason.FileChanged, "closure.handoff_invalid");
                continue;
            }
            handoffs.Add(proof);
        }
        ThrowIfBlocked(collector);
        RequireSteamAlertCoverage(plan, identities, hosts, completed, scopeSeeds, embeddedPayloadPaths, familyRules);
        RequireSteamAlertHandoffCoverage(plan, handoffs, cmdHosts, completed, handoffClaims.Keys.ToArray(), familyRules);

        string windowsRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        bool CanEnforceEmbedded(string path, string hash) =>
            SteamAlertInstallation.IsEmbeddedBoundTargetPath(path) &&
            !IsWithin(path, windowsRoot) &&
            (testEnvironment is not null || IsAllowedFileTarget(path, hash));
        bool hasBoundEmbeddedSeed = embeddedSeedPaths.Any(path =>
            CanEnforceEmbedded(path, scopeSeeds.GetValueOrDefault(path, string.Empty)));
        bool checkEmbeddedRuntimeOnly = !inspectRuntime && handoffs.Count == 0 && hasBoundEmbeddedSeed;
        if (!inspectRuntime && handoffs.Count == 0 && !checkEmbeddedRuntimeOnly) return; // Quarantining offline samples does not inspect unrelated live installations.
        Dictionary<string, string> established = new(scopeSeeds, StringComparer.OrdinalIgnoreCase);
        foreach ((string path, string hash) in identities) established[path] = hash;
        HashSet<string> allEmbeddedPaths = new(embeddedPayloadPaths, StringComparer.OrdinalIgnoreCase);
        allEmbeddedPaths.UnionWith(embeddedSeedPaths);
        // 仅含非固定目录内嵌宿主时，仅对内嵌宿主自身做活进程与 HKCU\Run 闭合检查，不扩大到脚本宿主或固定目录枚举。
        IReadOnlyDictionary<string, string> runtimeTargets = checkEmbeddedRuntimeOnly
            ? established
                .Where(pair => !SteamAlertInstallation.IsFamilyHash(pair.Value, familyRules) &&
                    IsEmbeddedPath(pair.Key, allEmbeddedPaths) &&
                    CanEnforceEmbedded(pair.Key, pair.Value))
                .ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.OrdinalIgnoreCase)
            : established;
        if (testEnvironment?.SkipLiveProcessProbe != true)
        {
            foreach ((string path, string hash) in runtimeTargets.Where(pair =>
                SteamAlertInstallation.RoleForHash(pair.Value, familyRules) == SteamAlertWatchdog.PayloadRole ||
                IsEmbeddedPath(pair.Key, allEmbeddedPaths) && CanEnforceEmbedded(pair.Key, pair.Value)))
            {
                // Same path, even if the image has since been replaced, requires a new preview.
                // Process names only bound enumeration; path/start time supply the identity.
                Process[] processes = Process.GetProcessesByName(Path.GetFileNameWithoutExtension(path));
                try
                {
                    foreach (Process process in processes)
                    {
                        int pid;
                        try { pid = process.Id; }
                        catch (InvalidOperationException) { continue; }
                        if (!PowerShellScriptHost.TryReadProcessImage(pid, out string? imagePath, out DateTimeOffset started, out bool exited, out bool isProtectedSystemProcess))
                        {
                            if (exited || isProtectedSystemProcess) continue;
                            collector.Block(path, ClosureBlockReason.LiveProcessUnreadable, "closure.live_process_unreadable");
                            continue;
                        }
                        if (!PathsEquivalent(imagePath ?? string.Empty, path)) continue;
                        if (!plan.Actions.Any(action => action.Type == RemediationActionType.StopProcess && !completed.Contains(action.ActionId) &&
                            action.ProcessId == pid && action.ProcessStartedAtUtc == started &&
                            PathsEquivalent(action.Target, path) && string.Equals(action.ExpectedSha256, hash, StringComparison.OrdinalIgnoreCase)))
                            collector.Block(path, ClosureBlockReason.Other, "closure.live_process_uncovered", running: true);
                    }
                }
                finally { foreach (Process process in processes) process.Dispose(); }
            }
        }
        ThrowIfBlocked(collector);
        RequireSteamAlertRunCoverage(plan, runtimeTargets, completed, testEnvironment is null ? null : testEnvironment.RunEntries ?? [],
            familyRules, allEmbeddedPaths, CanEnforceEmbedded);

        void AddClaim(string path, string hash)
        {
            if (!FileScopeSafety.IsLocalFilePath(path)) throw WatchdogClosureFailure("closure.claim_invalid");
            path = Path.GetFullPath(path);
            if (claims.TryGetValue(path, out string? previous) && !previous.Equals(hash, StringComparison.OrdinalIgnoreCase)) throw WatchdogClosureFailure("closure.claim_invalid");
            claims[path] = hash;
            if (claims.Count > 64) throw WatchdogClosureFailure("closure.claim_invalid");
        }

        bool WasQuarantined(string path, string hash) => plan.Actions.Any(action => completed.Contains(action.ActionId) &&
            action.Type == RemediationActionType.QuarantineFile && PathsEquivalent(action.Target, path) &&
            string.Equals(action.ExpectedSha256, hash, StringComparison.OrdinalIgnoreCase));
    }

    internal static SteamAlertClosureScope BuildSteamAlertClosureScope(IReadOnlyDictionary<string, string> seeds,
        SteamLayout layout, string resident, string updater, Func<string, IReadOnlyList<string>> enumerateScripts,
        string? deskMate = null, string? caches = null, IReadOnlySet<string>? embeddedPaths = null) =>
        BuildSteamAlertClosureScope(seeds, layout, resident, updater, enumerateScripts, deskMate, caches, embeddedPaths,
            familyRules: null, folderOverrides: null, enumerateResidentFiles: null);

    /// <summary>构建包含内置与 Schema v2 声明式家族路径边界的 Broker 闭合范围。</summary>
    internal static SteamAlertClosureScope BuildSteamAlertClosureScope(IReadOnlyDictionary<string, string> seeds,
        SteamLayout layout, string resident, string updater, Func<string, IReadOnlyList<string>> enumerateScripts,
        string? deskMate, string? caches, IReadOnlySet<string>? embeddedPaths,
        RuleSet? familyRules, IReadOnlyDictionary<string, string>? folderOverrides = null,
        Func<string, IReadOnlyList<string>>? enumerateResidentFiles = null,
        SteamAlertClosurePreflight.Collector? collector = null)
    {
        bool installed = seeds.Any(pair => ContentDiscovery.IsLocalSafePath(pair.Key) &&
            (SteamAlertInstallation.RoleForHash(pair.Value, familyRules) is { } role &&
             SteamAlertInstallation.IsInstalled(role, pair.Key, layout, resident, updater, deskMate, caches, familyRules, folderOverrides) ||
             IsEmbeddedPath(pair.Key, embeddedPaths) &&
             SteamAlertInstallation.IsInstalled(SteamAlertEmbeddedEvidence.RuleId, pair.Key, layout, resident, updater, deskMate, caches, familyRules, folderOverrides)));
        HashSet<string> candidates = seeds.Keys.Select(Path.GetFullPath).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (installed)
        {
            SteamAlertClosurePreflight.Collector reader = collector ?? new(new ScanReport(), familyRules ?? new RuleSet());
            candidates.UnionWith(reader.InstalledPaths(layout, resident, updater, deskMate, folderOverrides,
                enumerateScripts, enumerateResidentFiles));
            if (candidates.Count > MaximumClosureFiles)
                reader.Block(resident, ClosureBlockReason.Other, "closure.script_limit_or_path");
            if (collector is null) ThrowIfBlocked(reader);
        }
        return new(installed, resident, updater, candidates.ToArray(), deskMate, caches, familyRules, folderOverrides);
    }

    internal static void AddSteamAlertClosureIdentity(IDictionary<string, string> identities, string path, string? hash,
        RuleSet? familyRules = null)
    {
        if (hash is null) return; // Only a positively established missing file reaches this branch.
        if (!SteamAlertInstallation.IsFamilyHash(hash, familyRules) || !FileScopeSafety.IsLocalFilePath(path)) throw WatchdogClosureFailure("closure.resident_unknown_payload");
        path = Path.GetFullPath(path);
        if (identities.TryGetValue(path, out string? previous) && !previous.Equals(hash, StringComparison.OrdinalIgnoreCase)) throw WatchdogClosureFailure("closure.claim_hash_mismatch");
        identities[path] = hash;
    }

    internal static void CollectResurrectionCacheClosure(string? cachesDirectory, IDictionary<string, string> identities, ref long bytes)
    {
        RuleSet rules = RuleLoader.LoadEmbedded();
        SteamAlertClosurePreflight.Collector collector = new(new ScanReport(), rules);
        CollectResurrectionCacheClosureCore(cachesDirectory, identities, ref bytes, null, null, rules, collector, null);
        ThrowIfBlocked(collector);
    }

    internal static bool TryAddResurrectionCacheIdentity(IDictionary<string, string> identities, string path, string? hash,
        RuleSet? familyRules = null)
    {
        if (SteamAlertInstallation.RoleForHash(hash, familyRules) != SteamAlertWatchdog.PayloadRole) return false;
        AddSteamAlertClosureIdentity(identities, path, hash, familyRules);
        return true;
    }

    private static void CollectResurrectionCacheClosureCore(string? cachesDirectory, IDictionary<string, string> identities,
        ref long bytes, ISet<string>? embeddedPayloadPaths, Func<string, string?>? hashOverride, RuleSet familyRules,
        SteamAlertClosurePreflight.Collector collector, IReadOnlyDictionary<string, string>? claims)
    {
        if (string.IsNullOrWhiteSpace(cachesDirectory)) return;
        foreach (string path in collector.Enumerate(cachesDirectory, "cs_*", MaximumClosureHandoffs))
        {
            string fullPath = Path.GetFullPath(path);
            if (claims?.ContainsKey(fullPath) == true)
            {
                if (!identities.ContainsKey(fullPath))
                    collector.Block(fullPath, ClosureBlockReason.FileChanged, "closure.file_changed");
                continue;
            }
            string? hash = collector.Inspect(fullPath, ref bytes, required: true, cache: true, hashOverride: hashOverride);
            if (hash is null) continue;
            if (identities.TryGetValue(fullPath, out string? previous) && !previous.Equals(hash, StringComparison.OrdinalIgnoreCase))
                collector.Block(fullPath, ClosureBlockReason.FileChanged, "closure.claim_hash_mismatch");
            identities[fullPath] = hash;
            if (!SteamAlertInstallation.IsFamilyHash(hash, familyRules)) embeddedPayloadPaths?.Add(fullPath);
        }
    }

    private static void ThrowIfBlocked(SteamAlertClosurePreflight.Collector collector)
    {
        ClosurePreflightSnapshot snapshot = collector.Snapshot();
        if (!snapshot.IsBlocked) return;
        string code = snapshot.SummaryErrorCode!;
        string message = WatchdogClosureFailure(code).Message;
        throw new ClosureBlockedException(message, code, snapshot);
    }

    internal static bool IsSteamAlertHandoffInScope(SteamAlertUpdateHandoffDescriptor descriptor, IReadOnlyDictionary<string, string> identities,
        SteamAlertClosureScope scope, SteamLayout layout, IReadOnlySet<string>? embeddedPaths = null) =>
        new[] { descriptor.TargetExe, descriptor.StagedExe, descriptor.BackupExe }.Any(path =>
            identities.Any(pair => (SteamAlertInstallation.RoleForHash(pair.Value, scope.FamilyRules) == SteamAlertWatchdog.PayloadRole ||
                IsEmbeddedPath(pair.Key, embeddedPaths)) && PathsEquivalent(pair.Key, path)) ||
            scope.Installed && SteamAlertInstallation.IsInstalled(SteamAlertInstallation.ResidentRule, path, layout, scope.ResidentDirectory, scope.UpdaterDirectory, scope.DeskMateDirectory, scope.CachesDirectory, scope.FamilyRules, scope.FolderOverrides));

    private static ClosureFileRead? ReadHandoffScript(string path, ref long bytes, SteamAlertClosurePreflight.Collector collector)
    {
        try
        {
            if (!collector.SafePath(path)) return null;
            using FileStream input = new(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            FileScopeSafety.ValidateHandlePath(input.SafeFileHandle, path);
            if (input.Length > SteamAlertUpdateHandoff.MaximumScriptBytes || input.Length > MaximumClosureBytes - bytes)
            {
                collector.Block(path, ClosureBlockReason.Other, "closure.script_limit_or_path");
                return null;
            }
            bytes += input.Length;
            byte[] data = new byte[checked((int)input.Length)];
            input.ReadExactly(data);
            return new(Convert.ToHexString(SHA256.HashData(data)), input.Length, data);
        }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or Win32Exception or System.Security.SecurityException)
        { collector.RecordFailure(path, ex); return null; }
    }

    private static bool IsEmbeddedPath(string path, IReadOnlySet<string>? embeddedPaths)
    {
        if (embeddedPaths is null || embeddedPaths.Count == 0) return false;
        if (embeddedPaths.Contains(path)) return true;
        string fullPath = Path.GetFullPath(path);
        return embeddedPaths.Contains(fullPath) || embeddedPaths.Any(ep => PathsEquivalent(ep, fullPath));
    }

    private static bool ReferencesClosurePaths(byte[] content, IEnumerable<string> paths)
    {
        // This is only a fail-closed ambiguity check, never an authorization or detection rule.
        string text = System.Text.Encoding.UTF8.GetString(content);
        string unicode = System.Text.Encoding.Unicode.GetString(content.AsSpan(0, content.Length & ~1));
        return paths.Any(path => MentionsClosurePath(text, path) || MentionsClosurePath(unicode, path));
    }

    private static bool MentionsClosurePath(string text, string path)
    {
        int from = 0;
        while (from <= text.Length - path.Length)
        {
            int start = text.IndexOf(path, from, StringComparison.OrdinalIgnoreCase);
            if (start < 0) return false;
            int end = start + path.Length;
            bool left = start == 0 || char.IsWhiteSpace(text[start - 1]) || text[start - 1] is '"' or '\'' or '=' or '(' or ';' or '&' or '|';
            bool right = end == text.Length || char.IsWhiteSpace(text[end]) || text[end] is '"' or '\'' or ')' or ';' or '&' or '|' or '>' or '<' or ',';
            if (left && right) return true;
            from = start + 1;
        }
        return false;
    }

    internal static void RequireSteamAlertCoverage(RemediationPlan plan, IReadOnlyDictionary<string, string> identities,
        IReadOnlyList<PowerShellScriptHostSnapshot> hosts, IReadOnlySet<Guid>? completed = null,
        IReadOnlyDictionary<string, string>? historicalBindings = null,
        IReadOnlySet<string>? embeddedPayloadPaths = null,
        RuleSet? familyRules = null)
    {
        if (identities.Count > 64 || hosts.Count > 256) throw WatchdogClosureFailure("closure.script_limit_or_path");
        if (embeddedPayloadPaths is not null &&
            (embeddedPayloadPaths.Count > 64 || embeddedPayloadPaths.Any(path => !identities.Keys.Any(key => PathsEquivalent(key, path)))))
            throw WatchdogClosureFailure("closure.embedded_proof_failed");
        Dictionary<string, string> bindings = new(StringComparer.OrdinalIgnoreCase);
        if (historicalBindings is not null)
            foreach ((string path, string hash) in historicalBindings) bindings[path] = hash;
        foreach ((string path, string hash) in identities) bindings[path] = hash;
        foreach ((string path, string hash) in identities)
        {
            bool isFamily = SteamAlertInstallation.IsFamilyHash(hash, familyRules);
            bool isEmbedded = IsEmbeddedPath(path, embeddedPayloadPaths);
            if (!isFamily && !isEmbedded) continue;
            if (!plan.Actions.Any(action => action.Type == RemediationActionType.QuarantineFile && completed?.Contains(action.ActionId) != true &&
                PathsEquivalent(action.Target, path) && string.Equals(action.ExpectedSha256, hash, StringComparison.OrdinalIgnoreCase) &&
                (isFamily || action.ContentEvidenceRuleId == SteamAlertEmbeddedEvidence.RuleId)))
                throw WatchdogClosureFailure("closure.missing_quarantine");
        }
        foreach (PowerShellScriptHostSnapshot host in hosts)
        {
            if (host.Status == ScriptHostReadStatus.Exited) continue;
            if (!host.IsReadable)
            {
                // 受保护系统进程（SYSTEM/LocalService/NetworkService/PPL）或已证实无关的解释器直接跳过
                if (host.IsProtectedSystemProcess) continue;
                if (host.Status == ScriptHostReadStatus.Unsupported && host.CommandLine is not null &&
                    !bindings.Keys.Any(path => MentionsClosurePath(host.CommandLine, path))) continue;
                throw WatchdogClosureFailure("closure.script_host_unreadable");
            }
            if (!PowerShellScriptHost.TryParse(host.CommandLine, out var invocation))
            {
                if (bindings.Any(pair => SteamAlertInstallation.IsScriptHash(pair.Value, familyRules) &&
                    MentionsClosurePath(host.CommandLine!, pair.Key))) throw WatchdogClosureFailure("closure.script_host_unreadable");
                continue;
            }
            string? hash = bindings.FirstOrDefault(pair => PathsEquivalent(pair.Key, invocation.ScriptPath)).Value;
            if (!SteamAlertInstallation.IsScriptHash(hash, familyRules)) continue;
            if (!PowerShellScriptHost.IsTrustedImagePath(host.ImagePath)) throw WatchdogClosureFailure("closure.missing_stop_host");
            if (!plan.Actions.Any(action => action.Type == RemediationActionType.StopHostProcess && completed?.Contains(action.ActionId) != true &&
                action.ConfigurationKind == SteamAlertWatchdog.ScriptHostKind && action.ProcessId == host.ProcessId &&
                !action.UserSelectedRisk && !action.IsKnownMalware && Validation.IsHexSha256(action.ExpectedSha256) &&
                action.ProcessStartedAtUtc == host.StartedAtUtc && PathsEquivalent(action.Target, host.ImagePath ?? string.Empty) &&
                action.ConfigurationSnapshot == host.CommandLine && PathsEquivalent(action.RelatedFilePath ?? string.Empty, invocation.ScriptPath) &&
                string.Equals(action.RelatedFileSha256, hash, StringComparison.OrdinalIgnoreCase))) throw WatchdogClosureFailure("closure.missing_stop_host");
        }
    }

    internal static void RequireSteamAlertHandoffCoverage(RemediationPlan plan, IReadOnlyList<SteamAlertUpdateHandoffProof> proofs,
        IReadOnlyList<PowerShellScriptHostSnapshot> hosts, IReadOnlySet<Guid>? completed = null, IReadOnlyList<string>? knownScriptPaths = null,
        RuleSet? familyRules = null)
    {
        if (proofs.Count > MaximumClosureHandoffs || hosts.Count > 256) throw WatchdogClosureFailure("closure.script_limit_or_path");
        HashSet<string> paths = proofs.Select(proof => proof.Descriptor.ScriptPath).Concat(knownScriptPaths ?? [])
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (SteamAlertUpdateHandoffProof proof in proofs)
        {
            if (!Validation.IsHexSha256(proof.ScriptSha256) || proof.Payloads.Count is < 1 or > 3 ||
                !plan.Actions.Any(action => action.Type == RemediationActionType.QuarantineFile && completed?.Contains(action.ActionId) != true &&
                    action.ContentEvidenceRuleId == SteamAlertUpdateHandoff.RuleId && PathsEquivalent(action.Target, proof.Descriptor.ScriptPath) &&
                    string.Equals(action.ExpectedSha256, proof.ScriptSha256, StringComparison.OrdinalIgnoreCase))) throw WatchdogClosureFailure("closure.handoff_uncovered");
            foreach (SteamAlertUpdatePayloadProof payload in proof.Payloads)
                if (SteamAlertInstallation.RoleForHash(payload.Sha256, familyRules) != SteamAlertWatchdog.PayloadRole ||
                    !new[] { proof.Descriptor.TargetExe, proof.Descriptor.StagedExe, proof.Descriptor.BackupExe }.Any(path => PathsEquivalent(path, payload.Path)) ||
                    !plan.Actions.Any(action => action.Type == RemediationActionType.QuarantineFile && completed?.Contains(action.ActionId) != true &&
                        PathsEquivalent(action.Target, payload.Path) && string.Equals(action.ExpectedSha256, payload.Sha256, StringComparison.OrdinalIgnoreCase)))
                    throw WatchdogClosureFailure("closure.handoff_uncovered");
        }
        foreach (PowerShellScriptHostSnapshot host in hosts)
        {
            if (host.Status == ScriptHostReadStatus.Exited) continue;
            if (!host.IsReadable)
            {
                if (host.IsProtectedSystemProcess) continue;
                throw WatchdogClosureFailure("closure.script_host_unreadable");
            }
            if (!SteamAlertUpdateHandoff.TryParseCommandLine(host.CommandLine, out string? script))
            {
                if (paths.Any(path => MentionsClosurePath(host.CommandLine!, path))) throw WatchdogClosureFailure("closure.handoff_uncovered");
                continue;
            }
            SteamAlertUpdateHandoffProof? proof = proofs.FirstOrDefault(candidate => PathsEquivalent(candidate.Descriptor.ScriptPath, script));
            if (proof is null)
            {
                if (paths.Contains(script)) throw WatchdogClosureFailure("closure.handoff_invalid");
                continue;
            }
            if (!SteamAlertUpdateHandoff.IsTrustedImagePath(host.ImagePath) ||
                !plan.Actions.Any(action => action.Type == RemediationActionType.StopHostProcess && completed?.Contains(action.ActionId) != true &&
                    action.ConfigurationKind == SteamAlertUpdateHandoff.ScriptHostKind && action.ContentEvidenceRuleId == SteamAlertUpdateHandoff.RuleId &&
                    !action.UserSelectedRisk && !action.IsKnownMalware && Validation.IsHexSha256(action.ExpectedSha256) &&
                    action.ProcessId == host.ProcessId && action.ProcessStartedAtUtc == host.StartedAtUtc &&
                    PathsEquivalent(action.Target, host.ImagePath ?? string.Empty) && action.ConfigurationSnapshot == host.CommandLine &&
                    PathsEquivalent(action.RelatedFilePath ?? string.Empty, script) &&
                    string.Equals(action.RelatedFileSha256, proof.ScriptSha256, StringComparison.OrdinalIgnoreCase))) throw WatchdogClosureFailure("closure.handoff_uncovered");
        }
    }

    private static void RequireSteamAlertRunCoverage(RemediationPlan plan, IReadOnlyDictionary<string, string> identities,
        IReadOnlySet<Guid>? completed = null, IReadOnlyList<SteamAlertClosureRunEntry>? testEntries = null,
        RuleSet? familyRules = null, IReadOnlySet<string>? embeddedPaths = null,
        Func<string, string, bool>? embeddedScopeAllowed = null)
    {
        if (testEntries is not null)
        {
            foreach (SteamAlertClosureRunEntry entry in testEntries)
                RequireSteamAlertRunEntry(plan, identities, entry, completed, familyRules, embeddedPaths, embeddedScopeAllowed);
            return;
        }
        foreach ((RegistryHive hive, RegistryView view) in new[]
        {
            (RegistryHive.CurrentUser, RegistryView.Default), (RegistryHive.LocalMachine, RegistryView.Registry32),
            (RegistryHive.LocalMachine, RegistryView.Registry64)
        })
            foreach (string keyName in new[] { @"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce" })
            {
                using RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, view);
                using RegistryKey? key = baseKey.OpenSubKey(keyName);
                if (key is null) continue;
                string[] names = key.GetValueNames();
                if (names.Length > 4096) throw WatchdogClosureFailure("closure.script_limit_or_path");
                foreach (string name in names)
                {
                    if (key.GetValueKind(name) is not (RegistryValueKind.String or RegistryValueKind.ExpandString) ||
                        key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not string command) continue;
                    RequireSteamAlertRunEntry(plan, identities, new(hive == RegistryHive.CurrentUser ? "HKCU" : "HKLM",
                        view.ToString(), keyName, name, command), completed, familyRules, embeddedPaths, embeddedScopeAllowed);
                }
            }
    }

    internal static void RequireSteamAlertRunEntry(RemediationPlan plan, IReadOnlyDictionary<string, string> identities,
        SteamAlertClosureRunEntry entry, IReadOnlySet<Guid>? completed = null, RuleSet? familyRules = null,
        IReadOnlySet<string>? embeddedPaths = null, Func<string, string, bool>? embeddedScopeAllowed = null)
    {
        string expanded = Environment.ExpandEnvironmentVariables(entry.Command);
        foreach ((string path, string hash) in identities)
        {
            bool isFamilyHash = SteamAlertInstallation.IsFamilyHash(hash, familyRules);
            if (!isFamilyHash)
            {
                // 非已知家族哈希的内嵌宿主仅对 HKCU\Run 且满足安全路径边界的 .exe 强制闭合，
                // 避免在规划层/Broker 明确禁止自动处置的 HKLM、RunOnce 或受保护路径上制造无解死锁。
                bool isEmbeddedTarget = embeddedPaths is null || IsEmbeddedPath(path, embeddedPaths);
                bool scopeOk = embeddedScopeAllowed is null
                    ? SteamAlertInstallation.IsEmbeddedBoundTargetPath(path) &&
                      !IsWithin(path, Environment.GetFolderPath(Environment.SpecialFolder.Windows))
                    : embeddedScopeAllowed(path, hash);
                if (!isEmbeddedTarget || !IsEmbeddedRunKey(entry.Hive, entry.View, entry.Key) || !scopeOk)
                    continue;
            }
            bool direct = SteamAlertInstallation.IsScriptHash(hash, familyRules)
                ? PowerShellScriptHost.TryParse(expanded, out var invocation) && PathsEquivalent(invocation.ScriptPath, path)
                : BoundContentEvidence.IsDirectInvocation(expanded, path);
            if (!direct)
            {
                if (MentionsClosurePath(expanded, path)) throw WatchdogClosureFailure("closure.run_entry_indirect_mention");
                continue;
            }
            if (!plan.Actions.Any(action => action.Type == RemediationActionType.RemoveRegistryValue && completed?.Contains(action.ActionId) != true &&
                action.RegistryHive == entry.Hive && action.RegistryView == entry.View && action.RegistryKey == entry.Key && action.RegistryValueName == entry.Name &&
                action.ExpectedValueData == entry.Command && PathsEquivalent(action.RelatedFilePath ?? string.Empty, path) &&
                string.Equals(action.RelatedFileSha256, hash, StringComparison.OrdinalIgnoreCase))) throw WatchdogClosureFailure("closure.run_entry_uncovered");
        }
    }

    private static InvalidOperationException WatchdogClosureFailure(string? diagnosticCode = null)
    {
        MessageText baseMessage = MessageText.Create("SteamAlert.Watchdog.ClosureChanged");
        if (string.IsNullOrWhiteSpace(diagnosticCode))
            return MessageExceptions.Create(baseMessage, text => new InvalidOperationException(text));
        // 附加精确诊断子码以便工单定位；不复用不匹配的 DisplayMessage 描述符以免被校验器丢弃。
        return new InvalidOperationException($"{baseMessage.OriginalText} [{diagnosticCode}]");
    }

    private sealed record ClosureFileRead(string Hash, long Length, byte[] Content);
}

internal sealed record SteamAlertClosureScope(bool Installed, string ResidentDirectory, string UpdaterDirectory,
    IReadOnlyList<string> CandidateFiles, string? DeskMateDirectory = null, string? CachesDirectory = null,
    RuleSet? FamilyRules = null, IReadOnlyDictionary<string, string>? FolderOverrides = null);
internal sealed record SteamAlertClosureRunEntry(string Hive, string View, string Key, string Name, string Command);

/// <summary>仅供内部闭合回归测试使用的环境覆盖；生产执行路径始终传入 null，不得放宽规则或目录边界。</summary>
internal sealed class SteamAlertClosureTestEnvironment
{
    public string? ResidentDirectory { get; init; }
    public string? UpdaterDirectory { get; init; }
    public string? DeskMateDirectory { get; init; }
    public string? CachesDirectory { get; init; }
    public RuleSet? EmbeddedEvidenceRules { get; init; }
    public RuleSet? FamilyRules { get; init; }
    public IReadOnlyDictionary<string, string>? DeclarativeFolderOverrides { get; init; }
    public IReadOnlyList<SteamAlertClosureRunEntry>? RunEntries { get; init; }
    public IReadOnlyList<PowerShellScriptHostSnapshot>? ScriptHosts { get; init; }
    public IReadOnlyList<PowerShellScriptHostSnapshot>? CmdHosts { get; init; }
    public Func<string, string?>? FileHashOverride { get; init; }
    public bool SkipLiveProcessProbe { get; init; }
    public string? System32Directory { get; init; }
    public IReadOnlyList<(string Path, bool IsRunning)>? ProcessOverrides { get; init; }
    public bool ScheduledTasksAccessDenied { get; init; }
}
