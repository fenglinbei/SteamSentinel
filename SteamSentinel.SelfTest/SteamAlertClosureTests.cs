using System.IO;
using SteamSentinel.Broker;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Steam;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    private static Task TestSteamAlertClosureAsync(string root)
    {
        string resident = Path.Combine(root, "closure", "profile", "SteamAlertDemo");
        string updater = Path.Combine(root, "closure", "program-data", "SteamAlertUpdater");
        string fallback = Path.Combine(resident, "Updater");
        string payload = Path.Combine(resident, "Application Frame Host.exe");
        string watch = Path.Combine(updater, "sa_watch.ps1"), renamed = Path.Combine(fallback, "renamed.ps1");
        SteamLayout layout = new();
        Dictionary<string, string> seeds = new(StringComparer.OrdinalIgnoreCase) { [payload] = SteamAlertWatchdog.ResidentHash };
        List<string> enumerated = [];
        SteamAlertClosureScope scope = BrokerEngine.BuildSteamAlertClosureScope(seeds, layout, resident, updater, directory =>
        {
            enumerated.Add(directory);
            return directory == fallback ? [renamed] : [watch];
        });
        Check("Closure: verified installation enumerates both updater directories", scope.Installed && enumerated.SequenceEqual([updater, fallback]));
        Check("Closure: renamed top-level script is a mandatory candidate", scope.CandidateFiles.Contains(renamed));
        Check("Closure: staged, old, backup and cached payloads are candidates", new[]
        {
            Path.Combine(resident,"Application Frame Host.new.exe"), payload+".old", payload+".bak",
            Path.Combine(updater,"cache","new.exe"), Path.Combine(fallback,"cache","new.exe")
        }.All(scope.CandidateFiles.Contains));
        string sample = Path.Combine(root, "Samples", "Application Frame Host.exe");
        SteamAlertClosureScope sampleScope = BrokerEngine.BuildSteamAlertClosureScope(
            new Dictionary<string, string> { [sample] = SteamAlertWatchdog.ResidentHash }, layout, resident, updater,
            _ => throw new InvalidOperationException("Offline samples must not enumerate installed directories."));
        Check("Closure: offline sample does not chase the local installation", !sampleScope.Installed && sampleScope.CandidateFiles.SequenceEqual([sample]));
        Check("Closure: caller risk flag cannot hide compiled family identity", RemediationDependencies.IsSteamAlertChainAction(new()
        { Type = RemediationActionType.QuarantineFile, Target = payload, ExpectedSha256 = SteamAlertWatchdog.ResidentHash, UserSelectedRisk = true }));

        static bool Reject(Action action)
        {
            try { action(); return false; }
            catch (Exception error) when (error is InvalidOperationException or UnauthorizedAccessException or IOException) { return true; }
        }
        Check("Closure: script enumeration has a combined 32-file limit", Reject(() => BrokerEngine.BuildSteamAlertClosureScope(seeds, layout,
            resident, updater, directory => Enumerable.Range(0, directory == updater ? 17 : 16).Select(index => Path.Combine(directory, $"file{index}.ps1")).ToArray())));
        Check("Closure: inaccessible updater directory is not treated as absent", Reject(() => BrokerEngine.BuildSteamAlertClosureScope(seeds,
            layout, resident, updater, _ => throw new UnauthorizedAccessException("inert access-denied fixture"))));
        Check("Closure: enumeration cannot escape its declared top-level directory", Reject(() => BrokerEngine.BuildSteamAlertClosureScope(seeds,
            layout, resident, updater, _ => [Path.Combine(root, "unrelated.ps1")])));
        Dictionary<string, string> observed = new(StringComparer.OrdinalIgnoreCase);
        BrokerEngine.AddSteamAlertClosureIdentity(observed, renamed, SteamAlertWatchdog.WatchdogHash);
        Check("Closure: renamed script requires content identity", observed[renamed] == SteamAlertWatchdog.WatchdogHash);
        foreach (string unknown in new[] { watch, renamed, Path.Combine(resident, "Application Frame Host.new.exe"), payload + ".old", payload + ".bak" })
            Check("Closure: present unknown restore source blocks " + Path.GetFileName(unknown), Reject(() =>
                BrokerEngine.AddSteamAlertClosureIdentity(observed, unknown, new string('A', 64))));
        BrokerEngine.AddSteamAlertClosureIdentity(observed, Path.Combine(updater, "missing.ps1"), null);
        Check("Closure: positively absent optional file supplies no identity", observed.Count == 1);

        RemediationAction File(string path, string hash, string? proof = null) => new()
        { Type = RemediationActionType.QuarantineFile, Target = path, ExpectedSha256 = hash, ContentEvidenceRuleId = proof };
        RemediationAction watchFile = File(watch, SteamAlertWatchdog.WatchdogHash), payloadFile = File(payload, SteamAlertWatchdog.ResidentHash);
        DateTimeOffset started = DateTimeOffset.Parse("2026-11-17T00:00:00Z");
        string psImage = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        string psCommand = $"\"{psImage}\" -NoProfile -WindowStyle Hidden -File \"{watch}\"";
        RemediationAction stopWatch = new()
        {
            Type = RemediationActionType.StopHostProcess,
            Target = psImage,
            ExpectedSha256 = new string('B', 64),
            RelatedFilePath = watch,
            RelatedFileSha256 = SteamAlertWatchdog.WatchdogHash,
            ConfigurationKind = SteamAlertWatchdog.ScriptHostKind,
            ConfigurationSnapshot = psCommand,
            ProcessId = 24680,
            ProcessStartedAtUtc = started
        };
        PowerShellScriptHostSnapshot ps = new()
        { ProcessId = 24680, StartedAtUtc = started, ImagePath = psImage, CommandLine = psCommand, Status = ScriptHostReadStatus.Readable };
        RemediationPlan psPlan = new() { Actions = [watchFile, payloadFile, stopWatch] };
        Dictionary<string, string> bindings = new() { [watch] = SteamAlertWatchdog.WatchdogHash, [payload] = SteamAlertWatchdog.ResidentHash };
        Check("Closure: complete exact PS preview passes", !Reject(() => BrokerEngine.RequireSteamAlertCoverage(psPlan, bindings, [ps])));
        Check("Closure: known renamed script outside preview blocks", Reject(() => BrokerEngine.RequireSteamAlertCoverage(psPlan,
            new Dictionary<string, string>(bindings) { [renamed] = SteamAlertWatchdog.WatchdogHash }, [ps])));
        Check("Closure: already quarantined file reappearing blocks", Reject(() => BrokerEngine.RequireSteamAlertCoverage(psPlan, bindings, [], new HashSet<Guid> { watchFile.ActionId })));
        Check("Closure: completed missing files do not require a second quarantine", !Reject(() => BrokerEngine.RequireSteamAlertCoverage(psPlan,
            new Dictionary<string, string>(), [], new HashSet<Guid> { watchFile.ActionId, payloadFile.ActionId, stopWatch.ActionId }, bindings)));
        Check("Closure: missing script still binds a newly running interpreter", Reject(() => BrokerEngine.RequireSteamAlertCoverage(psPlan,
            new Dictionary<string, string>(), [ps with { ProcessId = 24681 }], new HashSet<Guid> { watchFile.ActionId, stopWatch.ActionId }, bindings)));
        Check("Closure: completed stop cannot cover an active instance", Reject(() => BrokerEngine.RequireSteamAlertCoverage(psPlan, bindings, [ps],
            new HashSet<Guid> { stopWatch.ActionId })));
        Check("Closure: completely unrelated ordinary PS remains unaffected", !Reject(() => BrokerEngine.RequireSteamAlertCoverage(psPlan, bindings,
            [ps with { ProcessId = 24682, CommandLine = "powershell.exe -NoProfile -Command Get-Date" }])));
        Check("Closure: a similar script name is not an exact family reference", !Reject(() => BrokerEngine.RequireSteamAlertCoverage(psPlan, bindings,
            [ps with { ProcessId = 24683, CommandLine = $"powershell.exe -File \"{watch}.backup\"" }])));

        string cmd = Path.Combine(root, "Temp", "sa_update_1234.cmd");
        string staged = Path.Combine(resident, "Application Frame Host.new.exe"), backup = payload + ".bak";
        SteamAlertUpdateHandoffDescriptor descriptor = new(cmd, 1234, payload, staged, backup);
        string cmdHash = new string('C', 64);
        SteamAlertUpdateHandoffProof proof = new(descriptor, cmdHash, [new(payload, SteamAlertWatchdog.ResidentHash)]);
        Check("Closure: handoff joins an established resident installation", BrokerEngine.IsSteamAlertHandoffInScope(descriptor, seeds, scope, layout));
        SteamAlertUpdateHandoffDescriptor unrelated = new(Path.Combine(root, "Temp", "sa_update_9999.cmd"), 9999,
            Path.Combine(root, "Other", "Application Frame Host.exe"), Path.Combine(root, "Other", "Application Frame Host.new.exe"), Path.Combine(root, "Other", "Application Frame Host.exe.bak"));
        Check("Closure: matching family names in another directory do not join this installation", !BrokerEngine.IsSteamAlertHandoffInScope(unrelated, seeds, scope, layout));
        Check("Closure: offline target only permits its explicitly bound payload path", !BrokerEngine.IsSteamAlertHandoffInScope(descriptor,
            new Dictionary<string, string> { [sample] = SteamAlertWatchdog.ResidentHash }, sampleScope, layout));
        string cmdImage = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "cmd.exe");
        string command = $"\"{cmdImage}\" /c \"{cmd}\"";
        RemediationAction cmdFile = File(cmd, cmdHash, SteamAlertUpdateHandoff.RuleId);
        RemediationAction stopCmd = new()
        {
            Type = RemediationActionType.StopHostProcess,
            Target = cmdImage,
            ExpectedSha256 = new string('D', 64),
            RelatedFilePath = cmd,
            RelatedFileSha256 = cmdHash,
            ContentEvidenceRuleId = SteamAlertUpdateHandoff.RuleId,
            ConfigurationKind = SteamAlertUpdateHandoff.ScriptHostKind,
            ConfigurationSnapshot = command,
            ProcessId = 24690,
            ProcessStartedAtUtc = started
        };
        PowerShellScriptHostSnapshot cmdHost = new()
        { ProcessId = 24690, StartedAtUtc = started, ImagePath = cmdImage, CommandLine = command, Status = ScriptHostReadStatus.Readable };
        RemediationPlan cmdPlan = new() { Actions = [cmdFile, payloadFile, stopCmd] };
        Check("Closure: exact CMD, payload quarantine and host preview passes", !Reject(() => BrokerEngine.RequireSteamAlertHandoffCoverage(cmdPlan, [proof], [cmdHost])));
        Check("Closure: CMD file without approved strong-content quarantine blocks", Reject(() => BrokerEngine.RequireSteamAlertHandoffCoverage(
            new() { Actions = [File(cmd, cmdHash), payloadFile, stopCmd] }, [proof], [cmdHost])));
        Check("Closure: every CMD proof payload needs its quarantine action", Reject(() => BrokerEngine.RequireSteamAlertHandoffCoverage(
            new() { Actions = [cmdFile, stopCmd] }, [proof], [cmdHost])));
        SteamAlertUpdateHandoffProof withBackup = proof with { Payloads = [new(payload, SteamAlertWatchdog.ResidentHash), new(backup, SteamAlertWatchdog.ResidentHash)] };
        Check("Closure: discovered rollback copy cannot be omitted", Reject(() => BrokerEngine.RequireSteamAlertHandoffCoverage(cmdPlan, [withBackup], [cmdHost])));
        Check("Closure: script or loader hash cannot stand in for resident payload", Reject(() => BrokerEngine.RequireSteamAlertHandoffCoverage(cmdPlan,
            [proof with { Payloads = [new(payload, SteamAlertWatchdog.WatchdogHash)] }], [cmdHost])));
        Check("Closure: actual CMD process requires an exact stop action", Reject(() => BrokerEngine.RequireSteamAlertHandoffCoverage(
            new() { Actions = [cmdFile, payloadFile] }, [proof], [cmdHost])));
        Check("Closure: replacement CMD PID blocks", Reject(() => BrokerEngine.RequireSteamAlertHandoffCoverage(cmdPlan, [proof], [cmdHost with { ProcessId = 24691 }])));
        Check("Closure: reused CMD PID blocks", Reject(() => BrokerEngine.RequireSteamAlertHandoffCoverage(cmdPlan, [proof], [cmdHost with { StartedAtUtc = started.AddTicks(1) }])));
        Check("Closure: changed CMD arguments block", Reject(() => BrokerEngine.RequireSteamAlertHandoffCoverage(cmdPlan, [proof], [cmdHost with { CommandLine = command + " /extra" }])));
        Check("Closure: unreadable CMD is not reported as clean", Reject(() => BrokerEngine.RequireSteamAlertHandoffCoverage(cmdPlan, [proof],
            [cmdHost with { Status = ScriptHostReadStatus.AccessDenied, CommandLine = null }])));
        Check("Closure: protected system CMD account skips without false closure failure", !Reject(() => BrokerEngine.RequireSteamAlertHandoffCoverage(cmdPlan, [proof],
            [cmdHost, cmdHost with { ProcessId = 24699, Status = ScriptHostReadStatus.AccessDenied, CommandLine = null, IsProtectedSystemProcess = true }])));
        Check("Closure: unrelated readable CMD is not associated", !Reject(() => BrokerEngine.RequireSteamAlertHandoffCoverage(cmdPlan, [proof],
            [cmdHost with { ProcessId = 24692, CommandLine = "cmd.exe /c echo benign" }])));
        Check("Closure: a CMD path prefix cannot impersonate the exact script", !Reject(() => BrokerEngine.RequireSteamAlertHandoffCoverage(cmdPlan, [proof],
            [cmdHost with { ProcessId = 24694, CommandLine = $"cmd.exe /c \"{cmd}.disabled\"" }])));
        Check("Closure: unrelated sa_update command is not associated by basename", !Reject(() => BrokerEngine.RequireSteamAlertHandoffCoverage(cmdPlan, [proof],
            [cmdHost with { ProcessId = 24693, CommandLine = $"cmd.exe /c \"{unrelated.ScriptPath}\"" }])));
        Check("Closure: completed CMD quarantine may be absent without rereading its old proof", !Reject(() => BrokerEngine.RequireSteamAlertHandoffCoverage(cmdPlan,
            [], [], new HashSet<Guid> { cmdFile.ActionId }, [cmd])));
        Check("Closure: live CMD referencing a deleted known script still blocks", Reject(() => BrokerEngine.RequireSteamAlertHandoffCoverage(cmdPlan,
            [], [cmdHost], new HashSet<Guid> { cmdFile.ActionId }, [cmd])));
        Check("Closure: completed CMD stop cannot cover a live instance", Reject(() => BrokerEngine.RequireSteamAlertHandoffCoverage(cmdPlan, [proof], [cmdHost],
            new HashSet<Guid> { stopCmd.ActionId })));
        Check("Closure: reappearing CMD file cannot reuse a completed quarantine", Reject(() => BrokerEngine.RequireSteamAlertHandoffCoverage(cmdPlan, [proof], [],
            new HashSet<Guid> { cmdFile.ActionId })));

        const string key = @"Software\Microsoft\Windows\CurrentVersion\Run";
        RemediationAction run = new()
        {
            Type = RemediationActionType.RemoveRegistryValue,
            RegistryHive = "HKCU",
            RegistryView = "Default",
            RegistryKey = key,
            RegistryValueName = "SteamAlertWatch",
            ExpectedValueData = psCommand,
            RelatedFilePath = watch,
            RelatedFileSha256 = SteamAlertWatchdog.WatchdogHash
        };
        RemediationPlan runPlan = new() { Actions = [run] };
        SteamAlertClosureRunEntry entry = new("HKCU", "Default", key, "SteamAlertWatch", psCommand);
        Check("Closure: exact approved Run value is covered", !Reject(() => BrokerEngine.RequireSteamAlertRunEntry(runPlan, bindings, entry)));
        Check("Closure: new Run name referencing deleted script remains a binding", Reject(() => BrokerEngine.RequireSteamAlertRunEntry(runPlan, bindings,
            entry with { Name = "RenamedWatch" }, new HashSet<Guid> { run.ActionId })));
        Check("Closure: recreated old Run value cannot reuse completed action", Reject(() => BrokerEngine.RequireSteamAlertRunEntry(runPlan, bindings, entry,
            new HashSet<Guid> { run.ActionId })));
        Check("Closure: ambiguous Run command containing exact family path blocks", Reject(() => BrokerEngine.RequireSteamAlertRunEntry(runPlan, bindings,
            entry with { Command = psCommand + "; extra" })));
        Check("Closure: unrelated ordinary Run entry is untouched", !Reject(() => BrokerEngine.RequireSteamAlertRunEntry(runPlan, bindings,
            entry with { Name = "OrdinaryUpdater", Command = "powershell.exe -NoProfile -Command Get-Date" })));
        Check("Closure: similar-name Run target is not the bound script", !Reject(() => BrokerEngine.RequireSteamAlertRunEntry(runPlan, bindings,
            entry with { Name = "OrdinaryUpdater", Command = $"powershell.exe -File \"{watch}.backup\"" })));

        // 核验显式传入 DeskMateHost 目录时，新变种宿主与 watchdog.ps1 完整进入安装识别与 Broker 闭包。
        string deskMate = Path.Combine(root, "closure", "profile", "DeskMateHost");
        string dmExe = Path.Combine(deskMate, "DeskMateResident.exe");
        string dmWatch = Path.Combine(deskMate, "watchdog.ps1");
        List<string> dmEnumerated = [];
        SteamAlertClosureScope dmScope = BrokerEngine.BuildSteamAlertClosureScope(
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [dmExe] = SteamAlertWatchdog.DeskMateResidentHash },
            layout, resident, updater,
            directory =>
            {
                dmEnumerated.Add(directory);
                return directory == deskMate ? [dmWatch] : [];
            },
            deskMate);
        Check("Closure 2026-12-01: DeskMateHost 宿主建立安装闭包并枚举 watchdog.ps1",
            dmScope.Installed && dmEnumerated.SequenceEqual([updater, fallback, deskMate]) &&
            dmScope.CandidateFiles.Contains(dmExe) && dmScope.CandidateFiles.Contains(dmWatch) &&
            dmScope.CandidateFiles.Contains(Path.Combine(deskMate, "DeskMateResident.new.exe")) &&
            dmScope.CandidateFiles.Contains(Path.Combine(deskMate, "SteamIfeoLoader.exe")));
        SteamAlertUpdateHandoffDescriptor dmHandoff = new(
            Path.Combine(root, "Temp", "sa_update_5678.cmd"), 5678,
            dmExe, Path.Combine(deskMate, "DeskMateResident.new.exe"), dmExe + ".bak");
        Check("Closure 2026-12-01: DeskMateHost 更新交接脚本被纳入同安装闭包",
            BrokerEngine.IsSteamAlertHandoffInScope(dmHandoff, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase), dmScope, layout));

        // 核验 2026-12-03 RimWorld 与 Windows\Caches\cs_* 闭合边界：恶意 cs_* 必须纳入闭合，未知普通 cs_unrelated 静默跳过且不阻断闭合。
        string cachesDir = Path.Combine(root, "closure", "caches");
        Directory.CreateDirectory(cachesDir);
        string csUnrelated = Path.Combine(cachesDir, "cs_unrelated");
        string cversionsDb = Path.Combine(cachesDir, "cversions.2.db");
        string csEvil = Path.Combine(cachesDir, "cs_20261203_evil");
        System.IO.File.WriteAllText(csUnrelated, "inert unrelated windows cache");
        System.IO.File.WriteAllText(cversionsDb, "inert cversions db");
        SteamAlertClosureScope cacheScope = BrokerEngine.BuildSteamAlertClosureScope(
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [csEvil] = SteamAlertWatchdog.ApplicationFrameHost20261203Hash },
            layout, resident, updater, _ => [], caches: cachesDir);
        SteamAlertClosureScope unisolatedCacheScope = BrokerEngine.BuildSteamAlertClosureScope(
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [csEvil] = SteamAlertWatchdog.ApplicationFrameHost20261203Hash },
            layout, resident, updater, _ => []);
        Check("Closure 2026-12-03: Caches 恶意驻留副本在指定缓存目录时建立安装闭包且不影响隔离测试",
            cacheScope.Installed && cacheScope.CachesDirectory == cachesDir && !unisolatedCacheScope.Installed);

        string rwWorkshop = Path.Combine(root, "closure", "SteamLibrary", "steamapps", "workshop", "content", "294100");
        string duskHaven = Path.Combine(rwWorkshop, "3849926760", "Assemblies", "DuskHaven.dll");
        SteamLayout rwLayout = new();
        rwLayout.WorkshopRoots.Add(rwWorkshop);
        SteamAlertClosureScope rwScope = BrokerEngine.BuildSteamAlertClosureScope(
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [duskHaven] = SteamAlertWatchdog.RimWorldModLoader20261203Hash },
            rwLayout, resident, updater, _ => [], caches: cachesDir);
        Check("Closure 2026-12-03: RimWorld DuskHaven 工坊加载器触发同安装闭包", rwScope.Installed);

        Dictionary<string, string> cacheIdentities = new(StringComparer.OrdinalIgnoreCase);
        long cacheBytes = 0;
        BrokerEngine.CollectResurrectionCacheClosure(cachesDir, cacheIdentities, ref cacheBytes);
        Check("Closure 2026-12-03: 未知普通 Caches\\cs_unrelated 与 cversions.2.db 静默跳过且不阻断闭合",
            cacheIdentities.Count == 0 && cacheBytes == new FileInfo(csUnrelated).Length &&
            !Reject(() => BrokerEngine.RequireSteamAlertCoverage(psPlan,
                new Dictionary<string, string>(bindings, StringComparer.OrdinalIgnoreCase), [ps])));
        Check("Closure 2026-12-03: Caches 字节配额上限受 MaximumClosureBytes 约束", Reject(() =>
        {
            long nearLimit = 64L * 1024 * 1024 - 1;
            BrokerEngine.CollectResurrectionCacheClosure(cachesDir, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase), ref nearLimit);
        }));
        Check("Closure 2026-12-03: 仅 PayloadRole 哈希的 Caches\\cs_* 纳入闭合，其余未知或非 Payload 哈希静默忽略",
            !BrokerEngine.TryAddResurrectionCacheIdentity(cacheIdentities, csUnrelated, new string('E', 64)) &&
            !BrokerEngine.TryAddResurrectionCacheIdentity(cacheIdentities, csEvil, SteamAlertWatchdog.RimWorldModLoader20261203Hash) &&
            cacheIdentities.Count == 0 &&
            BrokerEngine.TryAddResurrectionCacheIdentity(cacheIdentities, csEvil, SteamAlertWatchdog.ApplicationFrameHost20261203Hash) &&
            cacheIdentities.TryGetValue(Path.GetFullPath(csEvil), out string? boundCacheHash) &&
            boundCacheHash == SteamAlertWatchdog.ApplicationFrameHost20261203Hash);
        Dictionary<string, string> bindingsWithEvilCache = new(bindings, StringComparer.OrdinalIgnoreCase)
        {
            [csEvil] = SteamAlertWatchdog.ApplicationFrameHost20261203Hash
        };
        RemediationPlan planWithEvilCache = new() { Actions = [watchFile, payloadFile, File(csEvil, SteamAlertWatchdog.ApplicationFrameHost20261203Hash), stopWatch] };
        Check("Closure 2026-12-03: 恶意 Caches\\cs_* 遗漏隔离动作时强制阻断，纳入处置后闭合通过",
            Reject(() => BrokerEngine.RequireSteamAlertCoverage(psPlan, bindingsWithEvilCache, [ps])) &&
            !Reject(() => BrokerEngine.RequireSteamAlertCoverage(planWithEvilCache, bindingsWithEvilCache, [ps])));
        return Task.CompletedTask;
    }
}
