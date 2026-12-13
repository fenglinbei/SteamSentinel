using System.IO;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Rules;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    private static async Task TestSteamAlertWatchdogDiscoveryAsync(string root)
    {
        RuleSet production = RuleLoader.LoadEmbedded();
        const string watchHash = "94FCA6D53A1D7DF49E0AAA6C8388950B1527DF7439969FE3F16FB64832E12699";
        const string updateHash = "35233E36BF0F03B4CEA2F2DCD296E927CCD014F35ACCB126D2BAF9861D49BBA8";
        const string launchHash = "3CFBC8C910FB4F24E88380948655873486DD3D0A505F451816FD9A50C362940F";
        const string payloadHash = "54799E1B7B90961F29284226210CD6029CAB87EC82635B3FB7AB99D0BDB72FE2";
        Check("Watchdog exact rules: three unique scripts and rebuilt resident", new[]
        {
            (watchHash, SteamAlertWatchdog.WatchdogRole), (updateHash, SteamAlertWatchdog.UpdaterRole),
            (launchHash, SteamAlertWatchdog.LauncherRole), (payloadHash, SteamAlertInstallation.UpdatedResidentRule)
        }.All(expected => production.KnownHashes.Any(rule => rule.Malware && rule.Sha256 == expected.Item1 && rule.Id == expected.Item2)));
        Check("Watchdog resident version retains the resident family role",
            SteamAlertInstallation.FamilyRole(SteamAlertInstallation.UpdatedResidentRule) == SteamAlertInstallation.ResidentRule);
        Check("Watchdog rebuilt resident and scripts map cleanly to family roles",
            SteamAlertWatchdog.RoleForHash(watchHash) == SteamAlertWatchdog.WatchdogRole &&
            SteamAlertWatchdog.RoleForHash(updateHash) == SteamAlertWatchdog.UpdaterRole &&
            SteamAlertWatchdog.RoleForHash(launchHash) == SteamAlertWatchdog.LauncherRole &&
            production.KnownHashes.Any(rule => rule.Sha256 == payloadHash && SteamAlertInstallation.FamilyRole(rule.Id) == SteamAlertInstallation.ResidentRule));
        Check("Watchdog BOM-free resources keep precise rules and the same script family roles", new[]
        {
            ("STEAMALERT-WATCHDOG-NOBOM", "4D68A9C6F0C2802339BC572CF3E4EFF0462C01D1E894CFF9E8B578F9C2736FFF", SteamAlertWatchdog.WatchdogRole),
            ("STEAMALERT-UPDATER-NOBOM", "0EC69EF47D19F52DA69B88FCA57191F5323D3CFD7DE9F3A933313A44EA090150", SteamAlertWatchdog.UpdaterRole),
            ("STEAMALERT-LAUNCHER-NOBOM", "DFD442A5B61AF0607A94F5E2AEFF69E8F68F3B89264C424A91BFEA6D2184FD4B", SteamAlertWatchdog.LauncherRole)
        }.All(expected => production.KnownHashes.Any(rule => rule.Malware && rule.Id == expected.Item1 && rule.Sha256 == expected.Item2) &&
            SteamAlertInstallation.FamilyRole(expected.Item1) == expected.Item3 && SteamAlertWatchdog.RoleForHash(expected.Item2) == expected.Item3));
        Check("Watchdog rebuilt embedded core has an exact independent rule", production.KnownHashes.Any(rule =>
            rule.Malware && rule.Id == "STEAMALERT-CORE-20261117" && rule.Sha256 == "CDE5643722DBD6487625D5CF592E445FFA3C771FB8A5197EC9A97D249C19C7B7"));
        byte[] inertCore = EmbeddedCoreFixture();
        byte[] inertHost = EmbeddedHostFixture(inertCore);
        SteamAlertEmbeddedProof? InspectCoreRule(string ruleId)
        {
            using MemoryStream stream = new(inertHost);
            return SteamAlertEmbeddedEvidence.Inspect(stream, new RuleSet
            {
                KnownHashes = [new() { Id = ruleId, Sha256 = Hashing.Sha256Bytes(inertCore), Malware = true }]
            });
        }
        Check("Watchdog rebuilt embedded core ID preserves exact resource proof without accepting a CORE prefix wildcard",
            InspectCoreRule("STEAMALERT-CORE-20261117") is not null &&
            InspectCoreRule("STEAMALERT-CORE-20261201") is not null &&
            InspectCoreRule("STEAMALERT-CORE-20261203") is not null &&
            InspectCoreRule("STEAMALERT-CORE-UNVERIFIED") is null);
        Check("Watchdog 2026-12-01 新变种 8 条哈希规则与 C2 域名均已加载", new[]
        {
            ("STEAMALERT-RESIDENT-20261201", SteamAlertWatchdog.DeskMateResidentHash),
            ("STEAMALERT-CORE-20261201", "3CD90289C6C3366CE6933E7688755434C8F570961FBA0C6407B9765C6178FBC6"),
            ("STEAMALERT-WATCHDOG-20261201", SteamAlertWatchdog.DeskMateWatchdogHash),
            ("STEAMALERT-WATCHDOG-20261201-NOBOM", SteamAlertWatchdog.DeskMateWatchdogNoBomHash),
            ("STEAMALERT-STEAMWRAP-20261201", "35E1BB1CC322D90E6A98D6697564996162876C14A57A882033D680FE3B6322BB"),
            ("STEAMALERT-LNKSETUP-20261201", SteamAlertWatchdog.LnkSetupHash),
            ("STEAMALERT-IFEO-SETUP-20261201", SteamAlertWatchdog.IfeoSetupHash),
            ("STEAMALERT-IFEO-LOADER-20261201", SteamAlertWatchdog.IfeoLoaderHash)
        }.All(item => production.KnownHashes.Any(r => r.Malware && r.Id == item.Item1 && r.Sha256 == item.Item2)) &&
            production.KnownDomains.Contains("dfdsfsdfsd.top", StringComparer.OrdinalIgnoreCase) &&
            production.KnownDomains.Contains("dash.dfdsfsdfsd.top", StringComparer.OrdinalIgnoreCase) &&
            SteamAlertWatchdog.RoleForHash("35E1BB1CC322D90E6A98D6697564996162876C14A57A882033D680FE3B6322BB") is null);
        Check("Watchdog 2026-12-03 RimWorld 变种三条生产规则与 Roles 映射准确", new[]
        {
            (SteamAlertInstallation.RimWorldLoaderRule, SteamAlertWatchdog.RimWorldModLoader20261203Hash),
            (SteamAlertInstallation.ApplicationFrameHostRule, SteamAlertWatchdog.ApplicationFrameHost20261203Hash),
            ("STEAMALERT-CORE-20261203", "92ECA7E9ECA78588DEEEBBAE9DB657410BB222B0BD59F8434B34EBB3FF930888")
        }.All(item => production.KnownHashes.Any(r => r.Malware && r.Id == item.Item1 && r.Sha256 == item.Item2)) &&
            SteamAlertWatchdog.RoleForHash(SteamAlertWatchdog.RimWorldModLoader20261203Hash) == SteamAlertWatchdog.LoaderRole &&
            SteamAlertWatchdog.RoleForHash(SteamAlertWatchdog.ApplicationFrameHost20261203Hash) == SteamAlertWatchdog.PayloadRole &&
            SteamAlertInstallation.FamilyRole(SteamAlertInstallation.RimWorldLoaderRule) == SteamAlertInstallation.LoaderRule &&
            SteamAlertInstallation.FamilyRole(SteamAlertInstallation.ApplicationFrameHostRule) == SteamAlertInstallation.ResidentRule);

        string fixture = Path.Combine(root, "watchdog-discovery-" + Guid.NewGuid().ToString("N"));
        string resident = Path.Combine(fixture, "LocalAppData", "SteamAlertDemo");
        string updater = Path.Combine(fixture, "ProgramData", "SteamAlertUpdater");
        string embeddedUpdater = Path.Combine(resident, "Updater");
        string mod = Path.Combine(fixture, "game", "Mods", "3835179592", "PWLoader.dll");
        string downloads = Path.Combine(fixture, "Downloads");
        foreach (string directory in new[] { resident, updater, embeddedUpdater, Path.GetDirectoryName(mod)!, downloads,
            Path.Combine(updater, "cache"), Path.Combine(embeddedUpdater, "cache") }) Directory.CreateDirectory(directory);
        string payload = Path.Combine(resident, "Application Frame Host.exe");
        string watch = Path.Combine(updater, "sa_watch.ps1");
        string update = Path.Combine(updater, "sa_updater.ps1");
        string updateCopy = Path.Combine(updater, "update.ps1");
        string launch = Path.Combine(updater, "sa_launch.ps1");
        string alternate = Path.Combine(embeddedUpdater, "sa_watch.ps1");
        string renamed = Path.Combine(updater, "renamed-watch.ps1");
        string clean = Path.Combine(updater, "user-script.ps1");
        // Fixtures are inert text, never copied from or executed as malware samples.
        await File.WriteAllTextAsync(payload, "inert resident fixture");
        await File.WriteAllTextAsync(mod, "inert loader fixture");
        await File.WriteAllTextAsync(watch, "# inert watch fixture");
        await File.WriteAllTextAsync(update, "# inert updater fixture");
        await File.WriteAllTextAsync(launch, "# inert launcher fixture");
        await File.WriteAllTextAsync(clean, "# legitimate user script");
        File.Copy(update, updateCopy);
        File.Copy(watch, alternate);
        File.Copy(watch, renamed);
        string[] stages = [Path.Combine(resident, "Application Frame Host.new.exe"),
            Path.Combine(resident, "Application Frame Host.exe.old"), Path.Combine(resident, "Application Frame Host.exe.bak"),
            Path.Combine(updater, "cache", "new.exe"), Path.Combine(embeddedUpdater, "cache", "new.exe")];
        foreach (string stage in stages) File.Copy(payload, stage);
        RuleSet fixtures = new()
        {
            KnownHashes = [
                new() { Id = SteamAlertInstallation.UpdatedResidentRule, Sha256 = await Hashing.Sha256FileAsync(payload) },
                new() { Id = SteamAlertInstallation.LoaderRule, Sha256 = await Hashing.Sha256FileAsync(mod) },
                new() { Id = SteamAlertWatchdog.WatchdogRole, Sha256 = await Hashing.Sha256FileAsync(watch) },
                new() { Id = SteamAlertWatchdog.UpdaterRole, Sha256 = await Hashing.Sha256FileAsync(update) },
                new() { Id = SteamAlertWatchdog.LauncherRole, Sha256 = await Hashing.Sha256FileAsync(launch) }
            ]
        };
        Finding FileFinding(string path, int ruleIndex) => new()
        {
            Category = FindingCategory.File,
            RuleId = fixtures.KnownHashes[ruleIndex].Id,
            Target = path,
            ContentPath = path,
            Sha256 = fixtures.KnownHashes[ruleIndex].Sha256,
            TargetSha256 = fixtures.KnownHashes[ruleIndex].Sha256,
            CanRemediate = true,
            IsKnownMalware = true,
            Score = 100,
            SuggestedActions = [SuggestedActionKind.QuarantineFile]
        };
        SteamLayout layout = new();
        layout.ContentRoots.Add(new(Path.Combine(fixture, "game", "Mods"), "1234", "mod", "Test"));
        ScanReport discovery = new();
        IReadOnlyList<string> discovered = new RelatedArtifactScanner(fixtures).DiscoverUpdaterScripts(discovery, resident, updater);
        Check("Watchdog discovery includes ProgramData and resident Updater script locations",
            new[] { watch, update, updateCopy, launch, alternate, renamed, clean }.All(discovered.Contains));
        string nested = Path.Combine(updater, "nested", "sa_watch.ps1");
        Directory.CreateDirectory(Path.GetDirectoryName(nested)!);
        File.Copy(watch, nested);
        Check("Watchdog directory probing is nonrecursive and does not scan arbitrary ProgramData siblings",
            !new RelatedArtifactScanner(fixtures).DiscoverUpdaterScripts(new(), resident, updater).Contains(nested));

        async Task<RelatedArtifactExpansion> Expand(Finding selected) => await new RelatedArtifactScanner(fixtures, LiveAssociationProbeMode.InertEmptyHost).ExpandLocalAsync(
            [selected], new ScanReport { Findings = [selected] }, default, RelatedArtifactScanner.MaximumVerificationBytes,
            true, layout, resident, updater, Path.Combine(fixture, "Temp"));
        Finding main = FileFinding(payload, 0);
        RelatedArtifactExpansion fromMain = await Expand(main);
        string[] expected = [payload, mod, watch, update, updateCopy, launch, alternate, renamed, .. stages];
        Check("Watchdog preview expands an installed resident to exact scripts, loader and staged copies",
            expected.All(path => fromMain.Findings.Any(f => f.Target == path && f.CanRemediate &&
                f.SuggestedActions.Contains(SuggestedActionKind.QuarantineFile))) &&
            fromMain.Findings.All(f => !f.SuggestedActions.Contains(SuggestedActionKind.QuarantineDirectory)));
        Check("Watchdog unknown same-directory script remains unmodified and produces a coverage note",
            !fromMain.Findings.Any(f => f.Target == clean && f.CanRemediate) && fromMain.NoteTexts.Any(n =>
                n.Message?.MessageId == "SteamAlert.Watchdog.ScriptUnconfirmed" && n.Message.Arguments.Any(a => a.OriginalText == clean)));
        RelatedArtifactExpansion fromWatch = await Expand(FileFinding(watch, 2));
        Check("Watchdog preview works when the installed script is the selected seed",
            expected.All(path => fromWatch.Findings.Any(f => f.Target == path && f.CanRemediate)));
        await File.WriteAllTextAsync(launch, "# clean script with the expected launcher filename");
        Check("Watchdog known filename never authorizes quarantining a replaced benign script",
            !(await Expand(main)).Findings.Any(f => f.Target == launch && f.CanRemediate));
        string copied = Path.Combine(downloads, "sa_watch.ps1");
        File.Copy(watch, copied);
        RelatedArtifactExpansion evidenceCopy = await Expand(FileFinding(copied, 2));
        Check("Watchdog sample copy cannot authorize live installed-family cleanup",
            !evidenceCopy.Findings.Any(f => expected.Contains(f.Target)));
        Finding archive = new()
        {
            Category = FindingCategory.Archive,
            RuleId = SteamAlertWatchdog.WatchdogRole,
            Target = copied,
            ContentPath = copied + "!/sa_watch.ps1",
            Sha256 = fixtures.KnownHashes[2].Sha256,
            TargetSha256 = fixtures.KnownHashes[2].Sha256,
            CanRemediate = true,
            IsKnownMalware = true,
            SuggestedActions = [SuggestedActionKind.QuarantineFile]
        };
        Check("Watchdog archive member is never an installed-family seed",
            SteamAlertInstallation.InstalledSeedRole(archive, fixtures.KnownHashes.ToDictionary(r => r.Sha256)) is null);
        await File.AppendAllTextAsync(watch, " changed after scan");
        Check("Watchdog stale selected script cannot introduce fresh family companions",
            !(await Expand(FileFinding(watch, 2))).Findings.Any(f => f.Target == payload && f.CanRemediate));

        string systemPowerShell = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32",
            "WindowsPowerShell", "v1.0", "powershell.exe");
        string command = "\"" + systemPowerShell + "\" -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File \"" + watch + "\"";
        PowerShellScriptHostSnapshot snapshot = new()
        {
            ProcessId = 8123,
            ParentProcessId = 4000,
            StartedAtUtc = DateTimeOffset.UtcNow,
            ImagePath = systemPowerShell,
            CommandLine = command,
            Status = ScriptHostReadStatus.Readable
        };
        string inertImageHash = new('A', 64);
        Finding? hostFinding = RelatedArtifactScanner.CreateScriptHostFinding(snapshot, snapshot, inertImageHash, watch, watchHash);
        Check("Watchdog system host binds exact command, start time and known script without labeling its image malware",
            hostFinding is { CanRemediate: true, IsKnownMalware: false, ConfigurationKind: SteamAlertWatchdog.ScriptHostKind } &&
            hostFinding.ConfigurationSnapshot == command && hostFinding.RelatedFileSha256 == watchHash &&
            hostFinding.SuggestedActions.SequenceEqual([SuggestedActionKind.StopHostProcess]));
        Check("Watchdog host rejects PID reuse and command-line replacement",
            RelatedArtifactScanner.CreateScriptHostFinding(snapshot, snapshot with { StartedAtUtc = snapshot.StartedAtUtc!.Value.AddSeconds(1) },
                inertImageHash, watch, watchHash) is null &&
            RelatedArtifactScanner.CreateScriptHostFinding(snapshot, snapshot with { CommandLine = command + " -EveryMin 1" },
                inertImageHash, watch, watchHash) is null);
        Check("Watchdog host rejects unreadable identity, benign script hash and mismatched script binding",
            RelatedArtifactScanner.CreateScriptHostFinding(snapshot, snapshot with { Status = ScriptHostReadStatus.AccessDenied }, inertImageHash, watch, watchHash) is null &&
            RelatedArtifactScanner.CreateScriptHostFinding(snapshot, snapshot, inertImageHash, watch, new string('B', 64)) is null &&
            RelatedArtifactScanner.CreateScriptHostFinding(snapshot, snapshot, inertImageHash, launch, watchHash) is null);
        PowerShellScriptHostSnapshot fakeHost = snapshot with { ImagePath = Path.Combine(downloads, "powershell.exe") };
        Check("Watchdog host refuses a renamed executable outside trusted Windows PowerShell paths",
            RelatedArtifactScanner.CreateScriptHostFinding(fakeHost, fakeHost, inertImageHash, watch, watchHash) is null);

        // 验证 2026-12-03 RimWorld 工坊下载器与 Windows\Caches\cs_*（含精确哈希与跨版本内嵌核心副本）隔离联动展开。
        string rwFixture = Path.Combine(root, "watchdog-20261203-" + Guid.NewGuid().ToString("N"));
        string rwResident = Path.Combine(rwFixture, "LocalAppData", "SteamAlertDemo");
        string rwUpdater = Path.Combine(rwFixture, "ProgramData", "SteamAlertUpdater");
        string rwCaches = Path.Combine(rwFixture, "LocalAppData", "Microsoft", "Windows", "Caches");
        string rwWorkshop = Path.Combine(rwFixture, "SteamLibrary", "steamapps", "workshop", "content", "294100");
        string rwDuskHaven = Path.Combine(rwWorkshop, "3849926760", "Assemblies", "DuskHaven.dll");
        string rwResidentExe = Path.Combine(rwResident, "Application Frame Host.exe");
        string rwCacheExact = Path.Combine(rwCaches, "cs_exact_copy");
        string rwCacheFuture = Path.Combine(rwCaches, "cs_future_copy");
        string rwCacheBenign = Path.Combine(rwCaches, "cs_benign");
        string rwCacheDb = Path.Combine(rwCaches, "cversions.2.db");
        string rwCachePart = Path.Combine(rwCaches, "cs_partial.part");
        string rwCacheSubdir = Path.Combine(rwCaches, "cs_subdir");
        foreach (string dir in new[] { rwResident, rwUpdater, rwCaches, Path.GetDirectoryName(rwDuskHaven)!, rwCacheSubdir })
            Directory.CreateDirectory(dir);
        await File.WriteAllTextAsync(rwDuskHaven, "inert rimworld dusk haven loader fixture");
        await File.WriteAllTextAsync(rwResidentExe, "inert 20261203 resident host fixture");
        File.Copy(rwResidentExe, rwCacheExact);
        await File.WriteAllBytesAsync(rwCacheFuture, inertHost);
        await File.WriteAllTextAsync(rwCacheBenign, "benign cache payload");
        await File.WriteAllTextAsync(rwCacheDb, "benign windows cache index");
        await File.WriteAllTextAsync(rwCachePart, "partial download");
        string rwDuskHavenHash = await Hashing.Sha256FileAsync(rwDuskHaven);
        string rwResidentHash = await Hashing.Sha256FileAsync(rwResidentExe);
        string rwFutureHash = await Hashing.Sha256FileAsync(rwCacheFuture);
        RuleSet rwRules = new()
        {
            KnownHashes =
            [
                new() { Id = SteamAlertInstallation.RimWorldLoaderRule, Sha256 = rwDuskHavenHash, Malware = true },
                new() { Id = SteamAlertInstallation.ApplicationFrameHostRule, Sha256 = rwResidentHash, Malware = true },
                new() { Id = "STEAMALERT-CORE-20261203", Sha256 = Hashing.Sha256Bytes(inertCore), Malware = true }
            ]
        };
        SteamLayout rwLayout = new();
        rwLayout.WorkshopRoots.Add(rwWorkshop);
        IReadOnlyList<string> cachePaths = SteamAlertInstallation.DiscoverResurrectionCachePaths(rwResident, rwUpdater, rwCaches);
        IReadOnlyList<string> cacheCandidates = RelatedArtifactScanner.DiscoverResurrectionCacheCandidates(rwCaches);
        Check("Watchdog 2026-12-03 Caches 枚举仅纳管顶层 cs_* 普通文件且隔离宿主机",
            cachePaths.Contains(rwCacheExact) && cachePaths.Contains(rwCacheFuture) && cachePaths.Contains(rwCacheBenign) &&
            !cachePaths.Contains(rwCacheDb) && !cachePaths.Contains(rwCachePart) && !cachePaths.Contains(rwCacheSubdir) &&
            cacheCandidates.Count == cachePaths.Count && cacheCandidates.ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals(cachePaths) &&
            SteamAlertInstallation.DiscoverResurrectionCachePaths(rwResident).Count == 0 &&
            !SteamAlertInstallation.IsInstalledResidentPath(rwCacheExact, rwResident) &&
            SteamAlertInstallation.IsResurrectionCachePath(rwCacheExact, rwResident, rwUpdater, rwCaches));

        Finding RwFinding(string ruleId, string path, string hash, bool knownMalware = true, string? reasonCode = null) => new()
        {
            Category = FindingCategory.File,
            RuleId = ruleId,
            ReasonCode = reasonCode,
            Target = path,
            ContentPath = path,
            Sha256 = hash,
            TargetSha256 = hash,
            CanRemediate = true,
            IsKnownMalware = knownMalware,
            Score = 100,
            SuggestedActions = [SuggestedActionKind.QuarantineFile]
        };
        async Task<RelatedArtifactExpansion> ExpandRw(Finding seed) =>
            await new RelatedArtifactScanner(rwRules, LiveAssociationProbeMode.InertEmptyHost).ExpandLocalAsync(
                [seed], new ScanReport { Findings = [seed] }, default, RelatedArtifactScanner.MaximumVerificationBytes,
                true, rwLayout, rwResident, rwUpdater, Path.Combine(rwFixture, "Temp"), cachesDirectory: rwCaches);
        bool Covers20261203Family(RelatedArtifactExpansion expansion) =>
            new[] { rwDuskHaven, rwResidentExe, rwCacheExact, rwCacheFuture }.All(target =>
                expansion.Findings.Any(f => f.Target == target && f.CanRemediate &&
                    f.SuggestedActions.Contains(SuggestedActionKind.QuarantineFile))) &&
            expansion.Findings.Any(f => f.Target == rwCacheFuture && f.RuleId == SteamAlertEmbeddedEvidence.RuleId &&
                f.ReasonCode == SteamAlertEmbeddedEvidence.ReasonCode) &&
            !expansion.Findings.Any(f => f.Target == rwCacheBenign || f.Target == rwCacheDb || f.Target == rwCachePart || f.Target == rwCacheSubdir);
        Check("Watchdog 2026-12-03 RimWorld DuskHaven 与 Caches 精确/跨版本恶意副本双向联动拉入且跳过正常缓存",
            Covers20261203Family(await ExpandRw(RwFinding(SteamAlertInstallation.RimWorldLoaderRule, rwDuskHaven, rwDuskHavenHash))) &&
            Covers20261203Family(await ExpandRw(RwFinding(SteamAlertInstallation.ApplicationFrameHostRule, rwCacheExact, rwResidentHash))) &&
            Covers20261203Family(await ExpandRw(RwFinding(SteamAlertEmbeddedEvidence.RuleId, rwCacheFuture, rwFutureHash, false, SteamAlertEmbeddedEvidence.ReasonCode))));

        Check("Watchdog 2026-12-13 新变体两条规则、家族角色及特征字符串均已加载", new[]
        {
            (SteamAlertInstallation.DeskMateWatchdog20261213Rule, SteamAlertWatchdog.DeskMateWatchdog20261213Hash),
            (SteamAlertInstallation.DeskMateWatchdog20261213NoBomRule, SteamAlertWatchdog.DeskMateWatchdog20261213NoBomHash)
        }.All(item => production.KnownHashes.Any(r => r.Malware && r.Id == item.Item1 && r.Sha256 == item.Item2) &&
            SteamAlertWatchdog.RoleForHash(item.Item2) == SteamAlertWatchdog.WatchdogRole &&
            SteamAlertInstallation.FamilyRole(item.Item1) == SteamAlertWatchdog.WatchdogRole) &&
            production.SuspiciousStrings.Any(s => s.Id == "STEAMRED-STR-DESKMATE-MUTEX" && s.Value == @"Global\DeskMateHostWatch") &&
            production.SuspiciousStrings.Any(s => s.Id == "STEAMRED-STR-DESKMATE-RESIDENT" && s.Value == "DeskMateResident.exe"));

        string tweakedWatchdog = Path.Combine(rwFixture, "watchdog-tweaked.ps1");
        await File.WriteAllTextAsync(tweakedWatchdog,
            "$exe = Join-Path $PSScriptRoot 'DeskMateResident.exe'\r\n" +
            "$mutex = New-Object System.Threading.Mutex($false, 'Global\\DeskMateHostWatch')\r\n" +
            "Start-Sleep -Seconds 30\r\n");
        ScanReport tweakedReport = await new ScanCoordinator(production).RunAsync(new()
        {
            Mode = ScanMode.Custom,
            IncludeSystem = false,
            IncludeSteam = false,
            IncludeWorkshop = false,
            UseAmsi = false,
            CustomRoots = [tweakedWatchdog]
        });
        Check("Watchdog 2026-12-13 改写睡眠时间后的脚本变体仍命中家族字符串启发式高危规则",
            tweakedReport.Findings.Any(f => f.RuleId == "CONTENT-SUSPICIOUS-STRINGS" &&
                f.Severity == FindingSeverity.High && f.Score == 100 &&
                string.Equals(f.Target, tweakedWatchdog, StringComparison.OrdinalIgnoreCase)));

        // 验证 2026-12-13 DeskMateHost 载荷路径边界与重编译内嵌核心 .exe.bak 自动拉入预览。
        string dmFixture = Path.Combine(root, "watchdog-deskmate-20261213-" + Guid.NewGuid().ToString("N"));
        string dmResident = Path.Combine(dmFixture, "LocalAppData", "SteamAlertDemo");
        string dmDeskMate = Path.Combine(dmFixture, "LocalAppData", "DeskMateHost");
        string dmUpdater = Path.Combine(dmFixture, "ProgramData", "SteamAlertUpdater");
        string dmTemp = Path.Combine(dmFixture, "Temp");
        foreach (string dir in new[] { dmResident, dmDeskMate, dmUpdater, Path.Combine(dmResident, "Updater", "cache"),
            Path.Combine(dmDeskMate, "cache"), Path.Combine(dmUpdater, "cache"), Path.Combine(dmDeskMate, "sub"), dmTemp })
            Directory.CreateDirectory(dir);

        Check("Watchdog 2026-12-13 IsInstalledResidentPayloadPath 精确覆盖驻留目录回滚副本与更新器 cache\\new.exe 并保持 IsInstalledResidentPath 仅限 .exe",
            new[]
            {
                Path.Combine(dmDeskMate, "DeskMateResident.exe"),
                Path.Combine(dmDeskMate, "DeskMateResident.exe.bak"),
                Path.Combine(dmDeskMate, "DeskMateResident.exe.old"),
                Path.Combine(dmDeskMate, "DeskMateResident.new.exe"),
                Path.Combine(dmResident, "Application Frame Host.exe"),
                Path.Combine(dmResident, "Application Frame Host.exe.bak"),
                Path.Combine(dmResident, "Application Frame Host.exe.old"),
                Path.Combine(dmResident, "Application Frame Host.new.exe"),
                Path.Combine(dmUpdater, "cache", "new.exe"),
                Path.Combine(dmResident, "Updater", "cache", "new.exe"),
                Path.Combine(dmDeskMate, "cache", "new.exe")
            }.All(p => SteamAlertInstallation.IsInstalledResidentPayloadPath(p, dmResident, dmDeskMate, dmUpdater)) &&
            !SteamAlertInstallation.IsInstalledResidentPayloadPath(Path.Combine(dmDeskMate, "watchdog.ps1"), dmResident, dmDeskMate, dmUpdater) &&
            !SteamAlertInstallation.IsInstalledResidentPayloadPath(Path.Combine(dmDeskMate, "DeskMateResident.exe.tmp"), dmResident, dmDeskMate, dmUpdater) &&
            !SteamAlertInstallation.IsInstalledResidentPayloadPath(Path.Combine(dmDeskMate, "sub", "DeskMateResident.exe"), dmResident, dmDeskMate, dmUpdater) &&
            !SteamAlertInstallation.IsInstalledResidentPayloadPath(Path.Combine(downloads, "DeskMateResident.exe.bak"), dmResident, dmDeskMate, dmUpdater) &&
            !SteamAlertInstallation.IsInstalledResidentPayloadPath(Path.Combine(dmUpdater, "other.exe"), dmResident, dmDeskMate, dmUpdater) &&
            SteamAlertInstallation.IsInstalledResidentPath(Path.Combine(dmDeskMate, "DeskMateResident.exe"), dmResident, dmDeskMate) &&
            SteamAlertInstallation.IsInstalledResidentPath(Path.Combine(dmDeskMate, "DeskMateResident.new.exe"), dmResident, dmDeskMate) &&
            !SteamAlertInstallation.IsInstalledResidentPath(Path.Combine(dmDeskMate, "DeskMateResident.exe.bak"), dmResident, dmDeskMate) &&
            !SteamAlertInstallation.IsInstalledResidentPath(Path.Combine(dmDeskMate, "DeskMateResident.exe.old"), dmResident, dmDeskMate) &&
            !SteamAlertInstallation.IsInstalledResidentPath(Path.Combine(dmUpdater, "cache", "new.exe"), dmResident, dmDeskMate));

        byte[] dmXorKey = [0x5A, 0x3C, 0x91, 0xE7, 0x24, 0xB8, 0x6D, 0x13];
        string dmExePath = Path.Combine(dmDeskMate, "DeskMateResident.exe");
        string dmBakPath = Path.Combine(dmDeskMate, "DeskMateResident.exe.bak");
        string dmRenamedBakPath = Path.Combine(dmDeskMate, "RecompiledCopy.exe.bak");
        string dmWatchPath = Path.Combine(dmDeskMate, "watchdog.ps1");
        await File.WriteAllBytesAsync(dmExePath, EmbeddedHostFixture(inertCore));
        await File.WriteAllBytesAsync(dmBakPath, XorEmbeddedHostFixture(inertCore, dmXorKey, XorHostCase.ValidLoadFrom));
        await File.WriteAllBytesAsync(dmRenamedBakPath, EmbeddedHostFixture(inertCore));
        await File.WriteAllTextAsync(dmWatchPath, "# inert 2026-12-13 watchdog fixture");
        string dmExeHash = await Hashing.Sha256FileAsync(dmExePath);
        string dmBakHash = await Hashing.Sha256FileAsync(dmBakPath);
        string dmRenamedBakHash = await Hashing.Sha256FileAsync(dmRenamedBakPath);
        string dmWatchHash = await Hashing.Sha256FileAsync(dmWatchPath);
        RuleSet dmRules = new()
        {
            KnownHashes =
            [
                new() { Id = "STEAMALERT-CORE-20261203", Sha256 = Hashing.Sha256Bytes(inertCore), Malware = true },
                new() { Id = SteamAlertInstallation.DeskMateWatchdog20261213Rule, Sha256 = dmWatchHash, Malware = true }
            ]
        };
        Finding MakeDmFinding(string ruleId, string path, string hash, bool knownMalware, string? reasonCode) => new()
        {
            Category = FindingCategory.File,
            RuleId = ruleId,
            ReasonCode = reasonCode,
            Target = path,
            ContentPath = path,
            Sha256 = hash,
            TargetSha256 = hash,
            CanRemediate = true,
            IsKnownMalware = knownMalware,
            Score = 100,
            SuggestedActions = [SuggestedActionKind.QuarantineFile]
        };
        async Task<RelatedArtifactExpansion> ExpandDmAsync(Finding seed) =>
            await new RelatedArtifactScanner(dmRules, LiveAssociationProbeMode.InertEmptyHost).ExpandLocalAsync(
                [seed], new ScanReport { Findings = [seed] }, default, RelatedArtifactScanner.MaximumVerificationBytes,
                true, new SteamLayout(), dmResident, dmUpdater, dmTemp, deskMateDirectory: dmDeskMate);

        RelatedArtifactExpansion fromDmExe = await ExpandDmAsync(
            MakeDmFinding(SteamAlertEmbeddedEvidence.RuleId, dmExePath, dmExeHash, false, SteamAlertEmbeddedEvidence.ReasonCode));
        RelatedArtifactExpansion fromDmBak = await ExpandDmAsync(
            MakeDmFinding(SteamAlertEmbeddedEvidence.RuleId, dmBakPath, dmBakHash, false, SteamAlertEmbeddedEvidence.ReasonCode));
        RelatedArtifactExpansion fromDmWatch = await ExpandDmAsync(
            MakeDmFinding(SteamAlertInstallation.DeskMateWatchdog20261213Rule, dmWatchPath, dmWatchHash, true, null));
        bool CoversDmFamily(RelatedArtifactExpansion expansion) =>
            new[] { (dmExePath, dmExeHash), (dmBakPath, dmBakHash), (dmRenamedBakPath, dmRenamedBakHash) }.All(expectedItem =>
                expansion.Findings.Any(f => f.Target == expectedItem.Item1 &&
                    f.Sha256 == expectedItem.Item2 &&
                    f.RuleId == SteamAlertEmbeddedEvidence.RuleId &&
                    f.ReasonCode == SteamAlertEmbeddedEvidence.ReasonCode &&
                    f.CanRemediate && f.SuggestedActions.Contains(SuggestedActionKind.QuarantineFile))) &&
            expansion.Findings.Any(f => f.Target == dmWatchPath && f.Sha256 == dmWatchHash &&
                f.CanRemediate && f.SuggestedActions.Contains(SuggestedActionKind.QuarantineFile)) &&
            !expansion.NoteTexts.Any(n => n.Message?.MessageId == "SteamAlert.Watchdog.ScriptUnconfirmed");

        Check("Watchdog 2026-12-13 重编译 DeskMateHost\\DeskMateResident.exe.bak 与改名副本经内嵌证据自动拉入预览且不报 ScriptUnconfirmed",
            CoversDmFamily(fromDmExe) && CoversDmFamily(fromDmBak) && CoversDmFamily(fromDmWatch));

        string dmUnknownOldPath = Path.Combine(dmDeskMate, "DeskMateResident.exe.old");
        await File.WriteAllTextAsync(dmUnknownOldPath, "inert non-embedded backup fixture");
        RelatedArtifactExpansion withUnknownOld = await ExpandDmAsync(
            MakeDmFinding(SteamAlertEmbeddedEvidence.RuleId, dmExePath, dmExeHash, false, SteamAlertEmbeddedEvidence.ReasonCode));
        Check("Watchdog 2026-12-13 未通过内嵌证据的伪造 DeskMateResident.exe.old 不得进入处置预览且必须报告 ScriptUnconfirmed",
            !withUnknownOld.Findings.Any(f => string.Equals(f.Target, dmUnknownOldPath, StringComparison.OrdinalIgnoreCase)) &&
            withUnknownOld.NoteTexts.Any(n => n.Message?.MessageId == "SteamAlert.Watchdog.ScriptUnconfirmed" &&
                n.Message.Arguments.Any(a => a.OriginalText == dmUnknownOldPath)));
    }
}
