using System.IO;
using System.Text;
using SteamSentinel.Broker;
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
    private const string V053BuiltInResident20261213Hash = "11A80486B230171222159F4DC2F802F0AD839BE3CCD4F9692E227975E05960BD";
    private const string V053BuiltInCore20261213Hash = "A574F8D245C7BCE651655B69C944B672E770BDF62CFC5DD4821149423F82A04E";

    /// <summary>
    /// v0.5.3 规则更新、0.5.2 OTA 声明式角色映射兼容、规划层 3 处动态规则、
    /// SteamAlertClosurePreflight 全量阻塞收齐、systray.exe 占位豁免、BENIGN-CLEARED 放行、
    /// 整批暂停不拆 C 桶及 User Pinned\TaskBar 快捷方式原地等长净化自检。
    /// 全程仅使用惰性合成文件与内存夹具，零外网依赖、零明文恶意样本依赖。
    /// </summary>
    private static async Task TestV053RulesAndClosureAsync(string root)
    {
        string work = Path.Combine(root, "v053-rules-closure-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(work);
        try
        {
            TestV053BuiltIn20261213Rules();
            await TestV053OtaRoleMappingCompatibilityAsync(work);
            await TestV053DynamicPlanningAndUncheckedShellAsync(work);
            await TestV053PreflightMultiBlockerSystrayBenignAndWholeBatchAsync(work);
            await TestV053TaskBarPinnedShortcutInPlaceRepairAsync(work);
        }
        finally
        {
            try
            {
                if (Directory.Exists(work))
                    Directory.Delete(work, recursive: true);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    private static RuleSet V053CloneRules(
        RuleSet source,
        IEnumerable<HashRule>? extraHashes = null,
        IEnumerable<DeclarativeFamilyDefinition>? extraFamilies = null,
        List<DeclarativeFamilyDefinition>? replaceFamilies = null) => new()
        {
            SchemaVersion = source.SchemaVersion,
            Version = source.Version,
            PublishedAtUtc = source.PublishedAtUtc,
            KnownHashes = [.. source.KnownHashes, .. extraHashes ?? []],
            KnownDomains = [.. source.KnownDomains],
            KnownProcessNames = [.. source.KnownProcessNames],
            KnownRunValueNames = [.. source.KnownRunValueNames],
            KnownTaskNames = [.. source.KnownTaskNames],
            KnownPathTemplates = [.. source.KnownPathTemplates],
            SuspiciousStrings = [.. source.SuspiciousStrings],
            SteamInjectionNames = [.. source.SteamInjectionNames],
            DangerousExtensions = [.. source.DangerousExtensions],
            ArchiveExtensions = [.. source.ArchiveExtensions],
            RevokedRuleIds = [.. source.RevokedRuleIds],
            Families = replaceFamilies is not null
                ? [.. replaceFamilies]
                : [.. source.Families, .. extraFamilies ?? []],
            VerifiedSteamBinaryHashes = [.. source.VerifiedSteamBinaryHashes],
            KnownLocalCaHints = [.. source.KnownLocalCaHints]
        };

    private static RemediationAction V053MakeQuarantineAction(string path, string hash, string? proofRuleId = null) => new()
    {
        Type = RemediationActionType.QuarantineFile,
        Target = path,
        ExpectedSha256 = hash,
        ContentEvidenceRuleId = proofRuleId,
        IsKnownMalware = proofRuleId is null,
        ConfidenceScore = 100
    };

    private static bool V053RejectsClosure(Action action, out Exception? caught)
    {
        try
        {
            action();
            caught = null;
            return false;
        }
        catch (Exception ex) when (ex is ClosureBlockedException or InvalidOperationException or UnauthorizedAccessException or IOException)
        {
            caught = ex;
            return true;
        }
    }

    private static void TestV053BuiltIn20261213Rules()
    {
        RuleSet builtIn = RuleLoader.LoadEmbedded();
        HashRule? residentRule = builtIn.KnownHashes.FirstOrDefault(r => r.Id == "STEAMALERT-RESIDENT-20261213");
        HashRule? coreRule = builtIn.KnownHashes.FirstOrDefault(r => r.Id == "STEAMALERT-CORE-20261213");
        DeclarativeFamilyDefinition? deskMateFamily = builtIn.Families.FirstOrDefault(f => f.FamilyId == "STEAMALERT-DESKMATE-20261213");

        bool residentOk = residentRule is { Malware: true, Severity: FindingSeverity.Critical } &&
            residentRule.Sha256.Equals(V053BuiltInResident20261213Hash, StringComparison.OrdinalIgnoreCase) &&
            residentRule.LabelMessage?.MessageId == "Rule.STEAMALERT-RESIDENT-20261213.label" &&
            residentRule.EvidenceMessage?.MessageId == "Rule.STEAMALERT-RESIDENT-20261213.evidence";

        bool coreOk = coreRule is { Malware: true, Severity: FindingSeverity.Critical } &&
            coreRule.Sha256.Equals(V053BuiltInCore20261213Hash, StringComparison.OrdinalIgnoreCase) &&
            coreRule.LabelMessage?.MessageId == "Rule.STEAMALERT-CORE-20261213.label" &&
            coreRule.EvidenceMessage?.MessageId == "Rule.STEAMALERT-CORE-20261213.evidence";

        bool familyOk = deskMateFamily is not null &&
            deskMateFamily.RoleMappings.TryGetValue("STEAMALERT-RESIDENT-20261213", out string? mappedRole) &&
            string.Equals(mappedRole, "RESIDENT", StringComparison.OrdinalIgnoreCase) &&
            SteamAlertInstallation.NormalizeRole(mappedRole) == SteamAlertInstallation.ResidentRule &&
            deskMateFamily.ResidentDirectoryTemplates.Contains(@"%LOCALAPPDATA%\DeskMate", StringComparer.OrdinalIgnoreCase) &&
            deskMateFamily.ResidentDirectoryTemplates.Contains(@"%APPDATA%\DeskMate", StringComparer.OrdinalIgnoreCase);

        Check("V053 内置规则版本升级至 2026.12.23.1 且保持 Schema v3 兼容 0.5.2",
            builtIn.SchemaVersion == "3" && builtIn.Version == "2026.12.23.1");
        Check("V053 内置规则包含 STEAMALERT-RESIDENT-20261213 与 STEAMALERT-CORE-20261213 精确哈希及资源键",
            residentOk && coreOk);
        Check("V053 内置 families 含 STEAMALERT-DESKMATE-20261213 显式映射 RESIDENT 及 DeskMate 目录模板",
            familyOk &&
            SteamAlertInstallation.RoleForHash(V053BuiltInResident20261213Hash, builtIn) == SteamAlertWatchdog.PayloadRole);
    }

    private static async Task TestV053OtaRoleMappingCompatibilityAsync(string work)
    {
        // 使用自造规则 ID + 惰性样本哈希模拟 0.5.2 OTA 规则包，避免命中 0.5.3 内置常量。
        string otaRoot = Path.Combine(work, "ota-compat");
        string localAppData = Path.Combine(otaRoot, "LocalAppData");
        string declDir = Path.Combine(localAppData, "DeskMateOtaSynth");
        string residentDir = Path.Combine(otaRoot, "SteamAlertDemo");
        string deskMateDir = Path.Combine(otaRoot, "DeskMateHost");
        string updaterDir = Path.Combine(otaRoot, "SteamAlertUpdater");
        string cachesDir = Path.Combine(otaRoot, "Caches");
        foreach (string dir in new[] { declDir, residentDir, deskMateDir, updaterDir, cachesDir })
            Directory.CreateDirectory(dir);

        string otaResidentPath = Path.Combine(declDir, "DeskMateSynth.exe");
        string otaWatchPath = Path.Combine(deskMateDir, "watchdog.ps1");
        await File.WriteAllTextAsync(otaResidentPath, "inert v053 ota synthetic resident fixture; never executed");
        await File.WriteAllTextAsync(otaWatchPath, "# inert v053 ota watchdog fixture");

        string otaResidentHash = await Hashing.Sha256FileAsync(otaResidentPath);
        string otaWatchFull = Path.GetFullPath(otaWatchPath);
        const string synthRuleId = "STEAMALERT-RESIDENT-SYNTH-OTA-V053";

        RuleSet builtIn = RuleLoader.LoadEmbedded();
        HashRule synthHashRule = new()
        {
            Id = synthRuleId,
            Sha256 = otaResidentHash,
            Label = "Synthetic OTA Resident Fixture",
            Severity = FindingSeverity.Critical,
            Malware = true,
            Remediable = true
        };

        DeclarativeFamilyDefinition familyWithoutMapping = new()
        {
            FamilyId = "FAM-SYNTH-OTA-NOMAP",
            ResidentDirectoryTemplates = [@"%LOCALAPPDATA%\DeskMateOtaSynth"],
            UpdaterDirectoryTemplates = [],
            BackupExtensions = [],
            WatchdogRequiredTokens = [],
            RoleMappings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        };
        DeclarativeFamilyDefinition familyWithMapping = new()
        {
            FamilyId = "FAM-SYNTH-OTA-MAPPED",
            ResidentDirectoryTemplates = [@"%LOCALAPPDATA%\DeskMateOtaSynth"],
            UpdaterDirectoryTemplates = [],
            BackupExtensions = [],
            WatchdogRequiredTokens = [],
            RoleMappings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [synthRuleId] = "RESIDENT"
            }
        };

        RuleSet rulesMissingRole = V053CloneRules(builtIn, extraHashes: [synthHashRule], replaceFamilies: [familyWithoutMapping]);
        RuleSet rulesWithRole = V053CloneRules(builtIn, extraHashes: [synthHashRule], replaceFamilies: [familyWithMapping]);
        RuleLoader.Validate(rulesMissingRole);
        RuleLoader.Validate(rulesWithRole);

        Check("V053 0.5.2 OTA 兼容：缺失 roleMappings 时 RoleForHash 返回 null，补齐 RESIDENT 后识别为 PayloadRole",
            SteamAlertWatchdog.RoleForHash(otaResidentHash) is null &&
            SteamAlertInstallation.RoleForHash(otaResidentHash, rulesMissingRole) is null &&
            !SteamAlertInstallation.IsFamilyHash(otaResidentHash, rulesMissingRole) &&
            SteamAlertInstallation.RoleForHash(otaResidentHash, rulesWithRole) == SteamAlertWatchdog.PayloadRole &&
            SteamAlertInstallation.IsFamilyHash(otaResidentHash, rulesWithRole));

        Dictionary<string, string> overrides = new(StringComparer.OrdinalIgnoreCase)
        {
            ["%LOCALAPPDATA%"] = localAppData
        };
        Func<string, string?> hashOverride = path => string.Equals(path, otaWatchFull, StringComparison.OrdinalIgnoreCase)
            ? SteamAlertWatchdog.DeskMateWatchdog20261213Hash
            : null;

        SteamAlertClosureTestEnvironment MakeEnv(RuleSet familyRules) => new()
        {
            ResidentDirectory = residentDir,
            UpdaterDirectory = updaterDir,
            DeskMateDirectory = deskMateDir,
            CachesDirectory = cachesDir,
            FamilyRules = familyRules,
            DeclarativeFolderOverrides = overrides,
            RunEntries = [],
            ScriptHosts = [],
            CmdHosts = [],
            FileHashOverride = hashOverride,
            SkipLiveProcessProbe = true
        };

        BrokerEngine broker = new(new FixtureTrustStore(null), new FixtureIncidentStateSecurity(), new SteamProcessController(), new SteamLayout());
        RemediationAction qWatch = V053MakeQuarantineAction(otaWatchPath, SteamAlertWatchdog.DeskMateWatchdog20261213Hash);
        RemediationAction qResident = V053MakeQuarantineAction(otaResidentPath, otaResidentHash);
        RemediationPlan completePlan = new() { Actions = [qWatch, qResident] };
        RemediationPlan watchOnlyPlan = new() { Actions = [qWatch] };

        bool missingRoleRejected = V053RejectsClosure(
            () => broker.ValidateSteamAlertClosureForTesting(completePlan, MakeEnv(rulesMissingRole)),
            out Exception? missingRoleEx);
        bool mappedCompletePasses = !V053RejectsClosure(
            () => broker.ValidateSteamAlertClosureForTesting(completePlan, MakeEnv(rulesWithRole)),
            out _);
        bool mappedOmittedRejected = V053RejectsClosure(
            () => broker.ValidateSteamAlertClosureForTesting(watchOnlyPlan, MakeEnv(rulesWithRole)),
            out _);

        Check("V053 0.5.2 OTA 兼容：缺失 roleMappings 时 Broker 闭合必拒，补齐 RESIDENT 映射后完整计划通过且漏项仍阻断",
            missingRoleRejected &&
            missingRoleEx is not null &&
            missingRoleEx.Message.Contains("[closure.", StringComparison.Ordinal) &&
            mappedCompletePasses &&
            mappedOmittedRejected);
    }

    private static async Task TestV053DynamicPlanningAndUncheckedShellAsync(string work)
    {
        string dynRoot = Path.Combine(work, "dynamic-planning");
        string localAppData = Path.Combine(dynRoot, "LocalAppData");
        string dynResidentDir = Path.Combine(localAppData, "DynDeskMateV053");
        string dynUpdaterDir = Path.Combine(dynResidentDir, "Updater");
        string steamRoot = Path.Combine(dynRoot, "Steam");
        string unrelatedDir = Path.Combine(dynRoot, "Unrelated");
        foreach (string dir in new[] { dynResidentDir, dynUpdaterDir, steamRoot, unrelatedDir })
            Directory.CreateDirectory(dir);

        string seedResidentPath = Path.Combine(dynResidentDir, "Application Frame Host.exe");
        string dynResidentPath = Path.Combine(dynResidentDir, "DeskMate.exe");
        string dynWatchPath = Path.Combine(dynUpdaterDir, "dyn_watch.ps1");
        string unrelatedPath = Path.Combine(unrelatedDir, "other-known.bin");
        string steamExePath = Path.Combine(steamRoot, "steam.exe");
        string steamCfgPath = Path.Combine(steamRoot, "steam.cfg");

        await File.WriteAllTextAsync(seedResidentPath, "inert seed resident host fixture");
        await File.WriteAllTextAsync(dynResidentPath, "inert dynamic resident thin-shell fixture");
        await File.WriteAllTextAsync(dynWatchPath, "# inert dynamic watchdog script fixture");
        await File.WriteAllTextAsync(unrelatedPath, "inert unrelated malware fixture");
        await File.WriteAllTextAsync(steamExePath, "inert steam exe fixture");
        await File.WriteAllTextAsync(steamCfgPath, "BootStrapperInhibitAll=1\r\nBootStrapperForceSelfUpdate=0\r\n");

        string seedResHash = await Hashing.Sha256FileAsync(seedResidentPath);
        string dynResHash = await Hashing.Sha256FileAsync(dynResidentPath);
        string dynWatchHash = await Hashing.Sha256FileAsync(dynWatchPath);
        string unrelatedHash = await Hashing.Sha256FileAsync(unrelatedPath);

        const string dynResRuleId = "STEAMALERT-DYN-RESIDENT-V053";
        const string dynWatchRuleId = "STEAMALERT-DYN-WATCHDOG-V053";
        const string unrelatedRuleId = "UNRELATED-FIXTURE-V053";

        RuleSet builtIn = RuleLoader.LoadEmbedded();
        RuleSet builtInWithoutSeedId = new()
        {
            SchemaVersion = builtIn.SchemaVersion,
            Version = builtIn.Version,
            PublishedAtUtc = builtIn.PublishedAtUtc,
            KnownHashes = builtIn.KnownHashes
                .Where(r => !r.Id.Equals(SteamAlertInstallation.DeskMateResidentRule, StringComparison.OrdinalIgnoreCase))
                .ToList(),
            KnownDomains = [.. builtIn.KnownDomains],
            KnownProcessNames = [.. builtIn.KnownProcessNames],
            KnownRunValueNames = [.. builtIn.KnownRunValueNames],
            KnownTaskNames = [.. builtIn.KnownTaskNames],
            KnownPathTemplates = [.. builtIn.KnownPathTemplates],
            SuspiciousStrings = [.. builtIn.SuspiciousStrings],
            SteamInjectionNames = [.. builtIn.SteamInjectionNames],
            DangerousExtensions = [.. builtIn.DangerousExtensions],
            ArchiveExtensions = [.. builtIn.ArchiveExtensions],
            RevokedRuleIds = [.. builtIn.RevokedRuleIds],
            Families = [.. builtIn.Families],
            VerifiedSteamBinaryHashes = [.. builtIn.VerifiedSteamBinaryHashes],
            KnownLocalCaHints = [.. builtIn.KnownLocalCaHints]
        };
        DeclarativeFamilyDefinition dynFamily = new()
        {
            FamilyId = "FAM-V053-DYNAMIC-CHAIN",
            ResidentDirectoryTemplates = [@"%LOCALAPPDATA%\DynDeskMateV053"],
            UpdaterDirectoryTemplates = [],
            BackupExtensions = [],
            WatchdogRequiredTokens = [],
            RoleMappings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [dynResRuleId] = "RESIDENT",
                [dynWatchRuleId] = "WATCHDOG"
            }
        };
        RuleSet dynRules = V053CloneRules(
            builtInWithoutSeedId,
            extraHashes:
            [
                new HashRule { Id = SteamAlertInstallation.DeskMateResidentRule, Sha256 = seedResHash, Label = "SeedResident", Severity = FindingSeverity.Critical, Malware = true, Remediable = true },
                new HashRule { Id = dynResRuleId, Sha256 = dynResHash, Label = "DynResident", Severity = FindingSeverity.Critical, Malware = true, Remediable = true },
                new HashRule { Id = dynWatchRuleId, Sha256 = dynWatchHash, Label = "DynWatchdog", Severity = FindingSeverity.Critical, Malware = true, Remediable = true },
                new HashRule { Id = unrelatedRuleId, Sha256 = unrelatedHash, Label = "Unrelated", Severity = FindingSeverity.High, Malware = true, Remediable = true }
            ],
            replaceFamilies: [dynFamily]);
        RuleLoader.Validate(dynRules);

        // 1. RemediationDependencies.IsSteamAlertChainAction(action, rules) + Groups/AssignAndOrder 动态识别
        RemediationAction dynResAction = V053MakeQuarantineAction(dynResidentPath, dynResHash);
        RemediationAction dynWatchAction = V053MakeQuarantineAction(dynWatchPath, dynWatchHash);
        RemediationAction unrelatedAction = V053MakeQuarantineAction(unrelatedPath, unrelatedHash);

        List<RemediationAction> ordered = [dynResAction, unrelatedAction, dynWatchAction];
        RemediationDependencies.AssignAndOrder(ordered, dynRules);
        List<List<RemediationAction>> depGroups = RemediationDependencies.Groups([dynResAction, dynWatchAction, unrelatedAction], dynRules);

        Check("V053 规划层 RemediationDependencies(action, rules) 识别动态家族角色并先删守护脚本后删宿主",
            !RemediationDependencies.IsSteamAlertChainAction(dynResAction) &&
            !RemediationDependencies.IsSteamAlertChainAction(dynWatchAction) &&
            RemediationDependencies.IsSteamAlertChainAction(dynResAction, dynRules) &&
            RemediationDependencies.IsSteamAlertChainAction(dynWatchAction, dynRules) &&
            !RemediationDependencies.IsSteamAlertChainAction(unrelatedAction, dynRules) &&
            depGroups.Count == 2 &&
            depGroups.Any(g => g.Count == 2 && g.Contains(dynResAction) && g.Contains(dynWatchAction)) &&
            ordered.IndexOf(dynWatchAction) < ordered.IndexOf(dynResAction) &&
            dynResAction.DependsOnActionIds.Contains(dynWatchAction.ActionId));

        // 2. RemediationBatchPlanner.DependencyGroups(findings, rules) 动态聚组
        Finding fDynRes = new()
        {
            Id = "v053-dyn-res",
            RuleId = dynResRuleId,
            Category = FindingCategory.File,
            Severity = FindingSeverity.Critical,
            Score = 100,
            Target = dynResidentPath,
            ContentPath = dynResidentPath,
            Sha256 = dynResHash,
            TargetSha256 = dynResHash,
            IsKnownMalware = true,
            CanRemediate = true,
            SuggestedActions = [SuggestedActionKind.QuarantineFile]
        };
        Finding fDynWatch = new()
        {
            Id = "v053-dyn-watch",
            RuleId = dynWatchRuleId,
            Category = FindingCategory.File,
            Severity = FindingSeverity.Critical,
            Score = 100,
            Target = dynWatchPath,
            ContentPath = dynWatchPath,
            Sha256 = dynWatchHash,
            TargetSha256 = dynWatchHash,
            IsKnownMalware = true,
            CanRemediate = true,
            SuggestedActions = [SuggestedActionKind.QuarantineFile]
        };
        Finding fUnrelated = new()
        {
            Id = "v053-dyn-unrelated",
            RuleId = unrelatedRuleId,
            Category = FindingCategory.File,
            Severity = FindingSeverity.High,
            Score = 80,
            Target = unrelatedPath,
            ContentPath = unrelatedPath,
            Sha256 = unrelatedHash,
            TargetSha256 = unrelatedHash,
            IsKnownMalware = true,
            CanRemediate = true,
            SuggestedActions = [SuggestedActionKind.QuarantineFile]
        };

        List<Finding[]> legacyGroups = RemediationBatchPlanner.DependencyGroups([fDynRes, fDynWatch, fUnrelated]);
        List<Finding[]> dynamicGroups = RemediationBatchPlanner.DependencyGroups([fDynRes, fDynWatch, fUnrelated], dynRules);
        Check("V053 规划层 RemediationBatchPlanner.DependencyGroups(findings, rules) 将动态家族宿主与脚本聚为同组且保留旧重载",
            legacyGroups.Count == 3 &&
            dynamicGroups.Count == 2 &&
            dynamicGroups.Any(g => g.Length == 2 && g.Any(f => f.Id == fDynRes.Id) && g.Any(f => f.Id == fDynWatch.Id)) &&
            dynamicGroups.Any(g => g.Length == 1 && g[0].Id == fUnrelated.Id));

        // 3. RelatedArtifactScanner 识别动态家族角色，将同安装动态守护脚本与动态驻留体纳入展开
        SteamLayout dynLayout = new();
        dynLayout.SteamRoots.Add(steamRoot);
        Dictionary<string, string> folderOverrides = new(StringComparer.OrdinalIgnoreCase)
        {
            ["%LOCALAPPDATA%"] = localAppData
        };
        Finding fSeedRes = new()
        {
            Id = "v053-dyn-seed-res",
            RuleId = SteamAlertInstallation.DeskMateResidentRule,
            Category = FindingCategory.File,
            Severity = FindingSeverity.Critical,
            Score = 100,
            Target = seedResidentPath,
            ContentPath = seedResidentPath,
            Sha256 = seedResHash,
            TargetSha256 = seedResHash,
            IsKnownMalware = true,
            CanRemediate = true,
            SuggestedActions = [SuggestedActionKind.QuarantineFile]
        };
        RelatedArtifactExpansion dynExpansion = await new RelatedArtifactScanner(dynRules, LiveAssociationProbeMode.InertEmptyHost)
            .ExpandLocalAsync(
                [fSeedRes],
                new ScanReport { Findings = [fSeedRes] },
                CancellationToken.None,
                RelatedArtifactScanner.MaximumVerificationBytes,
                requestExplicitFileTargets: true,
                layout: dynLayout,
                residentDirectory: dynResidentDir,
                updaterDirectory: dynUpdaterDir,
                handoffDirectory: Path.Combine(dynRoot, "Temp"),
                folderOverrides: folderOverrides);

        Check("V053 规划层 RelatedArtifactScanner 识别动态家族角色并关联展开动态宿主与动态守护脚本",
            dynExpansion.Findings.Any(f => RelatedArtifactRelations.SamePath(f.Target, dynResidentPath) && f.CanRemediate) &&
            dynExpansion.Findings.Any(f => RelatedArtifactRelations.SamePath(f.Target, dynWatchPath) && f.CanRemediate));

        // 4. 取消勾选薄壳时绝不静默加回预览/执行计划
        ScanReport cfgReport = new();
        await SteamSecurityScanner.ScanSteamConfigurationFileAsync(steamCfgPath, SteamConfigurationRepair.Cfg, cfgReport, CancellationToken.None, dynLayout);
        Finding cfgFinding = cfgReport.Findings.Single();
        ScanReport combinedReport = new()
        {
            Findings = [cfgFinding, fDynRes, fUnrelated]
        };

        RemediationBatchPlanner planner = new(dynRules, dynLayout, dynResidentDir, LiveAssociationProbeMode.InertEmptyHost);
        RemediationBatchSession cfgOnlySession = await planner.PrepareAsync([cfgFinding], combinedReport, blockDomains: false);
        RemediationBatchSession unrelatedOnlySession = await planner.PrepareAsync([fUnrelated], combinedReport, blockDomains: false);

        RemediationAction[] cfgOnlyActions = cfgOnlySession.Plans.SelectMany(p => p.Actions).ToArray();
        RemediationAction[] unrelatedOnlyActions = unrelatedOnlySession.Plans.SelectMany(p => p.Actions).ToArray();

        Check("V053 取消勾选薄壳仅保留其他勾选项时绝不静默将薄壳加回预览或执行计划",
            cfgOnlyActions.Any(a => a.Type == RemediationActionType.RepairSteamConfiguration && RelatedArtifactRelations.SamePath(a.Target, steamCfgPath)) &&
            !cfgOnlyActions.Any(a => RelatedArtifactRelations.SamePath(a.Target, dynResidentPath)) &&
            !cfgOnlyActions.Any(a => RelatedArtifactRelations.SamePath(a.Target, dynWatchPath)) &&
            unrelatedOnlyActions.Any(a => a.Type == RemediationActionType.QuarantineFile && RelatedArtifactRelations.SamePath(a.Target, unrelatedPath)) &&
            !unrelatedOnlyActions.Any(a => RelatedArtifactRelations.SamePath(a.Target, dynResidentPath)));
    }

    private static async Task TestV053PreflightMultiBlockerSystrayBenignAndWholeBatchAsync(string work)
    {
        string pfRoot = Path.Combine(work, "preflight-suite");
        string localAppData = Path.Combine(pfRoot, "LocalAppData");
        string declDeskMateDir = Path.Combine(localAppData, "DeskMate");
        string residentDir = Path.Combine(pfRoot, "SteamAlertDemo");
        string deskMateHostDir = Path.Combine(pfRoot, "DeskMateHost");
        string updaterDir = Path.Combine(pfRoot, "SteamAlertUpdater");
        string cachesDir = Path.Combine(pfRoot, "Caches");
        string system32Dir = Path.Combine(pfRoot, "System32");
        string steamRoot = Path.Combine(pfRoot, "Steam");
        foreach (string dir in new[] { declDeskMateDir, residentDir, deskMateHostDir, updaterDir, cachesDir, system32Dir, steamRoot })
            Directory.CreateDirectory(dir);

        string watchPath = Path.Combine(deskMateHostDir, "watchdog.ps1");
        string blocker1Path = Path.Combine(declDeskMateDir, "DeskMateUnknownOne.exe");
        string blocker2Path = Path.Combine(declDeskMateDir, "DeskMateUnknownTwo.exe.bak");
        string systemSystrayPath = Path.Combine(system32Dir, "systray.exe");
        string declSystrayPath = Path.Combine(declDeskMateDir, "systray.exe");
        string benignHelperPath = Path.Combine(declDeskMateDir, "BenignClearedHelper.exe");
        string steamCfgPath = Path.Combine(steamRoot, "steam.cfg");

        await File.WriteAllTextAsync(watchPath, "# inert v053 preflight watchdog seed");
        await File.WriteAllTextAsync(blocker1Path, "MZ-INERT-UNKNOWN-BLOCKER-ONE");
        await File.WriteAllTextAsync(blocker2Path, "MZ-INERT-UNKNOWN-BLOCKER-TWO");
        byte[] systrayBytes = Encoding.ASCII.GetBytes("MZ-INERT-SYSTEM32-SYSTRAY-PLACEHOLDER-FIXTURE-BYTES");
        await File.WriteAllBytesAsync(systemSystrayPath, systrayBytes);
        await File.WriteAllTextAsync(steamCfgPath, "BootStrapperInhibitAll=1\r\nBootStrapperForceSelfUpdate=0\r\n");

        string watchHash = await Hashing.Sha256FileAsync(watchPath);
        string blocker1Hash = await Hashing.Sha256FileAsync(blocker1Path);
        string blocker2Hash = await Hashing.Sha256FileAsync(blocker2Path);

        RuleSet builtIn = RuleLoader.LoadEmbedded();
        RuleSet builtInWithoutWatchId = new()
        {
            SchemaVersion = builtIn.SchemaVersion,
            Version = builtIn.Version,
            PublishedAtUtc = builtIn.PublishedAtUtc,
            KnownHashes = builtIn.KnownHashes
                .Where(r => !r.Id.Equals(SteamAlertInstallation.DeskMateWatchdog20261213Rule, StringComparison.OrdinalIgnoreCase))
                .ToList(),
            KnownDomains = [.. builtIn.KnownDomains],
            KnownProcessNames = [.. builtIn.KnownProcessNames],
            KnownRunValueNames = [.. builtIn.KnownRunValueNames],
            KnownTaskNames = [.. builtIn.KnownTaskNames],
            KnownPathTemplates = [.. builtIn.KnownPathTemplates],
            SuspiciousStrings = [.. builtIn.SuspiciousStrings],
            SteamInjectionNames = [.. builtIn.SteamInjectionNames],
            DangerousExtensions = [.. builtIn.DangerousExtensions],
            ArchiveExtensions = [.. builtIn.ArchiveExtensions],
            RevokedRuleIds = [.. builtIn.RevokedRuleIds],
            Families = [.. builtIn.Families],
            VerifiedSteamBinaryHashes = [.. builtIn.VerifiedSteamBinaryHashes],
            KnownLocalCaHints = [.. builtIn.KnownLocalCaHints]
        };
        RuleSet baseRules = V053CloneRules(
            builtInWithoutWatchId,
            extraHashes:
            [
                new HashRule
                {
                    Id = SteamAlertInstallation.DeskMateWatchdog20261213Rule,
                    Sha256 = watchHash,
                    Label = "Preflight Watchdog Seed",
                    Severity = FindingSeverity.Critical,
                    Malware = true,
                    Remediable = true
                }
            ],
            replaceFamilies:
            [
                new DeclarativeFamilyDefinition
                {
                    FamilyId = "STEAMALERT-DESKMATE-PREFLIGHT-TEST",
                    ResidentDirectoryTemplates = [@"%LOCALAPPDATA%\DeskMate"],
                    UpdaterDirectoryTemplates = [],
                    BackupExtensions = [],
                    WatchdogRequiredTokens = [],
                    RoleMappings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        [SteamAlertInstallation.DeskMateWatchdog20261213Rule] = "WATCHDOG"
                    }
                }
            ]);
        RuleLoader.Validate(baseRules);

        SteamLayout layout = new();
        layout.SteamRoots.Add(steamRoot);
        DateTimeOffset fixedClock = new(2026, 12, 24, 0, 30, 0, TimeSpan.Zero);
        Dictionary<string, string> overrides = new(StringComparer.OrdinalIgnoreCase)
        {
            ["%LOCALAPPDATA%"] = localAppData
        };

        Finding watchSeedFinding = new()
        {
            Id = "v053-pf-watch-seed",
            RuleId = SteamAlertInstallation.DeskMateWatchdog20261213Rule,
            Category = FindingCategory.File,
            Severity = FindingSeverity.Critical,
            Score = 100,
            Target = watchPath,
            ContentPath = watchPath,
            Sha256 = watchHash,
            TargetSha256 = watchHash,
            IsKnownMalware = true,
            CanRemediate = true,
            SuggestedActions = [SuggestedActionKind.QuarantineFile]
        };
        ScanReport baseReport = new() { Findings = [watchSeedFinding] };

        ClosurePreflightEnvironment MakePreflightEnv(
            IReadOnlyList<(string Hive, string View, string Key, string Name, string Command)>? runEntries = null,
            IReadOnlyList<(string Path, bool IsRunning)>? processOverrides = null,
            bool scheduledTasksDenied = false) => new()
            {
                ResidentDirectory = residentDir,
                UpdaterDirectory = updaterDir,
                DeskMateDirectory = deskMateHostDir,
                CachesDirectory = cachesDir,
                System32Directory = system32Dir,
                DeclarativeFolderOverrides = overrides,
                RunEntries = runEntries ?? [],
                ProcessOverrides = processOverrides ?? [],
                SkipLiveProcessProbe = true,
                ScheduledTasksAccessDenied = scheduledTasksDenied,
                ClockUtc = fixedClock
            };

        // 1. 一次列全 2 个阻塞文件（不截断在首个）并记录计划任务拒访缺口
        ClosurePreflightSnapshot twoBlockersSnap = SteamAlertClosurePreflight.Evaluate(
            baseReport, baseRules, layout, MakePreflightEnv(scheduledTasksDenied: true));
        Check("V053 SteamAlertClosurePreflight.Evaluate 一次列全全部 2 个阻塞文件不截断在首个",
            twoBlockersSnap.IsBlocked &&
            twoBlockersSnap.Blockers.Count == 2 &&
            twoBlockersSnap.Blockers.Any(b => RelatedArtifactRelations.SamePath(b.LocalPath, blocker1Path) &&
                b.Reason == ClosureBlockReason.UnknownPayload &&
                string.Equals(b.Sha256, blocker1Hash, StringComparison.OrdinalIgnoreCase)) &&
            twoBlockersSnap.Blockers.Any(b => RelatedArtifactRelations.SamePath(b.LocalPath, blocker2Path) &&
                b.Reason == ClosureBlockReason.UnknownPayload &&
                string.Equals(b.Sha256, blocker2Hash, StringComparison.OrdinalIgnoreCase)) &&
            twoBlockersSnap.IncompleteChecks.Contains("closure.scheduled_tasks_access_denied", StringComparer.Ordinal));

        // 2. 整批暂停不拆 C 桶（steam.cfg / hosts 与阻塞项同时存在时 IsBlocked == true）
        ScanReport mixedBucketReport = new() { Findings = [watchSeedFinding] };
        await SteamSecurityScanner.ScanSteamConfigurationFileAsync(steamCfgPath, SteamConfigurationRepair.Cfg, mixedBucketReport, CancellationToken.None, layout);
        mixedBucketReport.Findings.Add(new Finding
        {
            Id = "v053-pf-hosts",
            RuleId = "KNOWN-C2-HOSTS-BLOCK",
            Category = FindingCategory.Network,
            Severity = FindingSeverity.High,
            Score = 80,
            Target = "hosts",
            IsKnownMalware = true,
            CanRemediate = true,
            SuggestedActions = [SuggestedActionKind.BlockKnownDomains]
        });
        ClosurePreflightSnapshot mixedSnap = SteamAlertClosurePreflight.Evaluate(
            mixedBucketReport, baseRules, layout, MakePreflightEnv());

        BrokerEngine broker = new(new FixtureTrustStore(null), new FixtureIncidentStateSecurity(), new SteamProcessController(), layout);
        RemediationPlan mixedPlan = new()
        {
            Actions =
            [
                new RemediationAction
                {
                    Type = RemediationActionType.BlockKnownDomains,
                    Target = "hosts",
                    Domains = ["luminovastella.top"],
                    IsKnownMalware = true,
                    ConfidenceScore = 100
                },
                new RemediationAction
                {
                    Type = RemediationActionType.RepairSteamConfiguration,
                    Target = steamCfgPath,
                    ConfigurationKind = SteamConfigurationRepair.Cfg,
                    ExpectedSha256 = await Hashing.Sha256FileAsync(steamCfgPath)
                },
                V053MakeQuarantineAction(watchPath, watchHash)
            ]
        };
        SteamAlertClosureTestEnvironment MakeBrokerEnv(
            IReadOnlyList<SteamAlertClosureRunEntry>? runEntries = null,
            IReadOnlyList<(string Path, bool IsRunning)>? processOverrides = null,
            bool scheduledTasksDenied = false) => new()
            {
                ResidentDirectory = residentDir,
                UpdaterDirectory = updaterDir,
                DeskMateDirectory = deskMateHostDir,
                CachesDirectory = cachesDir,
                System32Directory = system32Dir,
                FamilyRules = baseRules,
                DeclarativeFolderOverrides = overrides,
                RunEntries = runEntries ?? [],
                ProcessOverrides = processOverrides ?? [],
                ScriptHosts = [],
                CmdHosts = [],
                SkipLiveProcessProbe = true,
                ScheduledTasksAccessDenied = scheduledTasksDenied
            };

        bool brokerBlocksMixed = V053RejectsClosure(
            () => broker.ValidateSteamAlertClosureForTesting(mixedPlan, MakeBrokerEnv()),
            out Exception? mixedBrokerEx);
        Check("V053 整批暂停不拆 C 桶：steam.cfg / hosts 与阻塞项并存时 Preflight 与 Broker 均整体阻断",
            mixedSnap.IsBlocked &&
            mixedSnap.Blockers.Count == 2 &&
            brokerBlocksMixed &&
            mixedBrokerEx is ClosureBlockedException mixedBlocked &&
            mixedBlocked.Snapshot.IsBlocked &&
            mixedBlocked.Snapshot.Blockers.Count == 2 &&
            mixedBlocked.Message.Contains("[closure.", StringComparison.Ordinal));

        // 移除两个未知阻塞项，进入 systray.exe 豁免与 BENIGN-CLEARED-* 测试
        File.Delete(blocker1Path);
        File.Delete(blocker2Path);

        // 3. systray.exe 占位豁免：与 System32\systray.exe 字节一致且无运行无自启时记入 PlaceholderNotes 不阻断
        await File.WriteAllBytesAsync(declSystrayPath, systrayBytes);
        string systraySha = Hashing.Sha256Bytes(systrayBytes);

        ClosurePreflightSnapshot cleanSystraySnap = SteamAlertClosurePreflight.Evaluate(
            baseReport, baseRules, layout, MakePreflightEnv(processOverrides: [(declSystrayPath, false)]));
        bool brokerAllowsCleanSystray = !V053RejectsClosure(
            () => broker.ValidateSteamAlertClosureForTesting(
                new() { Actions = [V053MakeQuarantineAction(watchPath, watchHash)] },
                MakeBrokerEnv(processOverrides: [(declSystrayPath, false)])),
            out _);

        Check("V053 systray.exe 豁免：与 System32 副本字节一致且无运行无自启时记入 PlaceholderNotes 不阻断且只读不删文件",
            !cleanSystraySnap.IsBlocked &&
            cleanSystraySnap.Blockers.Count == 0 &&
            cleanSystraySnap.PlaceholderNotes.Contains("closure.systray_system_copy", StringComparer.Ordinal) &&
            File.Exists(declSystrayPath) &&
            (await Hashing.Sha256FileAsync(declSystrayPath)).Equals(systraySha, StringComparison.OrdinalIgnoreCase) &&
            brokerAllowsCleanSystray);

        // 3a-2. systray.exe 在计划任务目录无权限时必须归类为 AccessDenied（绝不误判为 UnknownPayload）
        ClosurePreflightSnapshot deniedTasksSystraySnap = SteamAlertClosurePreflight.Evaluate(
            baseReport,
            baseRules,
            layout,
            MakePreflightEnv(processOverrides: [(declSystrayPath, false)], scheduledTasksDenied: true));
        Check("V053 systray.exe 权限受限回归：ScheduledTasksAccessDenied 归类为 AccessDenied 而非 UnknownPayload",
            deniedTasksSystraySnap.IsBlocked &&
            deniedTasksSystraySnap.Blockers.Any(b =>
                RelatedArtifactRelations.SamePath(b.LocalPath, declSystrayPath) &&
                b.Reason == ClosureBlockReason.AccessDenied &&
                b.ErrorCode == "closure.scheduled_tasks_access_denied"));

        // 3a-3. BENIGN-CLEARED-* 同哈希 systray.exe 仍在运行时不可跳过三条件检查
        RuleSet rulesSystrayBenign = V053CloneRules(baseRules, extraHashes:
        [
            new HashRule
            {
                Id = SteamAlertClosurePreflight.BenignClearedRulePrefix + "SYSTRAY-CHECK",
                Sha256 = systraySha,
                Label = "Test benign cleared systray",
                Severity = FindingSeverity.Information,
                Malware = false,
                Remediable = false
            }
        ]);
        ClosurePreflightSnapshot benignSystrayRunningSnap = SteamAlertClosurePreflight.Evaluate(
            baseReport, rulesSystrayBenign, layout, MakePreflightEnv(processOverrides: [(declSystrayPath, true)]));
        Check("V053 systray.exe 优先级回归：BENIGN-CLEARED 不可绕过运行态检查",
            benignSystrayRunningSnap.IsBlocked &&
            benignSystrayRunningSnap.Blockers.Any(b => RelatedArtifactRelations.SamePath(b.LocalPath, declSystrayPath) && b.IsRunning));

        // 3a-4. systray.exe 字节与 System32 不一致时，即使存在 BENIGN-CLEARED 规则也绝不可跳过三条件放行
        byte[] mismatchSystray = (byte[])systrayBytes.Clone();
        mismatchSystray[0] ^= 0x55;
        await File.WriteAllBytesAsync(declSystrayPath, mismatchSystray);
        string mismatchSha = Hashing.Sha256Bytes(mismatchSystray);
        RuleSet rulesMismatchBenign = V053CloneRules(baseRules, extraHashes:
        [
            new HashRule
            {
                Id = SteamAlertClosurePreflight.BenignClearedRulePrefix + "SYSTRAY-MISMATCH",
                Sha256 = mismatchSha,
                Label = "Must not bypass systray System32 byte check",
                Severity = FindingSeverity.Information,
                Malware = false,
                Remediable = false
            }
        ]);
        ClosurePreflightSnapshot mismatchBenignSnap = SteamAlertClosurePreflight.Evaluate(
            baseReport, rulesMismatchBenign, layout, MakePreflightEnv(processOverrides: [(declSystrayPath, false)]));
        Check("V053 systray.exe 兜底移除回归：System32 不匹配时 BENIGN-CLEARED 不得放行",
            mismatchBenignSnap.IsBlocked &&
            mismatchBenignSnap.Blockers.Any(b => RelatedArtifactRelations.SamePath(b.LocalPath, declSystrayPath)));
        await File.WriteAllBytesAsync(declSystrayPath, systrayBytes);

        // 3b. systray.exe 运行态必阻断
        ClosurePreflightSnapshot runningSystraySnap = SteamAlertClosurePreflight.Evaluate(
            baseReport, baseRules, layout, MakePreflightEnv(processOverrides: [(declSystrayPath, true)]));
        bool brokerBlocksRunningSystray = V053RejectsClosure(
            () => broker.ValidateSteamAlertClosureForTesting(
                new() { Actions = [V053MakeQuarantineAction(watchPath, watchHash)] },
                MakeBrokerEnv(processOverrides: [(declSystrayPath, true)])),
            out _);
        Check("V053 systray.exe 豁免边界：存在运行进程时必阻断",
            runningSystraySnap.IsBlocked &&
            runningSystraySnap.Blockers.Any(b => RelatedArtifactRelations.SamePath(b.LocalPath, declSystrayPath) && b.IsRunning) &&
            brokerBlocksRunningSystray);

        // 3c. systray.exe 存在自启引用时必阻断
        const string runKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
        string systrayRunCmd = $"\"{declSystrayPath}\"";
        ClosurePreflightSnapshot autostartSystraySnap = SteamAlertClosurePreflight.Evaluate(
            baseReport,
            baseRules,
            layout,
            MakePreflightEnv(
                runEntries: [("HKCU", "Default", runKey, "FakeSystrayAuto", systrayRunCmd)],
                processOverrides: [(declSystrayPath, false)]));
        bool brokerBlocksAutostartSystray = V053RejectsClosure(
            () => broker.ValidateSteamAlertClosureForTesting(
                new() { Actions = [V053MakeQuarantineAction(watchPath, watchHash)] },
                MakeBrokerEnv(
                    runEntries: [new SteamAlertClosureRunEntry("HKCU", "Default", runKey, "FakeSystrayAuto", systrayRunCmd)],
                    processOverrides: [(declSystrayPath, false)])),
            out _);
        Check("V053 systray.exe 豁免边界：存在自启引用时必阻断",
            autostartSystraySnap.IsBlocked &&
            autostartSystraySnap.Blockers.Any(b => RelatedArtifactRelations.SamePath(b.LocalPath, declSystrayPath) && b.HasAutostartReference) &&
            brokerBlocksAutostartSystray);

        // 3d. systray.exe 篡改字节时必阻断
        byte[] tamperedSystray = (byte[])systrayBytes.Clone();
        tamperedSystray[^1] ^= 0xFF;
        await File.WriteAllBytesAsync(declSystrayPath, tamperedSystray);
        ClosurePreflightSnapshot tamperedSystraySnap = SteamAlertClosurePreflight.Evaluate(
            baseReport, baseRules, layout, MakePreflightEnv(processOverrides: [(declSystrayPath, false)]));
        bool brokerBlocksTamperedSystray = V053RejectsClosure(
            () => broker.ValidateSteamAlertClosureForTesting(
                new() { Actions = [V053MakeQuarantineAction(watchPath, watchHash)] },
                MakeBrokerEnv(processOverrides: [(declSystrayPath, false)])),
            out _);
        Check("V053 systray.exe 豁免边界：字节与 System32 不一致时必阻断",
            tamperedSystraySnap.IsBlocked &&
            tamperedSystraySnap.Blockers.Any(b => RelatedArtifactRelations.SamePath(b.LocalPath, declSystrayPath) && b.Reason == ClosureBlockReason.UnknownPayload) &&
            brokerBlocksTamperedSystray);

        File.Delete(declSystrayPath);

        // 4. BENIGN-CLEARED-* 正常判定放行不阻断（且 Malware==true 绝不可伪装放行）
        await File.WriteAllTextAsync(benignHelperPath, "MZ-INERT-BENIGN-CLEARED-HELPER-FIXTURE");
        string benignHash = await Hashing.Sha256FileAsync(benignHelperPath);

        RuleSet rulesWithBenignCleared = V053CloneRules(
            baseRules,
            extraHashes:
            [
                new HashRule
                {
                    Id = SteamAlertClosurePreflight.BenignClearedRulePrefix + "20261224-01",
                    Sha256 = benignHash,
                    Label = "Maintainer verified benign companion",
                    Severity = FindingSeverity.Information,
                    Malware = false,
                    Remediable = false
                }
            ]);
        RuleSet rulesWithMalwareFlagOnBenignPrefix = V053CloneRules(
            baseRules,
            extraHashes:
            [
                new HashRule
                {
                    Id = SteamAlertClosurePreflight.BenignClearedRulePrefix + "INVALID-MALWARE",
                    Sha256 = benignHash,
                    Label = "Invalid malware flag",
                    Severity = FindingSeverity.Critical,
                    Malware = true
                }
            ]);

        ClosurePreflightSnapshot beforeBenignSnap = SteamAlertClosurePreflight.Evaluate(
            baseReport, baseRules, layout, MakePreflightEnv());
        ClosurePreflightSnapshot afterBenignSnap = SteamAlertClosurePreflight.Evaluate(
            baseReport, rulesWithBenignCleared, layout, MakePreflightEnv());

        Check("V053 BENIGN-CLEARED-* 仅当 Malware==false 时放行不阻断",
            !SteamAlertClosurePreflight.IsBenignClearedHash(benignHash, baseRules) &&
            SteamAlertClosurePreflight.IsBenignClearedHash(benignHash, rulesWithBenignCleared) &&
            !SteamAlertClosurePreflight.IsBenignClearedHash(benignHash, rulesWithMalwareFlagOnBenignPrefix) &&
            beforeBenignSnap.IsBlocked &&
            beforeBenignSnap.Blockers.Any(b => RelatedArtifactRelations.SamePath(b.LocalPath, benignHelperPath)) &&
            !afterBenignSnap.IsBlocked &&
            afterBenignSnap.Blockers.Count == 0);
    }

    private static async Task TestV053TaskBarPinnedShortcutInPlaceRepairAsync(string work)
    {
        string tbRoot = Path.Combine(work, "taskbar-lnk");
        string steamRoot = Path.Combine(tbRoot, "Steam");
        string taskBarDir = Path.Combine(tbRoot, "Roaming", "Microsoft", "Internet Explorer", "Quick Launch", "User Pinned", "TaskBar");
        Directory.CreateDirectory(steamRoot);
        Directory.CreateDirectory(taskBarDir);

        string steamExe = Path.Combine(steamRoot, "steam.exe");
        await File.WriteAllTextAsync(steamExe, "inert steam executable fixture; never executed");
        SteamLayout layout = new();
        layout.SteamRoots.Add(steamRoot);

        const string originalArgs = "-silent -cef-enable-debugging --remote-debugging-port=9222 -language schinese";
        byte[] baseLnk = V053BuildTaskBarShortcutBytes(
            target: steamExe,
            description: "Steam Taskbar Pin",
            workingDirectory: steamRoot,
            arguments: originalArgs,
            iconLocation: steamExe);
        // 追加任务栏固定快捷方式常见的 PropertyStore (0xA0000009) 与规范长度 IconEnvironment (0xA0000007, 0x314 字节) 无害元数据块
        byte[] malformedLnk = AppendExtraDataBlock(baseLnk, 0xA0000007u, 16);
        byte[] originalLnk = AppendExtraDataBlock(
            AppendExtraDataBlock(baseLnk, 0xA0000009u, 24),
            0xA0000007u,
            0x314);

        string lnkPath = Path.Combine(taskBarDir, "Steam.lnk");
        await File.WriteAllBytesAsync(lnkPath, originalLnk);

        ShortcutInspection beforeInspect = ShortcutInspector.Inspect(originalLnk);
        bool repairedOk = SteamConfigurationRepair.TryRepairShortcut(originalLnk, layout, out byte[] repairedLnk, out string resolvedExe);
        ShortcutInspection afterInspect = ShortcutInspector.Inspect(repairedLnk);

        ScanReport report = new();
        await SteamSecurityScanner.ScanSteamConfigurationFileAsync(lnkPath, SteamConfigurationRepair.Shortcut, report, CancellationToken.None, layout);
        Finding? lnkFinding = report.Findings.SingleOrDefault(f => f.RuleId == "STEAM-SHORTCUT-DEBUG-ARGUMENT");
        RemediationAction? lnkAction = lnkFinding is null ? null : await SteamConfigurationRepairTarget.CaptureAsync(lnkFinding, layout);
        if (lnkAction is not null)
        {
            BrokerEngine.ValidateSteamConfigurationAction(lnkAction, layout);
        }

        // 验证仅修改 Arguments 字符串区间：头 76 字节及末尾额外数据块完全逐字节一致
        int tailLength = 24 + 0x314 + 4;
        bool headerAndTailIntact =
            repairedLnk.Length == originalLnk.Length &&
            repairedLnk.AsSpan(0, 76).SequenceEqual(originalLnk.AsSpan(0, 76)) &&
            repairedLnk.AsSpan(repairedLnk.Length - tailLength).SequenceEqual(originalLnk.AsSpan(originalLnk.Length - tailLength));

        // 验证畸形 IconEnvironment 块拒写，以及交错调试参数单次迭代即达稳态
        byte[] interleavedLnk = AppendExtraDataBlock(
            V053BuildTaskBarShortcutBytes(steamExe, "Interleaved", steamRoot, "--remote-debugging-port -cef-enable-debugging 9222 -silent", steamExe),
            0xA0000007u,
            0x314);
        bool interleavedOk = SteamConfigurationRepair.TryRepairShortcut(interleavedLnk, layout, out byte[] interleavedRepaired, out _);
        ShortcutInspection interleavedAfter = ShortcutInspector.Inspect(interleavedRepaired);

        // 验证归档内 ReviewOnly 的内嵌宿主发现不会误锁外层压缩包
        ScanReport archiveOnlyReport = new()
        {
            ProductVersion = "0.5.3",
            RuleSetVersion = "2026.12.23.1",
            Findings =
            [
                new Finding
                {
                    RuleId = SteamAlertEmbeddedEvidence.RuleId,
                    ReasonCode = SteamAlertEmbeddedEvidence.ReasonCode,
                    Category = FindingCategory.File,
                    Target = Path.Combine(work, "outer-archive.zip"),
                    ContentPath = Path.Combine(work, "outer-archive.zip") + "!/inner.exe",
                    Sha256 = new string('A', 64),
                    TargetSha256 = new string('B', 64),
                    CanRemediate = false,
                    SuggestedActions = [SuggestedActionKind.ReviewOnly]
                }
            ]
        };
        ClosurePreflightSnapshot archiveSnap = SteamAlertClosurePreflight.Evaluate(archiveOnlyReport, BaseRulesForArchiveTest(), layout);

        // 验证 BrokerActionSequencer 在执行中遇 [closure.*] 异常立即中止整批全部剩余动作
        RemediationAction act1 = new() { ActionId = Guid.NewGuid(), Type = RemediationActionType.QuarantineFile, Target = Path.Combine(work, "a.exe") };
        RemediationAction act2 = new() { ActionId = Guid.NewGuid(), Type = RemediationActionType.QuarantineFile, Target = Path.Combine(work, "unrelated.cfg") };
        RemediationPlan seqPlan = new() { Actions = [act1, act2] };
        RemediationRunResult seqResult = new();
        int executedCount = 0;
        await BrokerActionSequencer.RunLocalizedAsync(
            seqPlan,
            seqResult,
            new Dictionary<Guid, SteamSentinel.Core.Reporting.MessageText>(),
            (action, _) =>
            {
                executedCount++;
                throw new InvalidOperationException("blocked [closure.resident_unknown_payload]");
            },
            (_, _, _) => Task.CompletedTask,
            _ => Task.CompletedTask);

        // 验证畸形 ConsoleDataBlock (20B)、TrackerDataBlock (16B) 与畸形 VolumeID (16B) 均拒写
        byte[] badConsoleLnk = AppendExtraDataBlock(baseLnk, 0xA0000002u, 20);
        byte[] badTrackerLnk = AppendExtraDataBlock(baseLnk, 0xA0000003u, 16);
        byte[] badVolumeLnk = (byte[])baseLnk.Clone();
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(badVolumeLnk.AsSpan(76 + 36, 4), 16u);

        // 验证 Broker 执行期 (duringExecution=true) 双隔离：已删脚本放行、已删脚本原路径重现必阻断
        string dualResDir = Path.Combine(work, "dual-res");
        string dualUpdDir = Path.Combine(work, "dual-upd");
        string dualDeskDir = Path.Combine(work, "dual-desk");
        string dualSys32Dir = Path.Combine(work, "dual-sys32");
        Directory.CreateDirectory(dualResDir);
        Directory.CreateDirectory(dualUpdDir);
        Directory.CreateDirectory(dualDeskDir);
        Directory.CreateDirectory(dualSys32Dir);
        string dualScriptPath = Path.Combine(dualUpdDir, "dual-watch.ps1");
        string dualHostPath = Path.Combine(dualDeskDir, "dual-host.exe");
        await File.WriteAllTextAsync(dualScriptPath, "# inert dual watchdog fixture");
        await File.WriteAllTextAsync(dualHostPath, "MZ-INERT-DUAL-HOST-FIXTURE");
        string dualScriptHash = await Hashing.Sha256FileAsync(dualScriptPath);
        string dualHostHash = await Hashing.Sha256FileAsync(dualHostPath);
        RuleSet dualRules = V053CloneRules(BaseRulesForArchiveTest(), extraHashes:
        [
            new HashRule { Id = "STEAMALERT-WATCH-DUAL", Sha256 = dualScriptHash, Label = "dual watch", Severity = FindingSeverity.Critical, Malware = true },
            new HashRule { Id = "STEAMALERT-RES-DUAL", Sha256 = dualHostHash, Label = "dual host", Severity = FindingSeverity.Critical, Malware = true }
        ], extraFamilies:
        [
            new DeclarativeFamilyDefinition
            {
                FamilyId = "DUAL-TEST",
                RoleMappings = new(StringComparer.OrdinalIgnoreCase)
                {
                    ["STEAMALERT-WATCH-DUAL"] = "WATCHDOG",
                    ["STEAMALERT-RES-DUAL"] = "RESIDENT"
                }
            }
        ]);
        RemediationAction dualA = V053MakeQuarantineAction(dualScriptPath, dualScriptHash);
        RemediationAction dualB = V053MakeQuarantineAction(dualHostPath, dualHostHash);
        RemediationPlan dualPlan = new() { Actions = [dualA, dualB] };
        BrokerEngine dualBroker = new();
        RemediationRunResult dualRunResult = new()
        {
            PlanId = dualPlan.PlanId,
            PlanIdentitySha256 = RemediationPlanIdentity.Fingerprint(dualPlan)
        };
        dualRunResult.Actions.Add(new RemediationActionResult
        {
            ActionId = dualA.ActionId,
            Type = RemediationActionType.QuarantineFile,
            Target = dualScriptPath,
            Success = true,
            ExecutionStatus = RemediationExecutionStatus.Succeeded
        });
        typeof(BrokerEngine).GetField("_result", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!
            .SetValue(dualBroker, dualRunResult);
        SteamAlertClosureTestEnvironment dualEnv = new()
        {
            ResidentDirectory = dualResDir,
            UpdaterDirectory = dualUpdDir,
            DeskMateDirectory = dualDeskDir,
            System32Directory = dualSys32Dir,
            FamilyRules = dualRules,
            SkipLiveProcessProbe = true
        };
        File.Delete(dualScriptPath);
        bool dualAllowsDeletedA = !V053RejectsClosure(
            () => dualBroker.ValidateSteamAlertClosureForTesting(dualPlan, dualEnv, duringExecution: true),
            out _);
        await File.WriteAllTextAsync(dualScriptPath, "# inert dual watchdog fixture");
        bool dualBlocksResurrectedA = V053RejectsClosure(
            () => dualBroker.ValidateSteamAlertClosureForTesting(dualPlan, dualEnv, duringExecution: true),
            out Exception? dualEx) &&
            ((dualEx as ClosureBlockedException)?.DiagnosticCode == "closure.file_changed" ||
             dualEx?.Message.Contains("closure.file_changed", StringComparison.Ordinal) == true);

        // 验证 WatchdogPredecessorClosureException 触发 BrokerActionSequencer 整批熔断
        RemediationRunResult wdSeqResult = new();
        int wdExecutedCount = 0;
        await BrokerActionSequencer.RunLocalizedAsync(
            seqPlan,
            wdSeqResult,
            new Dictionary<Guid, SteamSentinel.Core.Reporting.MessageText>(),
            (_, _) =>
            {
                wdExecutedCount++;
                throw new WatchdogPredecessorClosureException("Watchdog predecessor active");
            },
            (_, _, _) => Task.CompletedTask,
            _ => Task.CompletedTask);

        Check("V053 畸形 IconEnvironment/Console/Tracker/VolumeID 拒写、交错参数幂等与归档 ReviewOnly 不误锁",
            !SteamConfigurationRepair.TryRepairShortcut(malformedLnk, layout, out _, out _) &&
            !SteamConfigurationRepair.TryRepairShortcut(badConsoleLnk, layout, out _, out _) &&
            !SteamConfigurationRepair.TryRepairShortcut(badTrackerLnk, layout, out _, out _) &&
            !SteamConfigurationRepair.TryRepairShortcut(badVolumeLnk, layout, out _, out _) &&
            interleavedOk &&
            interleavedAfter.Arguments is not null &&
            !interleavedAfter.Arguments.Contains("--remote-debugging-port", StringComparison.OrdinalIgnoreCase) &&
            !interleavedAfter.Arguments.Contains("-cef-enable-debugging", StringComparison.OrdinalIgnoreCase) &&
            !interleavedAfter.Arguments.Contains("9222", StringComparison.Ordinal) &&
            interleavedAfter.Arguments.Contains("-silent", StringComparison.Ordinal) &&
            !SteamConfigurationRepair.TryRepairShortcut(interleavedRepaired, layout, out _, out _) &&
            !archiveSnap.IsBlocked);
        Check("V053 BrokerActionSequencer 闭合阻断与看门狗前驱异常整批熔断",
            executedCount == 1 &&
            seqResult.Actions.Count == 2 &&
            seqResult.Actions[0].ExecutionStatus == RemediationExecutionStatus.Failed &&
            seqResult.Actions[1].ExecutionStatus == RemediationExecutionStatus.SkippedDependency &&
            wdExecutedCount == 1 &&
            wdSeqResult.Actions[1].ExecutionStatus == RemediationExecutionStatus.SkippedDependency);
        Check("V053 duringExecution 双隔离：已删脚本放行、已删脚本原路径重现必阻断 closure.file_changed",
            dualAllowsDeletedA && dualBlocksResurrectedA);

        static RuleSet BaseRulesForArchiveTest() => RuleLoader.LoadEmbedded();

        Check("V053 User Pinned\\TaskBar .lnk 离线解析与原地等长净化保留其他字段、不删文件且幂等",
            beforeInspect.Target is not null &&
            beforeInspect.Target.Equals(steamExe, StringComparison.OrdinalIgnoreCase) &&
            beforeInspect.WorkingDirectory == steamRoot &&
            repairedOk &&
            resolvedExe.Equals(Path.GetFullPath(steamExe), StringComparison.OrdinalIgnoreCase) &&
            headerAndTailIntact &&
            !SteamConfigurationRepair.IsRemovedOnRepair(SteamConfigurationRepair.Shortcut) &&
            afterInspect.Target is not null &&
            afterInspect.Target.Equals(steamExe, StringComparison.OrdinalIgnoreCase) &&
            afterInspect.WorkingDirectory == steamRoot &&
            afterInspect.Arguments is not null &&
            afterInspect.Arguments.Contains("-silent", StringComparison.Ordinal) &&
            afterInspect.Arguments.Contains("-language schinese", StringComparison.Ordinal) &&
            !afterInspect.Arguments.Contains("-cef-enable-debugging", StringComparison.OrdinalIgnoreCase) &&
            !afterInspect.Arguments.Contains("--remote-debugging-port", StringComparison.OrdinalIgnoreCase) &&
            !SteamConfigurationRepair.HasDebugShortcutArguments(repairedLnk) &&
            !SteamConfigurationRepair.TryRepairShortcut(repairedLnk, layout, out _, out _) &&
            File.Exists(lnkPath) &&
            lnkFinding is { CanRemediate: true, ConfigurationKind: SteamConfigurationRepair.Shortcut } &&
            lnkAction is not null &&
            lnkAction.RepairedSha256 == SteamConfigurationRepair.Hash(repairedLnk));
    }

    private static byte[] V053BuildTaskBarShortcutBytes(
        string target,
        string description,
        string workingDirectory,
        string arguments,
        string iconLocation)
    {
        byte[] ansi = Encoding.ASCII.GetBytes(target + '\0');
        byte[] unicode = Encoding.Unicode.GetBytes(target + '\0');
        int ansiOffset = 53;
        int suffixOffset = ansiOffset + ansi.Length;
        int unicodeOffset = suffixOffset + 1;
        int unicodeSuffix = unicodeOffset + unicode.Length;

        using MemoryStream output = new();
        using BinaryWriter writer = new(output, Encoding.UTF8, leaveOpen: true);
        // ShellLinkHeader (76 bytes): HasLinkInfo(2) | HasName(4) | HasWorkingDir(16) | HasArguments(32) | HasIconLocation(64) | IsUnicode(128)
        writer.Write(76);
        writer.Write(new Guid("00021401-0000-0000-c000-000000000046").ToByteArray());
        writer.Write(2u | 4u | 16u | 32u | 64u | 128u);
        writer.Write(new byte[52]);

        // LinkInfo (local volume + local base path ANSI/Unicode)
        writer.Write(unicodeSuffix + 2);
        writer.Write(36);
        writer.Write(1u);
        writer.Write(36);
        writer.Write(ansiOffset);
        writer.Write(0);
        writer.Write(suffixOffset);
        writer.Write(unicodeOffset);
        writer.Write(unicodeSuffix);
        writer.Write(17);
        writer.Write(3);
        writer.Write(0);
        writer.Write(16);
        writer.Write((byte)0);
        writer.Write(ansi);
        writer.Write((byte)0);
        writer.Write(unicode);
        writer.Write((ushort)0);

        // StringData in spec order: NAME_STRING(4), WORKING_DIR(16), COMMAND_LINE_ARGUMENTS(32), ICON_LOCATION(64)
        foreach (string field in new[] { description, workingDirectory, arguments, iconLocation })
        {
            writer.Write(checked((ushort)field.Length));
            writer.Write(Encoding.Unicode.GetBytes(field));
        }

        // TerminalBlock (0x00000000)
        writer.Write(0);
        return output.ToArray();
    }
}
