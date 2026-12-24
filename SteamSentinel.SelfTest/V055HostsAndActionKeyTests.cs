using System.Diagnostics;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using SteamSentinel.Broker;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Rules;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    /// <summary>
    /// v0.5.5 回归测试：覆盖进程/文件/自启对账键规范化（消除“部分纳入”误报）、
    /// hosts 辅助防护与核心批次解耦，以及沙箱 hosts 文件的 ReadOnly 恢复、
    /// 防重解析点逃逸与双语拒绝访问提示。全程不触碰真实系统 hosts。
    /// </summary>
    private static async Task TestV055HostsAndActionKeyAsync(RuleSet rules)
    {
        TestV055ActionKeyNormalization();
        TestV055HostsBestEffortDecoupling();
        await TestV055HostsSandboxResilienceAsync();
    }

    private static void TestV055ActionKeyNormalization()
    {
        string exePath = @"C:\Users\demo\AppData\Local\DeskMateHost\DeskMateResident.exe";
        string dirPath = @"C:\Users\demo\AppData\Local\DeskMateHost\";
        string normalizedDir = @"C:\Users\demo\AppData\Local\DeskMateHost";

        // 1. 运行中恶意进程发现：ProcessId 仅应出现在 StopProcess 键中，QuarantineFile 清空 ProcessId，共享 BlockKnownDomains 不计入其私有必需动作。
        Finding runningProcess = new()
        {
            Id = "v055-proc",
            RuleId = "STEAMALERT-RESIDENT-20261213",
            Category = FindingCategory.Process,
            Severity = FindingSeverity.Critical,
            Score = 100,
            Target = exePath,
            ProcessId = 43210,
            IsKnownMalware = true,
            CanRemediate = true,
            SuggestedActions = [SuggestedActionKind.StopProcess, SuggestedActionKind.QuarantineFile, SuggestedActionKind.BlockKnownDomains]
        };
        string[] procRequired = RemediationBatchPlanner.RequiredActionKeys(runningProcess).ToArray();
        string expectedStopKey = RemediationBatchPlanner.ActionKey(new()
        {
            Type = RemediationActionType.StopProcess,
            Target = exePath,
            ProcessId = 43210
        });
        string expectedQuarantineKey = RemediationBatchPlanner.ActionKey(new()
        {
            Type = RemediationActionType.QuarantineFile,
            Target = exePath
        });
        Check("V055 运行中恶意进程对账键精确匹配 StopProcess(带PID) 与 QuarantineFile(无PID)，排除共享 hosts",
            procRequired.Length == 2 &&
            procRequired.Contains(expectedStopKey, StringComparer.OrdinalIgnoreCase) &&
            procRequired.Contains(expectedQuarantineKey, StringComparer.OrdinalIgnoreCase));

        RemediationAction stopAction = new() { Type = RemediationActionType.StopProcess, Target = exePath, ProcessId = 43210 };
        RemediationAction quarantineAction = new() { Type = RemediationActionType.QuarantineFile, Target = exePath };
        RemediationAction hostsAction = new() { Type = RemediationActionType.BlockKnownDomains, Target = "hosts", Domains = ["example.invalid"] };
        RemediationPlan procPlan = new() { Actions = [stopAction, quarantineAction, hostsAction] };
        RemediationBatchSession procSession = new()
        {
            SelectedFindingCount = 1,
            Plans = [procPlan],
            Targets =
            [
                new()
                {
                    Key = RemediationBatchPlanner.GoalKey(runningProcess),
                    Target = exePath,
                    FindingIds = [runningProcess.Id],
                    RequiredActions = procRequired.ToList()
                },
                new()
                {
                    Key = "target|hosts",
                    Target = "hosts",
                    AddedByAssociation = true,
                    RequiredActions = [RemediationBatchPlanner.ActionKey(hostsAction)]
                }
            ]
        };
        RemediationBatchPlanner.MapOutcomes(procSession);
        Check("V055 MapOutcomes 将进程目标与独立 hosts 目标均标为 Ready 且零缺失动作",
            procSession.Targets[0].State == RemediationTargetState.Ready &&
            procSession.Targets[0].MissingActions.Count == 0 &&
            procSession.Targets[1].State == RemediationTargetState.Ready);

        procSession.Results.Add(new()
        {
            PlanId = procPlan.PlanId,
            Disposition = RemediationRunDisposition.Completed,
            Success = false,
            Actions =
            [
                new()
                {
                    ActionId = stopAction.ActionId,
                    Type = stopAction.Type,
                    Target = stopAction.Target,
                    Success = true,
                    ExecutionStatus = RemediationExecutionStatus.Succeeded,
                    VerificationStatus = RemediationVerificationStatus.Verified
                },
                new()
                {
                    ActionId = quarantineAction.ActionId,
                    Type = quarantineAction.Type,
                    Target = quarantineAction.Target,
                    Success = true,
                    ExecutionStatus = RemediationExecutionStatus.Succeeded,
                    VerificationStatus = RemediationVerificationStatus.NoResidual
                },
                new()
                {
                    ActionId = hostsAction.ActionId,
                    Type = hostsAction.Type,
                    Target = hostsAction.Target,
                    Success = false,
                    ExecutionStatus = RemediationExecutionStatus.Failed,
                    VerificationStatus = RemediationVerificationStatus.Unknown,
                    Message = "Access denied"
                }
            ]
        });
        RemediationBatchPlanner.RefreshOutcomes(procSession);
        Check("V055 停进程与隔离成功后即便 hosts 失败，进程目标仍为 Completed 且仅 hosts 诚实标为 Failed",
            procSession.Targets[0].State == RemediationTargetState.Completed &&
            procSession.Targets[0].MissingActions.Count == 0 &&
            procSession.Targets[1].State == RemediationTargetState.Failed);

        // 2. KNOWN-DROP-PATH、PERSISTENCE-RUN-KNOWN（附带 BlockKnownDomains）与末尾带反斜杠的 QuarantineDirectory 全部精确对齐。
        Finding dropFinding = new()
        {
            Id = "v055-drop",
            RuleId = "KNOWN-DROP-PATH",
            Category = FindingCategory.File,
            Severity = FindingSeverity.Critical,
            Score = 100,
            Target = exePath,
            IsKnownMalware = true,
            CanRemediate = true,
            SuggestedActions = [SuggestedActionKind.QuarantineFile, SuggestedActionKind.BlockKnownDomains]
        };
        Finding runFinding = new()
        {
            Id = "v055-run",
            RuleId = "PERSISTENCE-RUN-KNOWN",
            Category = FindingCategory.Persistence,
            Severity = FindingSeverity.Critical,
            Score = 100,
            Target = exePath,
            RegistryHive = "HKCU",
            RegistryView = "Default",
            RegistryKey = @"Software\Microsoft\Windows\CurrentVersion\Run",
            RegistryValueName = "DeskMate",
            IsKnownMalware = true,
            CanRemediate = true,
            SuggestedActions = [SuggestedActionKind.RemoveRegistryValue, SuggestedActionKind.BlockKnownDomains]
        };
        Finding dirFinding = new()
        {
            Id = "v055-dir",
            RuleId = "KNOWN-DROP-DIR",
            Category = FindingCategory.File,
            Severity = FindingSeverity.High,
            Score = 90,
            Target = dirPath,
            ProcessId = 12345,
            IsKnownMalware = true,
            CanRemediate = true,
            SuggestedActions = [SuggestedActionKind.QuarantineDirectory]
        };
        RemediationAction removeRunAction = new()
        {
            Type = RemediationActionType.RemoveRegistryValue,
            Target = exePath,
            RegistryHive = "HKCU",
            RegistryView = "Default",
            RegistryKey = @"Software\Microsoft\Windows\CurrentVersion\Run",
            RegistryValueName = "DeskMate"
        };
        RemediationAction dirAction = new() { Type = RemediationActionType.QuarantineDirectory, Target = normalizedDir };
        RemediationBatchSession miscSession = new()
        {
            Plans = [new() { Actions = [quarantineAction, removeRunAction, dirAction] }],
            Targets =
            [
                new() { Key = "drop", Target = exePath, RequiredActions = RemediationBatchPlanner.RequiredActionKeys(dropFinding).ToList() },
                new() { Key = "run", Target = exePath, RequiredActions = RemediationBatchPlanner.RequiredActionKeys(runFinding).ToList() },
                new() { Key = "dir", Target = dirPath, RequiredActions = RemediationBatchPlanner.RequiredActionKeys(dirFinding).ToList() }
            ]
        };
        RemediationBatchPlanner.MapOutcomes(miscSession);
        Check("V055 KNOWN-DROP-PATH、PERSISTENCE-RUN-KNOWN 与末尾斜杠目录隔离均完整 Ready 无误报",
            miscSession.Targets.All(t => t.State == RemediationTargetState.Ready && t.MissingActions.Count == 0));

        // 3. 显式选中 NETWORK-C2-HOSTS-REDIRECT 仍生成 BlockKnownDomains|hosts 键并精确匹配。
        Finding hostsFinding = new()
        {
            Id = "v055-hosts",
            RuleId = "NETWORK-C2-HOSTS-REDIRECT",
            Category = FindingCategory.Network,
            Severity = FindingSeverity.High,
            Score = 70,
            Target = @"C:\Windows\System32\drivers\etc\hosts",
            CanRemediate = true,
            SuggestedActions = [SuggestedActionKind.BlockKnownDomains]
        };
        string[] hostsRequired = RemediationBatchPlanner.RequiredActionKeys(hostsFinding).ToArray();
        string expectedHostsKey = RemediationBatchPlanner.ActionKey(hostsAction);
        RemediationBatchSession hostsSession = new()
        {
            Plans = [new() { Actions = [hostsAction] }],
            Targets = [new() { Key = "hosts", Target = hostsFinding.Target, RequiredActions = hostsRequired.ToList() }]
        };
        RemediationBatchPlanner.MapOutcomes(hostsSession);
        Check("V055 显式 hosts 发现生成规范化 BlockKnownDomains|hosts 键并精确匹配",
            hostsRequired.Length == 1 &&
            string.Equals(hostsRequired[0], expectedHostsKey, StringComparison.OrdinalIgnoreCase) &&
            hostsSession.Targets[0].State == RemediationTargetState.Ready);

        // 4. 负例安全边界：确实缺失 QuarantineFile 动作时仍须严格报告 PartiallyIncluded。
        RemediationBatchSession missingSession = new()
        {
            Plans = [new() { Actions = [stopAction] }],
            Targets = [new() { Key = "proc-missing", Target = exePath, RequiredActions = procRequired.ToList() }]
        };
        RemediationBatchPlanner.MapOutcomes(missingSession);
        Check("V055 真实缺失 QuarantineFile 动作时仍严格报告 PartiallyIncluded（零漏报）",
            missingSession.Targets[0].State == RemediationTargetState.PartiallyIncluded &&
            missingSession.Targets[0].MissingActions.Count == 1 &&
            string.Equals(missingSession.Targets[0].MissingActions[0], expectedQuarantineKey, StringComparison.OrdinalIgnoreCase));

        // 5. RepairSteamConfiguration（Run 注册表形态）必须保留 Registry 四元组且清空 ProcessId。
        Finding steamRunRepairFinding = new()
        {
            Id = "v055-steam-run",
            RuleId = "STEAM-CONFIG-RUN",
            Category = FindingCategory.Steam,
            Severity = FindingSeverity.High,
            Score = 80,
            Target = "\"C:\\Steam\\steam.exe\" -cef-enable-debugging",
            ProcessId = 9999,
            RegistryHive = "HKCU",
            RegistryView = "Registry64",
            RegistryKey = @"Software\Microsoft\Windows\CurrentVersion\Run",
            RegistryValueName = "Steam",
            CanRemediate = true,
            SuggestedActions = [SuggestedActionKind.RepairSteamConfiguration]
        };
        RemediationAction steamRunRepairAction = new()
        {
            Type = RemediationActionType.RepairSteamConfiguration,
            Target = steamRunRepairFinding.Target,
            RegistryHive = "HKCU",
            RegistryView = "Registry64",
            RegistryKey = @"Software\Microsoft\Windows\CurrentVersion\Run",
            RegistryValueName = "Steam"
        };
        string[] steamRunRequired = RemediationBatchPlanner.RequiredActionKeys(steamRunRepairFinding).ToArray();
        Check("V055 RepairSteamConfiguration(Run) 保留注册表四元组并清空 ProcessId",
            steamRunRequired.Length == 1 &&
            string.Equals(steamRunRequired[0], RemediationBatchPlanner.ActionKey(steamRunRepairAction), StringComparison.OrdinalIgnoreCase));
    }

    private static void TestV055HostsBestEffortDecoupling()
    {
        string exePath = @"C:\Lab\V055\sample.exe";
        string hash = new('A', 64);

        // 依赖图确认 BlockKnownDomains 不隐式阻断同组 QuarantineFile。
        RemediationAction stop = new() { Type = RemediationActionType.StopProcess, Target = exePath, ProcessId = 1001, ExpectedSha256 = hash };
        RemediationAction hosts = new() { Type = RemediationActionType.BlockKnownDomains, Target = "hosts", Domains = ["c2.invalid"] };
        RemediationAction quarantine = new() { Type = RemediationActionType.QuarantineFile, Target = exePath, ExpectedSha256 = hash };
        List<RemediationAction> actions = [stop, hosts, quarantine];
        RemediationDependencies.AssignAndOrder(actions);
        var deps = RemediationDependencies.Build(actions);
        Check("V055 依赖图确认 BlockKnownDomains 不隐式阻断同组文件隔离",
            !deps[quarantine.ActionId].Contains(hosts.ActionId) &&
            deps[quarantine.ActionId].Contains(stop.ActionId));

        // 批次 1 核心动作全部验证通过、仅 hosts 失败时，不中止批次 2。
        RemediationAction batchTwoAction = new() { Type = RemediationActionType.RepairSteamConfiguration, Target = @"C:\Lab\V055\steam.cfg" };
        RemediationPlan planOne = new() { Actions = actions };
        RemediationPlan planTwo = new() { Actions = [batchTwoAction] };
        RemediationBatchSession degradedSession = new() { Plans = [planOne, planTwo] };
        int executedBatches = 0;
        RemediationBatchPlanner.ExecuteAsync(degradedSession, plan =>
        {
            executedBatches++;
            if (plan.PlanId == planOne.PlanId)
            {
                return Task.FromResult(new RemediationRunResult
                {
                    PlanId = plan.PlanId,
                    Disposition = RemediationRunDisposition.Completed,
                    Success = false,
                    Errors = ["Inert hosts access denied"],
                    Actions = plan.Actions.Select(a => new RemediationActionResult
                    {
                        ActionId = a.ActionId,
                        Type = a.Type,
                        Target = a.Target,
                        Success = a != hosts,
                        ExecutionStatus = a == hosts ? RemediationExecutionStatus.Failed : RemediationExecutionStatus.Succeeded,
                        VerificationStatus = a == hosts ? RemediationVerificationStatus.Unknown : RemediationVerificationStatus.NoResidual
                    }).ToList()
                });
            }
            return Task.FromResult(new RemediationRunResult
            {
                PlanId = plan.PlanId,
                Disposition = RemediationRunDisposition.Completed,
                Success = true,
                VerificationStatus = RemediationVerificationStatus.Verified,
                Actions =
                [
                    new()
                    {
                        ActionId = batchTwoAction.ActionId,
                        Type = batchTwoAction.Type,
                        Target = batchTwoAction.Target,
                        Success = true,
                        ExecutionStatus = RemediationExecutionStatus.Succeeded,
                        VerificationStatus = RemediationVerificationStatus.Verified
                    }
                ]
            });
        }).GetAwaiter().GetResult();
        Check("V055 核心动作全部验证通过时仅 hosts 失败不中止后续批次",
            executedBatches == 2 && degradedSession.InterruptionReasonCode is null);

        // 仅含 BlockKnownDomains 的批次失败时仍须中止后续批次。
        RemediationPlan hostsOnlyPlan = new() { Actions = [new() { Type = RemediationActionType.BlockKnownDomains, Target = "hosts", Domains = ["c2.invalid"] }] };
        RemediationPlan afterHostsOnly = new() { Actions = [new() { Type = RemediationActionType.RepairSteamConfiguration, Target = @"C:\Lab\V055\steam2.cfg" }] };
        RemediationBatchSession hostsOnlySession = new() { Plans = [hostsOnlyPlan, afterHostsOnly] };
        int hostsOnlyRan = 0;
        RemediationBatchPlanner.ExecuteAsync(hostsOnlySession, plan =>
        {
            hostsOnlyRan++;
            return Task.FromResult(new RemediationRunResult
            {
                PlanId = plan.PlanId,
                Disposition = RemediationRunDisposition.Completed,
                Success = false,
                Actions = plan.Actions.Select(a => new RemediationActionResult
                {
                    ActionId = a.ActionId,
                    Type = a.Type,
                    Target = a.Target,
                    Success = false,
                    ExecutionStatus = RemediationExecutionStatus.Failed,
                    VerificationStatus = RemediationVerificationStatus.Unknown
                }).ToList()
            });
        }).GetAwaiter().GetResult();
        Check("V055 仅含 BlockKnownDomains 的批次失败时仍严格中止后续批次",
            hostsOnlyRan == 1 && hostsOnlySession.InterruptionReasonCode == ReasonCodes.BatchIncomplete);

        // 核心动作失败时即使存在 hosts 辅助动作也必须中止后续批次。
        RemediationAction coreFailAction = new() { Type = RemediationActionType.QuarantineFile, Target = exePath, ExpectedSha256 = hash };
        RemediationAction auxOkAction = new() { Type = RemediationActionType.BlockKnownDomains, Target = "hosts", Domains = ["c2.invalid"] };
        RemediationPlan coreFailPlan = new() { Actions = [coreFailAction, auxOkAction] };
        RemediationPlan afterCoreFail = new() { Actions = [new() { Type = RemediationActionType.RepairSteamConfiguration, Target = @"C:\Lab\V055\steam3.cfg" }] };
        RemediationBatchSession coreFailSession = new() { Plans = [coreFailPlan, afterCoreFail] };
        int coreFailRan = 0;
        RemediationBatchPlanner.ExecuteAsync(coreFailSession, plan =>
        {
            coreFailRan++;
            return Task.FromResult(new RemediationRunResult
            {
                PlanId = plan.PlanId,
                Disposition = RemediationRunDisposition.Completed,
                Success = false,
                Actions =
                [
                    new()
                    {
                        ActionId = coreFailAction.ActionId,
                        Type = coreFailAction.Type,
                        Target = coreFailAction.Target,
                        Success = false,
                        ExecutionStatus = RemediationExecutionStatus.Failed,
                        VerificationStatus = RemediationVerificationStatus.Unknown
                    },
                    new()
                    {
                        ActionId = auxOkAction.ActionId,
                        Type = auxOkAction.Type,
                        Target = auxOkAction.Target,
                        Success = true,
                        ExecutionStatus = RemediationExecutionStatus.Succeeded,
                        VerificationStatus = RemediationVerificationStatus.Verified
                    }
                ]
            });
        }).GetAwaiter().GetResult();
        Check("V055 核心动作失败时即便 hosts 成功也严格中止后续批次",
            coreFailRan == 1 && coreFailSession.InterruptionReasonCode == ReasonCodes.BatchIncomplete);
    }

    private static async Task TestV055HostsSandboxResilienceAsync()
    {
        string sandbox = Path.Combine(Path.GetTempPath(), "SteamSentinel-V055-Hosts-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(sandbox);
        string hostsPath = Path.Combine(sandbox, "hosts");
        string realTargetDir = Path.Combine(sandbox, "real-dir");
        string junctionDir = Path.Combine(sandbox, "junction-dir");
        FileSystemAccessRule? denyRule = null;
        try
        {
            // 1. ReadOnly hosts 文件：写入成功并恢复 ReadOnly；回滚成功并恢复 ReadOnly；无 marker 跳过不改时间戳。
            const string originalContent = "127.0.0.1 localhost\r\n";
            await File.WriteAllTextAsync(hostsPath, originalContent, new UTF8Encoding(false));
            File.SetAttributes(hostsPath, File.GetAttributes(hostsPath) | FileAttributes.ReadOnly);
            Guid incidentId = Guid.NewGuid();
            int recordCalls = 0;

            MessageText blockMsg = await BrokerEngine.BlockDomainsInHostsFileAsync(
                hostsPath,
                incidentId,
                ["alpha.invalid", "ALPHA.INVALID", "beta.invalid"],
                _ =>
                {
                    recordCalls++;
                    return Task.CompletedTask;
                },
                CancellationToken.None);
            string afterAppend = await File.ReadAllTextAsync(hostsPath);
            bool readOnlyRestoredAfterWrite = (File.GetAttributes(hostsPath) & FileAttributes.ReadOnly) != 0;
            Check("V055 只读沙箱 hosts 可成功追加 C2 屏蔽段并恢复 ReadOnly 属性",
                recordCalls == 1 &&
                blockMsg.Message?.MessageId == "Backend.Broker.BrokerEngine.BlockDomainsAsync.02" &&
                afterAppend.Contains($"# SteamSentinel BEGIN {incidentId:N}", StringComparison.Ordinal) &&
                afterAppend.Contains("0.0.0.0 alpha.invalid", StringComparison.Ordinal) &&
                afterAppend.Contains(":: beta.invalid", StringComparison.Ordinal) &&
                readOnlyRestoredAfterWrite);

            await BrokerEngine.RemoveHostsMarkerAsync(incidentId, hostsPath, CancellationToken.None);
            string afterRollback = await File.ReadAllTextAsync(hostsPath);
            bool readOnlyRestoredAfterRollback = (File.GetAttributes(hostsPath) & FileAttributes.ReadOnly) != 0;
            Check("V055 只读沙箱 hosts 回滚移除 marker 并恢复 ReadOnly 属性",
                afterRollback.Contains("127.0.0.1 localhost", StringComparison.Ordinal) &&
                !afterRollback.Contains($"# SteamSentinel BEGIN {incidentId:N}", StringComparison.Ordinal) &&
                readOnlyRestoredAfterRollback);

            DateTime stampBeforeNoop = new(2024, 1, 2, 3, 4, 5, DateTimeKind.Utc);
            File.SetAttributes(hostsPath, File.GetAttributes(hostsPath) & ~FileAttributes.ReadOnly);
            File.SetLastWriteTimeUtc(hostsPath, stampBeforeNoop);
            File.SetAttributes(hostsPath, File.GetAttributes(hostsPath) | FileAttributes.ReadOnly);
            await BrokerEngine.RemoveHostsMarkerAsync(Guid.NewGuid(), hostsPath, CancellationToken.None);
            Check("V055 不含 marker 的只读沙箱 hosts 回滚直接跳过且不改动文件时间戳",
                File.GetLastWriteTimeUtc(hostsPath) == stampBeforeNoop &&
                (File.GetAttributes(hostsPath) & FileAttributes.ReadOnly) != 0);

            // 2. 显式 Deny Write ACL 触发 UnauthorizedAccessException，验证双语提示。
            File.SetAttributes(hostsPath, File.GetAttributes(hostsPath) & ~FileAttributes.ReadOnly);
            SecurityIdentifier? currentUser = WindowsIdentity.GetCurrent().User;
            FileInfo fileInfo = new(hostsPath);
            FileSecurity security = fileInfo.GetAccessControl();
            denyRule = new FileSystemAccessRule(
                currentUser!,
                FileSystemRights.Write,
                AccessControlType.Deny);
            security.AddAccessRule(denyRule);
            fileInfo.SetAccessControl(security);

            UnauthorizedAccessException? deniedEx = null;
            try
            {
                await BrokerEngine.AppendHostsBlockAsync(hostsPath, "\r\n# test\r\n", CancellationToken.None);
            }
            catch (UnauthorizedAccessException ex)
            {
                deniedEx = ex;
            }
            string zhMsg;
            using (DisplayText.UseCulture(DisplayText.Chinese))
            {
                zhMsg = deniedEx is null ? string.Empty : MessageExceptions.Describe(deniedEx).Display;
            }
            string enMsg;
            using (DisplayText.UseCulture(DisplayText.English))
            {
                enMsg = deniedEx is null ? string.Empty : MessageExceptions.Describe(deniedEx).Display;
            }
            Check("V055 hosts 拒绝写入保留 UnauthorizedAccessException 并输出双语大白话保护提示",
                deniedEx is not null &&
                deniedEx.InnerException is UnauthorizedAccessException &&
                zhMsg.Contains("安全软件", StringComparison.Ordinal) &&
                zhMsg.Contains("hosts 保护", StringComparison.Ordinal) &&
                zhMsg.Contains("不影响病毒主体清理", StringComparison.Ordinal) &&
                enMsg.Contains("security software", StringComparison.OrdinalIgnoreCase) &&
                enMsg.Contains("Core malware cleanup is unaffected", StringComparison.OrdinalIgnoreCase));

            // 清除 Deny ACE 后恢复继续做目录交接点测试。
            FileSecurity cleanSecurity = fileInfo.GetAccessControl();
            cleanSecurity.RemoveAccessRule(denyRule);
            fileInfo.SetAccessControl(cleanSecurity);
            denyRule = null;

            // 3. 防重解析点负例：目录交接点下的 hosts 路径直接拒绝，绝不穿透修改目标，也不误报成安全软件锁定。
            Directory.CreateDirectory(realTargetDir);
            string realHosts = Path.Combine(realTargetDir, "hosts");
            await File.WriteAllTextAsync(realHosts, "127.0.0.1 untouched\r\n", new UTF8Encoding(false));
            using Process? mklink = Process.Start(new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe"),
                Arguments = $"/c mklink /J \"{junctionDir}\" \"{realTargetDir}\"",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            mklink?.WaitForExit(10_000);
            string junctionHosts = Path.Combine(junctionDir, "hosts");
            UnauthorizedAccessException? reparseEx = null;
            try
            {
                await BrokerEngine.AppendHostsBlockAsync(junctionHosts, "\r\n0.0.0.0 evil.invalid\r\n", CancellationToken.None);
            }
            catch (UnauthorizedAccessException ex)
            {
                reparseEx = ex;
            }
            string reparseZh;
            using (DisplayText.UseCulture(DisplayText.Chinese))
            {
                reparseZh = reparseEx is null ? string.Empty : MessageExceptions.Describe(reparseEx).Display;
            }
            Check("V055 重解析点 hosts 路径被拒绝且不穿透修改目标或误报为安全软件锁定",
                mklink?.ExitCode == 0 &&
                reparseEx is not null &&
                !reparseZh.Contains("安全软件", StringComparison.Ordinal) &&
                (await File.ReadAllTextAsync(realHosts)).Trim() == "127.0.0.1 untouched");
        }
        finally
        {
            if (denyRule is not null && File.Exists(hostsPath))
            {
                try
                {
                    FileInfo info = new(hostsPath);
                    FileSecurity sec = info.GetAccessControl();
                    sec.RemoveAccessRule(denyRule);
                    info.SetAccessControl(sec);
                }
                catch { }
            }
            try
            {
                if (File.Exists(hostsPath))
                    File.SetAttributes(hostsPath, FileAttributes.Normal);
            }
            catch { }
            try
            {
                if (Directory.Exists(junctionDir))
                    Directory.Delete(junctionDir, recursive: false);
            }
            catch { }
            try
            {
                if (Directory.Exists(sandbox))
                    Directory.Delete(sandbox, recursive: true);
            }
            catch { }
        }
    }
}
