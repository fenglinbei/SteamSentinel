using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using SteamSentinel.App;
using SteamSentinel.App.Controls;
using SteamSentinel.App.Localization;
using SteamSentinel.App.Services;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    /// <summary>
    /// v0.5.3 跨重启等待持久化、ClosureWaitCoordinator 渐进退避与三退出条件、
    /// ClosureTriageCard 三状态 UI 状态机与双语词条自检。
    /// </summary>
    private static async Task TestV053TriageCardAndWaitAsync(string root)
    {
        string work = Path.Combine(root, "v053-triage-wait-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(work);
        try
        {
            TestV053PendingClosureWaitStore(work);
            await TestV053ClosureWaitCoordinatorAsync(work);
            TestV053LocalizationKeys();
            UiFixtureApplication.RunOnStaApplication(_ =>
            {
                TestV053ClosureTriageCardStateMachineUi();
                TestV053MainWindowClosureTriageCardHostUi();
            });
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

    private sealed class V053MockStartupRegistration : IClosureWaitStartupRegistration
    {
        public bool IsRegistered { get; private set; }
        public int RegisterCalls { get; private set; }
        public int UnregisterCalls { get; private set; }
        public string? LastLaunchArguments { get; private set; }

        public void Register(string launchArguments)
        {
            RegisterCalls++;
            LastLaunchArguments = launchArguments;
            IsRegistered = true;
        }

        public void Unregister()
        {
            UnregisterCalls++;
            IsRegistered = false;
        }
    }

    private static void TestV053PendingClosureWaitStore(string work)
    {
        string storeDir = Path.Combine(work, "wait-store");
        Directory.CreateDirectory(storeDir);
        string storePath = Path.Combine(storeDir, "pending-closure-wait.json");

        PendingClosureWaitStore storeA = new(storePath);
        Check("V053 PendingClosureWaitStore 缺失文件返回 null 且 FilePath 准确",
            storeA.FilePath == storePath && storeA.Load() is null);

        DateTimeOffset started = new(2026, 12, 24, 1, 0, 0, TimeSpan.Zero);
        DateTimeOffset nextPoll = started.AddMinutes(5);
        PendingClosureWaitRecord record = new(
            TicketCode: "SS-7K9M-2Q4P",
            BlockerLocalPaths: [@"C:\Users\TestUser\AppData\Local\DeskMate\unknown.exe"],
            BlockerDisplayPaths: [@"%LOCALAPPDATA%\DeskMate\unknown.exe"],
            IntendedTargetKeys: [@"target|C:\Steam\steam.cfg", @"target|C:\Users\TestUser\AppData\Local\DeskMate\watchdog.ps1"],
            BaseRuleVersion: "2026.12.23.1",
            StartedAtUtc: started,
            PollAttemptCount: 1,
            NextPollAtUtc: nextPoll,
            Resolution: ClosureWaitResolution.None,
            ResolvedRuleVersion: null);

        storeA.Save(record);
        string[] leftoverTmp = Directory.GetFiles(storeDir, "*.tmp");

        // 模拟跨重启：全新实例读取同一落盘文件
        PendingClosureWaitStore storeB = new(storePath);
        PendingClosureWaitRecord? reloaded = storeB.Load();

        bool roundTripOk =
            leftoverTmp.Length == 0 &&
            reloaded is not null &&
            reloaded.TicketCode == record.TicketCode &&
            reloaded.BlockerLocalPaths.SequenceEqual(record.BlockerLocalPaths) &&
            reloaded.BlockerDisplayPaths.SequenceEqual(record.BlockerDisplayPaths) &&
            reloaded.IntendedTargetKeys.SequenceEqual(record.IntendedTargetKeys) &&
            reloaded.BaseRuleVersion == record.BaseRuleVersion &&
            reloaded.StartedAtUtc == record.StartedAtUtc &&
            reloaded.PollAttemptCount == record.PollAttemptCount &&
            reloaded.NextPollAtUtc == record.NextPollAtUtc &&
            reloaded.Resolution == ClosureWaitResolution.None &&
            reloaded.ResolvedRuleVersion is null;
        Check("V053 PendingClosureWaitStore 原子写入无残留 .tmp 且跨实例重读（模拟重启）完全一致", roundTripOk);

        // 清理删除与幂等性
        storeB.Clear();
        storeB.Clear();
        Check("V053 PendingClosureWaitStore Clear 删除落盘文件且可幂等调用",
            !File.Exists(storePath) && storeA.Load() is null);

        // 损坏 JSON 与超限文件容错返回 null，不抛未捕获异常
        File.WriteAllText(storePath, "{broken-json", Encoding.UTF8);
        bool corruptReturnsNull = storeA.Load() is null;
        File.WriteAllText(storePath, new string(' ', 256 * 1024), Encoding.UTF8);
        bool oversizeReturnsNull = storeA.Load() is null;
        storeA.Clear();

        // 非法记录（诊断码非法或路径数不一致）在 Save 阶段 fail-closed 抛 InvalidDataException
        bool invalidTicketRejected = false;
        try
        {
            storeA.Save(record with { TicketCode = "INVALID-CODE" });
        }
        catch (InvalidDataException) { invalidTicketRejected = true; }

        bool mismatchPathsRejected = false;
        try
        {
            storeA.Save(record with { BlockerDisplayPaths = [] });
        }
        catch (InvalidDataException) { mismatchPathsRejected = true; }

        Check("V053 PendingClosureWaitStore 损坏/超限文件安全返回 null 且非法记录保存拒绝",
            corruptReturnsNull && oversizeReturnsNull && invalidTicketRejected && mismatchPathsRejected);
    }

    private static async Task TestV053ClosureWaitCoordinatorAsync(string work)
    {
        // 1. 退避序列：5m -> 15m -> 30m -> 60m（上限 60m）
        Check("V053 ClosureWaitCoordinator 静态退避序列严格为 5m/15m/30m/60m 且超索引封顶 60m",
            ClosureWaitCoordinator.BackoffIntervals.Count == 4 &&
            ClosureWaitCoordinator.BackoffIntervals[0] == TimeSpan.FromMinutes(5) &&
            ClosureWaitCoordinator.BackoffIntervals[1] == TimeSpan.FromMinutes(15) &&
            ClosureWaitCoordinator.BackoffIntervals[2] == TimeSpan.FromMinutes(30) &&
            ClosureWaitCoordinator.BackoffIntervals[3] == TimeSpan.FromMinutes(60) &&
            ClosureWaitCoordinator.GetBackoffDelay(0) == TimeSpan.FromMinutes(5) &&
            ClosureWaitCoordinator.GetBackoffDelay(1) == TimeSpan.FromMinutes(15) &&
            ClosureWaitCoordinator.GetBackoffDelay(2) == TimeSpan.FromMinutes(30) &&
            ClosureWaitCoordinator.GetBackoffDelay(3) == TimeSpan.FromMinutes(60) &&
            ClosureWaitCoordinator.GetBackoffDelay(8) == TimeSpan.FromMinutes(60));

        string coordDir = Path.Combine(work, "coordinator");
        Directory.CreateDirectory(coordDir);
        string blockerPath = Path.Combine(coordDir, "unknown-blocker.exe");
        await File.WriteAllTextAsync(blockerPath, "MZ-INERT-WAIT-COORDINATOR-BLOCKER-FIXTURE");
        string blockerHash = await Hashing.Sha256FileAsync(blockerPath);
        const string displayPath = @"%LOCALAPPDATA%\DeskMate\unknown-blocker.exe";
        string[] intendedKeys = [@"target|C:\Steam\steam.cfg"];

        DateTimeOffset now = new(2026, 12, 24, 2, 0, 0, TimeSpan.Zero);
        RuleSet? nextRuleResult = new() { SchemaVersion = "3", Version = "2026.12.24.1" };
        bool throwOnFetch = false;

        Task<RuleSet?> FetchRulesAsync(CancellationToken _)
        {
            if (throwOnFetch) throw new HttpRequestException("simulated offline poll failure");
            return Task.FromResult<RuleSet?>(nextRuleResult);
        }

        string storePath = Path.Combine(coordDir, "wait-backoff.json");
        PendingClosureWaitStore store = new(storePath);
        V053MockStartupRegistration startupReg = new();
        ClosureWaitCoordinator coordinator = new(store, startupReg, () => now, FetchRulesAsync);

        int stateChangedCount = 0;
        coordinator.StateChanged += (_, _) => stateChangedCount++;

        // 输入边界校验
        bool badTicketThrows = false;
        try { coordinator.BeginWait("BAD", [blockerPath], [displayPath], intendedKeys, "2026.12.23.1"); }
        catch (ArgumentException) { badTicketThrows = true; }

        bool emptyBlockersThrows = false;
        try { coordinator.BeginWait("SS-1A2B-3C4D", [], [], intendedKeys, "2026.12.23.1"); }
        catch (ArgumentException) { emptyBlockersThrows = true; }

        bool mismatchedPathsThrows = false;
        try { coordinator.BeginWait("SS-1A2B-3C4D", [blockerPath], [], intendedKeys, "2026.12.23.1"); }
        catch (ArgumentException) { mismatchedPathsThrows = true; }

        Check("V053 ClosureWaitCoordinator.BeginWait 拒绝非法诊断码、空阻塞列表与路径数不匹配",
            badTicketThrows && emptyBlockersThrows && mismatchedPathsThrows);

        // 启动等待并推进 4 次未决轮询验证退避序列 5m -> 15m -> 30m -> 60m -> 60m
        PendingClosureWaitRecord started = coordinator.BeginWait(
            "SS-7K9M-2Q4P",
            [blockerPath],
            [displayPath],
            intendedKeys,
            "2026.12.23.1");

        bool beginOk =
            coordinator.State == ClosureWaitState.Waiting &&
            coordinator.ResumesAfterRestart &&
            startupReg.IsRegistered &&
            startupReg.LastLaunchArguments == ClosureWaitCoordinator.StartupArguments &&
            started.PollAttemptCount == 0 &&
            started.NextPollAtUtc == now.AddMinutes(5) &&
            coordinator.GetDelayUntilNextPoll() == TimeSpan.FromMinutes(5) &&
            stateChangedCount >= 1;

        now = now.AddMinutes(5);
        bool dueAtZero = coordinator.GetDelayUntilNextPoll() == TimeSpan.Zero;
        ClosureWaitState s1 = await coordinator.PollAsync();
        DateTimeOffset? next1 = coordinator.Current?.NextPollAtUtc;
        bool p1Ok = s1 == ClosureWaitState.Waiting && coordinator.Current?.PollAttemptCount == 1 && next1 == now.AddMinutes(15);

        now = now.AddMinutes(15);
        ClosureWaitState s2 = await coordinator.PollAsync();
        DateTimeOffset? next2 = coordinator.Current?.NextPollAtUtc;
        bool p2Ok = s2 == ClosureWaitState.Waiting && coordinator.Current?.PollAttemptCount == 2 && next2 == now.AddMinutes(30);

        now = now.AddMinutes(30);
        ClosureWaitState s3 = await coordinator.PollAsync();
        DateTimeOffset? next3 = coordinator.Current?.NextPollAtUtc;
        bool p3Ok = s3 == ClosureWaitState.Waiting && coordinator.Current?.PollAttemptCount == 3 && next3 == now.AddMinutes(60);

        now = now.AddMinutes(60);
        ClosureWaitState s4 = await coordinator.PollAsync();
        DateTimeOffset? next4 = coordinator.Current?.NextPollAtUtc;
        bool p4Ok = s4 == ClosureWaitState.Waiting && coordinator.Current?.PollAttemptCount == 4 && next4 == now.AddMinutes(60);

        Check("V053 ClosureWaitCoordinator 登记 RunOnce 并严格按 5m→15m→30m→60m→60m 退避推进",
            beginOk && dueAtZero && p1Ok && p2Ok && p3Ok && p4Ok);

        // 模拟跨重启恢复：新协调器实例 + 新 startup mock 共享同一 store
        V053MockStartupRegistration restoredReg = new();
        ClosureWaitCoordinator restoredCoord = new(store, restoredReg, () => now, FetchRulesAsync);
        ClosureWaitState restoredState = restoredCoord.Restore();
        Check("V053 ClosureWaitCoordinator.Restore 跨重启恢复等待态并重新登记 RunOnce",
            restoredState == ClosureWaitState.Waiting &&
            restoredCoord.State == ClosureWaitState.Waiting &&
            restoredCoord.Current?.TicketCode == "SS-7K9M-2Q4P" &&
            restoredCoord.Current.IntendedTargetKeys.SequenceEqual(intendedKeys) &&
            restoredReg.IsRegistered &&
            restoredCoord.ResumesAfterRestart);

        // 取消等待清空落盘状态与 RunOnce
        restoredCoord.CancelWait();
        Check("V053 ClosureWaitCoordinator.CancelWait 清空落盘状态、撤销 RunOnce 并回到 None",
            restoredCoord.State == ClosureWaitState.None &&
            restoredCoord.Current is null &&
            !restoredReg.IsRegistered &&
            store.Load() is null &&
            restoredCoord.GetDelayUntilNextPoll() is null);

        // 退出条件 1：ConfirmedMalware
        V053MockStartupRegistration regMalware = new();
        ClosureWaitCoordinator coordMalware = new(store, regMalware, () => now, FetchRulesAsync);
        coordMalware.BeginWait("SS-MALW-0001", [blockerPath], [displayPath], intendedKeys, "2026.12.23.1");
        nextRuleResult = new RuleSet
        {
            SchemaVersion = "3",
            Version = "2026.12.24.2",
            KnownHashes =
            [
                new HashRule
                {
                    Id = "STEAMALERT-RESIDENT-20261224",
                    Sha256 = blockerHash,
                    Label = "Confirmed Malware Variant",
                    Severity = FindingSeverity.Critical,
                    Malware = true
                }
            ]
        };
        ClosureWaitState malwareState = await coordMalware.PollAsync();
        bool malwareOk =
            malwareState == ClosureWaitState.ReadyToContinue &&
            coordMalware.State == ClosureWaitState.ReadyToContinue &&
            coordMalware.Current is { Resolution: ClosureWaitResolution.ConfirmedMalware, ResolvedRuleVersion: "2026.12.24.2", NextPollAtUtc: null } &&
            !regMalware.IsRegistered;
        coordMalware.CompleteWait();
        Check("V053 ClosureWaitCoordinator ConfirmedMalware 退出清除 RunOnce 进入 ReadyToContinue 且 CompleteWait 清空",
            malwareOk && coordMalware.State == ClosureWaitState.None && store.Load() is null);

        // 退出条件 2：ConfirmedBenign (BENIGN-CLEARED-*, Malware == false)
        V053MockStartupRegistration regBenign = new();
        ClosureWaitCoordinator coordBenign = new(store, regBenign, () => now, FetchRulesAsync);
        coordBenign.BeginWait("SS-BNGN-0002", [blockerPath], [displayPath], intendedKeys, "2026.12.23.1");
        nextRuleResult = new RuleSet
        {
            SchemaVersion = "3",
            Version = "2026.12.24.3",
            KnownHashes =
            [
                new HashRule
                {
                    Id = SteamAlertClosurePreflight.BenignClearedRulePrefix + "20261224-02",
                    Sha256 = blockerHash,
                    Label = "Confirmed Benign Utility",
                    Severity = FindingSeverity.Information,
                    Malware = false
                }
            ]
        };
        ClosureWaitState benignState = await coordBenign.PollAsync();
        bool benignOk =
            benignState == ClosureWaitState.ReadyToContinue &&
            coordBenign.State == ClosureWaitState.ReadyToContinue &&
            coordBenign.Current is { Resolution: ClosureWaitResolution.ConfirmedBenign, ResolvedRuleVersion: "2026.12.24.3", NextPollAtUtc: null } &&
            !regBenign.IsRegistered;
        coordBenign.CompleteWait();
        Check("V053 ClosureWaitCoordinator ConfirmedBenign 退出清除 RunOnce 进入 ReadyToContinue",
            benignOk && coordBenign.State == ClosureWaitState.None);

        // 回归：目录路径绝不误判为 FileGone；UNC/ADS 被拒；多阻塞项部分恶意+部分未知时继续 Waiting
        string blockerDir = Path.Combine(coordDir, "blocker-dir");
        Directory.CreateDirectory(blockerDir);
        V053MockStartupRegistration regDir = new();
        ClosureWaitCoordinator coordDirWait = new(store, regDir, () => now, FetchRulesAsync);
        coordDirWait.BeginWait("SS-DIRW-0004", [blockerDir], [@"%LOCALAPPDATA%\DeskMate\blocker-dir"], intendedKeys, "2026.12.23.1");
        ClosureWaitState dirState = await coordDirWait.PollAsync();
        bool uncRejected = false;
        try { store.Save(new PendingClosureWaitRecord("SS-UNCT-0005", [@"\\server\share\x.exe"], ["x"], [], "2026.12.23.1", now, 0, null, ClosureWaitResolution.None, null)); }
        catch (InvalidDataException) { uncRejected = true; }
        bool adsRejected = false;
        try { store.Save(new PendingClosureWaitRecord("SS-ADST-0006", [@"C:\Temp\x.exe:stream"], ["x"], [], "2026.12.23.1", now, 0, null, ClosureWaitResolution.None, null)); }
        catch (InvalidDataException) { adsRejected = true; }

        string secondUnknown = Path.Combine(coordDir, "still-unknown.exe");
        await File.WriteAllTextAsync(secondUnknown, "MZ-INERT-STILL-UNKNOWN-FIXTURE");
        V053MockStartupRegistration regPartial = new();
        ClosureWaitCoordinator coordPartial = new(store, regPartial, () => now, FetchRulesAsync);
        coordPartial.BeginWait("SS-PART-0007", [blockerPath, secondUnknown], [displayPath, @"%LOCALAPPDATA%\DeskMate\still-unknown.exe"], intendedKeys, "2026.12.23.1");
        nextRuleResult = new RuleSet
        {
            SchemaVersion = "3",
            Version = "2026.12.24.4",
            KnownHashes =
            [
                new HashRule
                {
                    Id = "STEAMALERT-RESIDENT-PARTIAL",
                    Sha256 = blockerHash,
                    Label = "Only first blocker confirmed malware",
                    Severity = FindingSeverity.Critical,
                    Malware = true
                }
            ]
        };
        ClosureWaitState partialState = await coordPartial.PollAsync();

        string procKey = MainWindow.BuildIntendedTargetKey(new Finding
        {
            Category = FindingCategory.Process,
            Target = blockerPath,
            SuggestedActions = [SuggestedActionKind.StopProcess]
        });
        string fileKey = MainWindow.BuildIntendedTargetKey(new Finding
        {
            Category = FindingCategory.File,
            Target = blockerPath,
            SuggestedActions = [SuggestedActionKind.QuarantineFile]
        });

        Check("V053 ClosureWaitCoordinator 回归：目录不误判 FileGone、拒 UNC/ADS、部分恶意继续等待且 IntendedTargetKey 区分动作类别",
            dirState == ClosureWaitState.Waiting &&
            regDir.IsRegistered &&
            uncRejected &&
            adsRejected &&
            partialState == ClosureWaitState.Waiting &&
            regPartial.IsRegistered &&
            !string.Equals(procKey, fileKey, StringComparison.OrdinalIgnoreCase));
        coordDirWait.CancelWait();
        coordPartial.CancelWait();

        // 回归：混合终态（A 恶意 + B 良性）落盘跨重启 Restore() 仅保留 A 且 PreserveEmptySelection 持久化
        string secondBenignHash = await Hashing.Sha256FileAsync(secondUnknown);
        V053MockStartupRegistration regMixed = new();
        ClosureWaitCoordinator coordMixed = new(store, regMixed, () => now, FetchRulesAsync);
        coordMixed.BeginWait("SS-MIXD-0008", [blockerPath, secondUnknown], [displayPath, @"%LOCALAPPDATA%\DeskMate\still-unknown.exe"], [], "2026.12.23.1", preserveEmptySelection: true);
        nextRuleResult = new RuleSet
        {
            SchemaVersion = "3",
            Version = "2026.12.24.5",
            KnownHashes =
            [
                new HashRule { Id = "STEAMALERT-RESIDENT-MIXED", Sha256 = blockerHash, Label = "A malware", Severity = FindingSeverity.Critical, Malware = true },
                new HashRule { Id = SteamAlertClosurePreflight.BenignClearedRulePrefix + "MIXED-B", Sha256 = secondBenignHash, Label = "B benign", Severity = FindingSeverity.Information, Malware = false }
            ]
        };
        ClosureWaitState mixedResolved = await coordMixed.PollAsync();
        ClosureWaitCoordinator coordRestoredMixed = new(store, new V053MockStartupRegistration(), () => now, FetchRulesAsync);
        ClosureWaitState restoredMixedState = coordRestoredMixed.Restore();
        Check("V053 ClosureWaitCoordinator 回归：混合终态跨重启仅保留 ConfirmedMalwarePaths 且 PreserveEmptySelection 持久化",
            mixedResolved == ClosureWaitState.ReadyToContinue &&
            restoredMixedState == ClosureWaitState.ReadyToContinue &&
            coordRestoredMixed.Current is { PreserveEmptySelection: true } &&
            coordRestoredMixed.ConfirmedMalwarePaths.Count == 1 &&
            string.Equals(coordRestoredMixed.ConfirmedMalwarePaths[0], blockerPath, StringComparison.OrdinalIgnoreCase));
        coordRestoredMixed.CompleteWait();

        // 退出条件 3：FileGone（即使拉取规则失败或返回 null 也应正确判 FileGone 并清除 RunOnce）
        V053MockStartupRegistration regGone = new();
        ClosureWaitCoordinator coordGone = new(store, regGone, () => now, FetchRulesAsync);
        coordGone.BeginWait("SS-GONE-0003", [blockerPath], [displayPath], intendedKeys, "2026.12.23.1");
        File.Delete(blockerPath);
        throwOnFetch = true;
        ClosureWaitState goneState = await coordGone.PollAsync();
        throwOnFetch = false;
        bool goneOk =
            goneState == ClosureWaitState.ReadyToContinue &&
            coordGone.State == ClosureWaitState.ReadyToContinue &&
            coordGone.Current is { Resolution: ClosureWaitResolution.FileGone, ResolvedRuleVersion: null, NextPollAtUtc: null } &&
            !regGone.IsRegistered;
        coordGone.CompleteWait();
        Check("V053 ClosureWaitCoordinator FileGone 在文件消失（即使规则拉取失败）时清除 RunOnce 进入 ReadyToContinue",
            goneOk && coordGone.State == ClosureWaitState.None);
    }

    private static void TestV053LocalizationKeys()
    {
        string[] keys =
        [
            "Rule.STEAMALERT-RESIDENT-20261213.label",
            "Rule.STEAMALERT-RESIDENT-20261213.evidence",
            "Rule.STEAMALERT-CORE-20261213.label",
            "Rule.STEAMALERT-CORE-20261213.evidence",
            "V053.DiagnosticSwitch.Label",
            "V053.DiagnosticSwitch.PreviewButton",
            "V053.DiagnosticSwitch.PreviewSummary",
            "V053.ClosureCard.Action.UpdateRules",
            "V053.ClosureCard.Action.SubmitDiagnostic",
            "V053.ClosureCard.Action.RetryAsAdmin",
            "V053.ClosureCard.Action.Rescan",
            "V053.ClosureCard.Action.CopyInfo",
            "V053.ClosureCard.Action.CopyPath",
            "V053.ClosureWait.Action.StopWaiting",
            "V053.ClosureWait.Action.Continue"
        ];
        bool HasCjk(string text) => Regex.IsMatch(text, @"[\u4e00-\u9fff]");

        bool allOk = true;
        foreach (string key in keys)
        {
            string zh, en;
            using (DisplayText.UseCulture(DisplayText.Chinese)) zh = DisplayText.Get(key);
            using (DisplayText.UseCulture(DisplayText.English)) en = DisplayText.Get(key);
            if (string.IsNullOrWhiteSpace(zh) || string.IsNullOrWhiteSpace(en) ||
                zh.Contains("Unrecognized display", StringComparison.Ordinal) ||
                en.Contains("Unrecognized display", StringComparison.Ordinal) ||
                HasCjk(en))
            {
                allOk = false;
                break;
            }
        }
        Check("V053 双语资源键（规则 20261213 + ClosureCard/ClosureWait/DiagnosticSwitch）中英文完整且英文无中文残留", allOk);
    }

    private static void TestV053ClosureTriageCardStateMachineUi()
    {
        static ClosureBlockerItem MakeBlocker(ClosureBlockReason reason, string fileName = "unknown.exe") => new(
            DisplayPath: $@"%LOCALAPPDATA%\DeskMate\{fileName}",
            LocalPath: $@"C:\Users\InertUser\AppData\Local\DeskMate\{fileName}",
            FileName: fileName,
            Reason: reason,
            ErrorCode: "closure.resident_unknown_payload",
            IsRunning: false,
            HasAutostartReference: false,
            IsSigned: false,
            FileSizeBytes: 65536,
            Sha256: new string('A', 64),
            Fingerprint: new ClosureBlockerFingerprint(true, 1, [], false, [], "Ok", "64KB-256KB"));

        static ClosurePreflightSnapshot MakeSnapshot(
            IReadOnlyList<ClosureBlockerItem> blockers,
            IReadOnlyList<string>? incompleteChecks = null) => new(
            IsBlocked: true,
            SummaryErrorCode: blockers.FirstOrDefault()?.ErrorCode ?? "closure.resident_unknown_payload",
            Blockers: blockers,
            PlaceholderNotes: [],
            IncompleteChecks: incompleteChecks ?? [],
            CheckedAtUtc: new DateTimeOffset(2026, 12, 24, 0, 30, 0, TimeSpan.Zero));

        static bool HasForbiddenText(FrameworkElement root)
        {
            string[] forbidden =
            [
                "打开位置", "打开文件位置", "Open location", "Open file location", "Open folder",
                "离线包", "离线ZIP", "离线导出", "Export ZIP"
            ];
            IEnumerable<string> texts = UiLayoutHarness.Descendants<Button>(root)
                .Select(b => b.Content?.ToString() ?? string.Empty)
                .Concat(UiLayoutHarness.Descendants<TextBlock>(root).Select(t => t.Text ?? string.Empty));
            return texts.Any(text => forbidden.Any(bad => text.Contains(bad, StringComparison.OrdinalIgnoreCase)));
        }

        CultureInfo originalCulture = DisplayText.ApplicationCulture;
        try
        {
            foreach (CultureInfo culture in new[] { DisplayText.Chinese, DisplayText.English })
            {
                Localizer.Instance.ApplyLanguage(culture);
                using IDisposable cultureScope = DisplayText.UseCulture(culture);
                string tag = culture.Name;

                ClosureTriageCard card = new();
                Window hostWindow = new() { Content = card, Width = 860, Height = 560 };
                try
                {
                    using UiLayoutHarness layout = new(hostWindow, 860, 560);

                    CheckBox identifierSwitch = (CheckBox)card.FindName("ClosureIdentifierSwitch");
                    Button previewButton = (Button)card.FindName("ClosurePreviewButton");
                    TextBox previewText = (TextBox)card.FindName("ClosurePreviewText");
                    Button primaryButton = (Button)card.FindName("ClosurePrimaryButton");
                    Button submitDiagButton = (Button)card.FindName("ClosureSubmitDiagnosticButton");
                    Button copyInfoButton = (Button)card.FindName("ClosureCopyInfoButton");
                    Button copyPathButton = (Button)card.FindName("ClosureCopyPathButton");
                    TextBlock ticketCodeText = (TextBlock)card.FindName("ClosureTicketCodeText");
                    TextBlock waitHintText = (TextBlock)card.FindName("ClosureWaitHintText");
                    Button cancelWaitButton = (Button)card.FindName("ClosureCancelWaitButton");
                    TextBlock incompleteChecksText = (TextBlock)card.FindName("ClosureIncompleteChecksText");

                    List<bool> previewArgs = [];
                    List<string> copiedTexts = [];
                    List<ClosureTriagePrimaryAction> primaryEvents = [];
                    int submitDiagEvents = 0;
                    int cancelWaitEvents = 0;

                    card.PreviewProvider = includeId =>
                    {
                        previewArgs.Add(includeId);
                        return includeId ? "{\"identifiersIncluded\":true}" : "{\"identifiersIncluded\":false}";
                    };
                    card.CopyToClipboard = text => copiedTexts.Add(text);
                    card.PrimaryActionRequested += (_, action) => primaryEvents.Add(action);
                    card.SubmitDiagnosticRequested += (_, _) => submitDiagEvents++;
                    card.CancelWaitRequested += (_, _) => cancelWaitEvents++;

                    bool initialCollapsedOk =
                        card.State == ClosureWaitState.None &&
                        card.Visibility == Visibility.Collapsed &&
                        !card.IncludeBlockerIdentifiers;

                    // 状态一：UnknownPayload（不可更新规则）-> 主按钮 SubmitDiagnostic，开关默认关，无管理员误导，无打开位置
                    ClosurePreflightSnapshot unknownSnap = MakeSnapshot(
                        [MakeBlocker(ClosureBlockReason.UnknownPayload, "mystery.exe")],
                        ["closure.scheduled_tasks_access_denied"]);
                    card.ShowNeedsAction(unknownSnap, rulesUpdateAvailable: false);
                    card.RefreshLocalizedTexts();
                    layout.Refresh();

                    string adminActionLabel = DisplayText.Get("V053.ClosureCard.Action.RetryAsAdmin");
                    string primaryUnknownText = primaryButton.Content?.ToString() ?? string.Empty;
                    bool unknownDefaultOffOk =
                        card.State == ClosureWaitState.NeedsAction &&
                        card.Visibility == Visibility.Visible &&
                        card.PrimaryAction == ClosureTriagePrimaryAction.SubmitDiagnostic &&
                        primaryButton.Visibility == Visibility.Visible &&
                        primaryUnknownText == DisplayText.Get("V053.ClosureCard.Action.SubmitDiagnostic") &&
                        !primaryUnknownText.Contains(adminActionLabel, StringComparison.OrdinalIgnoreCase) &&
                        !primaryUnknownText.Contains("管理员", StringComparison.Ordinal) &&
                        !primaryUnknownText.Contains("Administrator", StringComparison.OrdinalIgnoreCase) &&
                        identifierSwitch.Visibility == Visibility.Visible &&
                        identifierSwitch.IsChecked == false &&
                        !card.IncludeBlockerIdentifiers &&
                        incompleteChecksText.Visibility == Visibility.Visible &&
                        !string.IsNullOrWhiteSpace(incompleteChecksText.Text) &&
                        !HasForbiddenText(card);

                    // 勾选识别码开关并点击预览，再重新 ShowNeedsAction 验证复位回关闭
                    identifierSwitch.IsChecked = true;
                    layout.Refresh();
                    bool toggledOnOk = card.IncludeBlockerIdentifiers;
                    previewButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    layout.Refresh();
                    bool previewSyncedOk = previewArgs.Contains(true) && previewText.Text.Contains("\"identifiersIncluded\":true", StringComparison.Ordinal);

                    copyInfoButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    copyPathButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    bool copyButtonsOk = copiedTexts.Count >= 2 && copiedTexts.All(t => !string.IsNullOrWhiteSpace(t));

                    // UnknownPayload + 规则可更新 -> 主按钮 UpdateRulesAndRetry，且识别码开关复位为关
                    card.ShowNeedsAction(unknownSnap, rulesUpdateAvailable: true);
                    layout.Refresh();
                    bool unknownUpdateRuleOk =
                        card.PrimaryAction == ClosureTriagePrimaryAction.UpdateRulesAndRetry &&
                        (primaryButton.Content?.ToString() ?? string.Empty) == DisplayText.Get("V053.ClosureCard.Action.UpdateRules") &&
                        identifierSwitch.IsChecked == false &&
                        !card.IncludeBlockerIdentifiers;

                    Check($"V053({tag}) ClosureTriageCard 状态一 UnknownPayload 默认关识别码开关、无打开位置/无管理员误导且可切换规则更新",
                        initialCollapsedOk && unknownDefaultOffOk && toggledOnOk && previewSyncedOk && copyButtonsOk && unknownUpdateRuleOk);

                    // 状态一分流：AccessDenied -> RetryAsAdministrator + 次按钮提交诊断
                    card.ShowNeedsAction(MakeSnapshot([MakeBlocker(ClosureBlockReason.AccessDenied, "locked.exe")]), rulesUpdateAvailable: false);
                    layout.Refresh();
                    submitDiagButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    bool accessDeniedOk =
                        card.PrimaryAction == ClosureTriagePrimaryAction.RetryAsAdministrator &&
                        (primaryButton.Content?.ToString() ?? string.Empty) == DisplayText.Get("V053.ClosureCard.Action.RetryAsAdmin") &&
                        submitDiagButton.Visibility == Visibility.Visible &&
                        submitDiagEvents == 1 &&
                        !HasForbiddenText(card);

                    // 状态一分流：FileChanged -> Rescan
                    card.ShowNeedsAction(MakeSnapshot([MakeBlocker(ClosureBlockReason.FileChanged, "changed.exe")]), rulesUpdateAvailable: false);
                    layout.Refresh();
                    bool fileChangedOk =
                        card.PrimaryAction == ClosureTriagePrimaryAction.Rescan &&
                        (primaryButton.Content?.ToString() ?? string.Empty) == DisplayText.Get("V053.ClosureCard.Action.Rescan") &&
                        !HasForbiddenText(card);

                    // 状态一分流：ReparsePointRejected -> SubmitDiagnostic 且隐藏识别码开关
                    card.ShowNeedsAction(MakeSnapshot([MakeBlocker(ClosureBlockReason.ReparsePointRejected, "link.exe")]), rulesUpdateAvailable: false);
                    layout.Refresh();
                    identifierSwitch.IsChecked = true;
                    bool reparseOk =
                        card.PrimaryAction == ClosureTriagePrimaryAction.SubmitDiagnostic &&
                        identifierSwitch.Visibility == Visibility.Collapsed &&
                        !card.IncludeBlockerIdentifiers &&
                        !HasForbiddenText(card);

                    // 混合原因含 UnknownPayload + AccessDenied -> 坚持按 UnknownPayload 走，绝不引导管理员
                    card.ShowNeedsAction(MakeSnapshot([
                        MakeBlocker(ClosureBlockReason.AccessDenied, "locked.exe"),
                        MakeBlocker(ClosureBlockReason.UnknownPayload, "mystery.exe")
                    ]), rulesUpdateAvailable: false);
                    layout.Refresh();
                    bool mixedNoAdminMisleadOk = card.PrimaryAction == ClosureTriagePrimaryAction.SubmitDiagnostic;

                    Check($"V053({tag}) ClosureTriageCard 状态一按 AccessDenied/FileChanged/ReparsePointRejected 及混合原因精准分流",
                        accessDeniedOk && fileChangedOk && reparseOk && mixedNoAdminMisleadOk);

                    // 状态二：Waiting -> 展示 SS-XXXX-XXXX 诊断码、跨重启提示与「不再等待」按钮，主按钮收起
                    PendingClosureWaitRecord waitingRecord = new(
                        TicketCode: "SS-7K9M-2Q4P",
                        BlockerLocalPaths: [@"C:\Users\InertUser\AppData\Local\DeskMate\mystery.exe"],
                        BlockerDisplayPaths: [@"%LOCALAPPDATA%\DeskMate\mystery.exe"],
                        IntendedTargetKeys: [@"target|C:\Steam\steam.cfg"],
                        BaseRuleVersion: "2026.12.23.1",
                        StartedAtUtc: new DateTimeOffset(2026, 12, 24, 1, 0, 0, TimeSpan.Zero),
                        PollAttemptCount: 0,
                        NextPollAtUtc: new DateTimeOffset(2026, 12, 24, 1, 5, 0, TimeSpan.Zero),
                        Resolution: ClosureWaitResolution.None,
                        ResolvedRuleVersion: null);
                    card.ShowWaiting(waitingRecord, resumesAfterRestart: true);
                    layout.Refresh();
                    cancelWaitButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));

                    Check($"V053({tag}) ClosureTriageCard 状态二展示 SS-XXXX-XXXX、跨重启提示与不再等待按钮",
                        card.State == ClosureWaitState.Waiting &&
                        card.PrimaryAction == ClosureTriagePrimaryAction.None &&
                        primaryButton.Visibility == Visibility.Collapsed &&
                        ticketCodeText.Text.Contains("SS-7K9M-2Q4P", StringComparison.Ordinal) &&
                        waitHintText.Visibility == Visibility.Visible &&
                        !string.IsNullOrWhiteSpace(waitHintText.Text) &&
                        cancelWaitButton.Visibility == Visibility.Visible &&
                        (cancelWaitButton.Content?.ToString() ?? string.Empty) == DisplayText.Get("V053.ClosureWait.Action.StopWaiting") &&
                        cancelWaitEvents == 1 &&
                        !HasForbiddenText(card));

                    // 状态三：ReadyToContinue -> 展示结果与「继续清理」主按钮，并正确派发 ContinueCleanup
                    bool allResolutionsOk = true;
                    foreach (ClosureWaitResolution resolution in new[]
                    {
                        ClosureWaitResolution.ConfirmedMalware,
                        ClosureWaitResolution.ConfirmedBenign,
                        ClosureWaitResolution.FileGone
                    })
                    {
                        primaryEvents.Clear();
                        PendingClosureWaitRecord resolvedRecord = waitingRecord with
                        {
                            NextPollAtUtc = null,
                            Resolution = resolution,
                            ResolvedRuleVersion = resolution == ClosureWaitResolution.FileGone ? null : "2026.12.24.2"
                        };
                        card.ShowReadyToContinue(resolvedRecord, resolution == ClosureWaitResolution.ConfirmedMalware ? [@"%LOCALAPPDATA%\DeskMate\mystery.exe"] : null);
                        layout.Refresh();
                        primaryButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                        if (card.State != ClosureWaitState.ReadyToContinue ||
                            card.PrimaryAction != ClosureTriagePrimaryAction.ContinueCleanup ||
                            primaryButton.Visibility != Visibility.Visible ||
                            (primaryButton.Content?.ToString() ?? string.Empty) != DisplayText.Get("V053.ClosureWait.Action.Continue") ||
                            !primaryEvents.SequenceEqual([ClosureTriagePrimaryAction.ContinueCleanup]) ||
                            HasForbiddenText(card))
                        {
                            allResolutionsOk = false;
                            break;
                        }
                    }

                    card.HideCard();
                    layout.Refresh();
                    Check($"V053({tag}) ClosureTriageCard 状态三三种确认结果均展示继续清理主按钮且 HideCard 复位",
                        allResolutionsOk &&
                        card.State == ClosureWaitState.None &&
                        card.Visibility == Visibility.Collapsed);
                }
                finally
                {
                    hostWindow.Close();
                }
            }
        }
        finally
        {
            Localizer.Instance.ApplyLanguage(originalCulture);
        }
    }

    private static void TestV053MainWindowClosureTriageCardHostUi()
    {
        MainWindow window = new();
        try
        {
            using UiLayoutHarness layout = new(window, 1148, 780);
            ClosureTriageCard? hostedCard = window.FindName("ClosureTriageCard") as ClosureTriageCard;
            Check("V053 MainWindow 正确挂载 ClosureTriageCard 且初始默认折叠隐藏",
                hostedCard is not null &&
                hostedCard.State == ClosureWaitState.None &&
                hostedCard.Visibility == Visibility.Collapsed);
        }
        finally
        {
            CloseSummaryFixture(window);
        }
    }
}
