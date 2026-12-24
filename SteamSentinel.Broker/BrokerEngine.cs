using SteamSentinel.Core.Reporting;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Rules;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.Broker;

internal sealed partial class BrokerEngine
{
    internal static readonly MessageText DirectoryRollbackSafetyMessage =
        MessageText.Create("Backend.Broker.BrokerEngine.DirectoryRollbackSafetyMessage.01");
    private const int MaximumManifestBytes = RemediationLimits.MaximumManifestBytes;
    private readonly RuleSet _rules = RuleLoader.LoadActive().Rules;
    private readonly SteamLayout _steamLayout;
    private readonly SteamLayout? _steamLayoutOverride;
    private readonly SteamProcessController _steamProcessController;
    private readonly Func<string, SafeFileHandle?, SignatureResult>? _verifySteamPackageExecutable;
    private readonly string? _testQuarantineRoot;
    private readonly string? _testMachineRulesDirectory;
    private readonly IRuleWatermarkStore? _testRuleWatermarkStore;
    private readonly RSA? _testRulePublicKey;
    private readonly IIncidentTrustStore _incidentTrustStore;
    private readonly IIncidentStateSecurity _incidentStateSecurity;
    private RemediationRunResult _result = null!;
    private QuarantineManifest _manifest = null!;
    private string _incidentRoot = string.Empty;
    private string _manifestPath = string.Empty;
    private bool _persistOwnManifest;
    private string _requestedBySid = string.Empty;
    private RemediationVerification _verification = null!;

    internal BrokerEngine() : this(new RegistryIncidentTrustStore(), new WindowsIncidentStateSecurity()) { }

    internal BrokerEngine(IIncidentTrustStore incidentTrustStore) :
        this(incidentTrustStore, new WindowsIncidentStateSecurity())
    { }

    internal BrokerEngine(IIncidentTrustStore incidentTrustStore, IIncidentStateSecurity incidentStateSecurity) :
        this(incidentTrustStore, incidentStateSecurity, new SteamProcessController(), null, null, null)
    { }

    internal BrokerEngine(
        IIncidentTrustStore incidentTrustStore,
        IIncidentStateSecurity incidentStateSecurity,
        SteamProcessController steamProcessController) :
        this(incidentTrustStore, incidentStateSecurity, steamProcessController, null, null, null)
    { }

    // 仅向内部测试暴露 Steam 进程控制器、布局、PE 签名校验器、隔离根目录与规则提升注入边界，生产路径默认发现真实环境与受保护系统状态。
    internal BrokerEngine(
        IIncidentTrustStore incidentTrustStore,
        IIncidentStateSecurity incidentStateSecurity,
        SteamProcessController steamProcessController,
        SteamLayout? steamLayoutOverride,
        Func<string, SafeFileHandle?, SignatureResult>? verifySteamPackageExecutable = null,
        string? testQuarantineRoot = null,
        string? testMachineRulesDirectory = null,
        IRuleWatermarkStore? testRuleWatermarkStore = null,
        RSA? testRulePublicKey = null)
    {
        _incidentTrustStore = incidentTrustStore ?? throw new ArgumentNullException(nameof(incidentTrustStore));
        _incidentStateSecurity = incidentStateSecurity ?? throw new ArgumentNullException(nameof(incidentStateSecurity));
        _steamProcessController = steamProcessController ?? throw new ArgumentNullException(nameof(steamProcessController));
        _steamLayoutOverride = steamLayoutOverride;
        _steamLayout = steamLayoutOverride ?? SteamLocator.Discover();
        _verifySteamPackageExecutable = verifySteamPackageExecutable;
        _testQuarantineRoot = string.IsNullOrWhiteSpace(testQuarantineRoot) ? null : Path.GetFullPath(testQuarantineRoot);
        _testMachineRulesDirectory = string.IsNullOrWhiteSpace(testMachineRulesDirectory) ? null : Path.GetFullPath(testMachineRulesDirectory);
        _testRuleWatermarkStore = testRuleWatermarkStore;
        _testRulePublicKey = testRulePublicKey;
    }

    public async Task<RemediationRunResult> ExecuteAsync(RemediationPlan plan, CancellationToken cancellationToken = default)
    {
        try
        {
            return await BrokerExecutionBoundary.RunAsync(plan, () =>
            {
                ValidateBeforeExecution(plan);
                _confirmedFileTargets?.BeginExecution(plan);
            }, () => ExecuteValidatedAsync(plan, cancellationToken));
        }
        finally { _confirmedFileTargets = null; _userRiskFiles.Clear(); }
    }

    internal void ValidateBeforeExecution(RemediationPlan plan)
    {
        // This entire phase must remain read-only. No incident directory, backup or action may be created here.
        ValidatePlan(plan);
        RequireFileAuthorization(plan);
        ValidateUserRiskPlan(plan);
        _requestedBySid = plan.RequestedBySid;
        foreach (RemediationAction action in plan.Actions) ValidateAction(action);
        ValidateConfigurationPlan(plan);
        RequireSteamAlertClosure(plan);
    }

    private async Task<RemediationRunResult> ExecuteValidatedAsync(RemediationPlan plan, CancellationToken cancellationToken)
    {
        _result = new RemediationRunResult { PlanId = plan.PlanId, PlanIdentitySha256 = RemediationPlanIdentity.Fingerprint(plan) };
        _contentProofs.Clear();
        IRemediationStateProbe innerProbe = new WindowsRemediationStateProbe(async (script, token) =>
        {
            ProcessResult output = await RunEncodedPowerShellAsync(script, null, token);
            return output.ExitCode == 0 && output.Output.Length <= 16_384 ? output.Output.Trim() : null;
        }, _result.IncidentId);
        _verification = new(
            _steamLayoutOverride is null && _testMachineRulesDirectory is null && _testRulePublicKey is null
                ? innerProbe
                : new BrokerScopedStateProbe(innerProbe, _steamLayoutOverride, _testMachineRulesDirectory, _testRulePublicKey));
        _persistOwnManifest = plan.Actions[0].Type is not (
            RemediationActionType.RollbackIncident or
            RemediationActionType.DeleteIncident or
            RemediationActionType.PromoteRulePackage);
        if (_persistOwnManifest)
        {
            _incidentRoot = Path.Combine(_testQuarantineRoot ?? AppPaths.QuarantineRoot, _result.IncidentId.ToString("D"));
            _manifestPath = Path.Combine(_incidentRoot, "manifest.json");
            PrepareIncidentDirectory(_incidentRoot, plan.RequestedBySid);
            _manifest = new QuarantineManifest
            {
                IncidentId = _result.IncidentId,
                PlanId = plan.PlanId,
                TrustId = Guid.NewGuid(),
                RequestedBySid = plan.RequestedBySid,
                ActionOrder = plan.Actions.Select(a => a.ActionId).ToList()
            };
            _result.ManifestPath = _manifestPath;
            await InitializeManifestAsync(cancellationToken);
        }

        if (plan.Actions.Any(action => action.Type == RemediationActionType.RepairSteamConfiguration))
            await EnsureSteamClosedForConfigurationAsync(cancellationToken);

        Dictionary<Guid, MessageText> preparationFailures = await PrepareConfigurationBackupsAsync(plan, cancellationToken);
        await BrokerActionSequencer.RunLocalizedAsync(plan, _result, preparationFailures,
            async (action, token) =>
            {
                ValidateAction(action);
                await RecheckWatchdogPredecessorsAsync(plan, action, token);
                MessageText message = await ExecuteActionAsync(action, token);
                if (_persistOwnManifest)
                {
                    bool confirmedRecord = false;
                    foreach (QuarantineRecord record in _manifest.Records.Where(record => record.ActionId == action.ActionId))
                    {
                        if (record.MutationConfirmed) continue;
                        record.MutationConfirmed = true;
                        confirmedRecord = true;
                    }
                    if (confirmedRecord) await PersistManifestAsync(token);
                }
                return message;
            },
            (action, actionResult, token) => _verification.ObserveAsync(action, actionResult, 1, token),
            token => _persistOwnManifest ? PersistManifestAsync(token) : Task.CompletedTask,
            (action, actionResult, ex) =>
            {
                if (action.Type is RemediationActionType.QuarantineFile or RemediationActionType.QuarantineDirectory or RemediationActionType.RepairSteamConfiguration &&
                    ex is IOException or System.ComponentModel.Win32Exception or UnauthorizedAccessException)
                {
                    actionResult.Occupancy = FileOccupancy.Inspect(action.Target, action.Type == RemediationActionType.QuarantineDirectory);
                    actionResult.MessageText = FileOccupancy.AppendTo(actionResult.MessageText, actionResult.Occupancy);
                }
            }, cancellationToken, _rules);

        await _verification.CompleteAsync(plan, _result, cancellationToken);
        _result.CompletedAtUtc = DateTimeOffset.UtcNow;
        _result.Disposition = RemediationRunDisposition.Completed;
        _result.Success = _result.Errors.Count == 0 && _result.Actions.All(action => action.Success);
        if (_persistOwnManifest) await PersistManifestAsync(cancellationToken);
        return _result;
    }

    private void ValidatePlan(RemediationPlan plan)
    {
        if (plan.SchemaVersion != "1") throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidatePlan.01"), sourceText => new InvalidDataException(sourceText));
        if (plan.PlanId == Guid.Empty) throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidatePlan.02"), sourceText => new InvalidDataException(sourceText));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (plan.CreatedAtUtc == default || plan.ExpiresAtUtc == default ||
            plan.CreatedAtUtc > now.AddMinutes(2) || plan.ExpiresAtUtc < now ||
            plan.ExpiresAtUtc <= plan.CreatedAtUtc ||
            plan.ExpiresAtUtc - plan.CreatedAtUtc > TimeSpan.FromHours(4))
        {
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidatePlan.03"), sourceText => new InvalidDataException(sourceText));
        }
        if (plan.Actions is null || plan.Actions.Count is < 1 or > RemediationLimits.MaximumActionsPerPlan)
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidatePlan.04"), sourceText => new InvalidDataException(sourceText));
        if (string.IsNullOrWhiteSpace(plan.RequestedBy) || plan.RequestedBy.Length > 256 ||
            string.IsNullOrWhiteSpace(plan.RequestedBySid) || plan.RequestedBySid.Length > 184)
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidatePlan.05"), sourceText => new InvalidDataException(sourceText));
        SecurityIdentifier requester;
        try { requester = new SecurityIdentifier(plan.RequestedBySid); }
        catch (ArgumentException ex) { throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidatePlan.06"), sourceText => new InvalidDataException(sourceText, ex)); }
        string currentSid = WindowsIdentity.GetCurrent().User?.Value ?? string.Empty;
        if (!requester.Value.Equals(currentSid, StringComparison.OrdinalIgnoreCase))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidatePlan.07"), sourceText => new UnauthorizedAccessException(sourceText));
        if (plan.Actions.Any(action => action is null || action.ActionId == Guid.Empty) ||
            plan.Actions.Select(action => action.ActionId).Distinct().Count() != plan.Actions.Count)
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidatePlan.08"), sourceText => new InvalidDataException(sourceText));
        bool hasIncidentLifecycleAction = plan.Actions.Any(action =>
            action.Type is RemediationActionType.RollbackIncident or
                RemediationActionType.DeleteIncident or
                RemediationActionType.PromoteRulePackage);
        if (hasIncidentLifecycleAction && plan.Actions.Count != 1)
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidatePlan.09"), sourceText => new InvalidDataException(sourceText));
        ValidateUserRiskRequestShape(plan);
        ValidateContentEvidenceRequestShape(plan);
        _ = RemediationDependencies.Build(plan.Actions, _rules);
    }

    private void ValidateAction(RemediationAction action)
    {
        if (action.ConfigurationKind is SteamAlertWatchdog.ScriptHostKind or SteamAlertUpdateHandoff.ScriptHostKind &&
            action.Type != RemediationActionType.StopHostProcess)
            throw SteamAlertScriptHostStopper.Denied("Watchdog.InvalidBinding");
        if (string.IsNullOrWhiteSpace(action.Target) || action.Target.Length > 32_768 ||
            action.DisplayName is null || action.DisplayName.Length > 500)
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateAction.01"), sourceText => new InvalidDataException(sourceText));

        switch (action.Type)
        {
            case RemediationActionType.StopProcess:
                if (action.ProcessId is null or <= 4 || action.ProcessStartedAtUtc is null || !Path.IsPathFullyQualified(action.Target) ||
                    !Validation.IsHexSha256(action.ExpectedSha256) ||
                    IsWithin(action.Target, Environment.GetFolderPath(Environment.SpecialFolder.Windows)) || IsWithin(action.Target, AppContext.BaseDirectory) ||
                    !IsKnownImageHash(action.ExpectedSha256) && !HasDirectStrongBinding(action) && !HasUserRiskBinding(action))
                    throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateAction.02"), sourceText => new InvalidDataException(sourceText));
                break;
            case RemediationActionType.QuarantineFile:
                ValidateQuarantinePath(action.Target, isDirectory: false, action.ExpectedSha256, action);
                break;
            case RemediationActionType.RepairSteamConfiguration:
                ValidateSteamConfigurationAction(action, _steamLayout);
                break;
            case RemediationActionType.QuarantineDirectory:
                ValidateQuarantinePath(action.Target, isDirectory: true, action.ExpectedSha256);
                break;
            case RemediationActionType.RemoveRegistryValue:
                if (action.RegistryHive is not ("HKCU" or "HKLM") ||
                    action.RegistryKey is not (@"Software\Microsoft\Windows\CurrentVersion\Run" or @"Software\Microsoft\Windows\CurrentVersion\RunOnce") ||
                    string.IsNullOrWhiteSpace(action.RegistryValueName) ||
                    action.ExpectedValueData is null ||
                    action.RegistryView is not ("Default" or "Registry32" or "Registry64") ||
                    (!_rules.KnownRunValueNames.Contains(action.RegistryValueName, StringComparer.OrdinalIgnoreCase) && !HasPersistenceBinding(action) && !HasUserRiskBinding(action)))
                {
                    throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateAction.03"), sourceText => new UnauthorizedAccessException(sourceText));
                }
                ValidateWatchdogPersistenceAction(action);
                break;
            case RemediationActionType.RemoveScheduledTask:
                string taskName = action.TaskName ?? action.Target;
                if (!Validation.TryNormalizeScheduledTaskName(taskName, out string normalizedTask) ||
                    !Validation.IsHexSha256(action.ExpectedSha256) ||
                    (!_rules.KnownTaskNames.Any(known =>
                        Validation.TryNormalizeScheduledTaskName(known, out string normalizedKnown) &&
                        normalizedTask.Equals(normalizedKnown, StringComparison.OrdinalIgnoreCase)) && !HasPersistenceBinding(action)))
                    throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateAction.04"), sourceText => new UnauthorizedAccessException(sourceText));
                break;
            case RemediationActionType.RemoveDefenderExclusion:
                if (!IsKnownPath(action.Target))
                    throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateAction.05"), sourceText => new UnauthorizedAccessException(sourceText));
                break;
            case RemediationActionType.AddProgramFirewallBlock:
                if (!Path.IsPathFullyQualified(action.Target) || !Validation.IsHexSha256(action.ExpectedSha256))
                    throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateAction.06"), sourceText => new InvalidDataException(sourceText));
                if (!IsAllowedActionFileTarget(action, action.Target, action.ExpectedSha256))
                    throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateAction.07"), sourceText => new UnauthorizedAccessException(sourceText));
                break;
            case RemediationActionType.BlockKnownDomains:
                if (action.Domains.Count == 0 || action.Domains.Any(domain =>
                        !_rules.KnownDomains.Contains(domain, StringComparer.OrdinalIgnoreCase)))
                    throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateAction.08"), sourceText => new UnauthorizedAccessException(sourceText));
                break;
            case RemediationActionType.RestoreSecurityControls:
                if (action.Target != "Windows Security") throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateAction.09"), sourceText => new InvalidDataException(sourceText));
                break;
            case RemediationActionType.StopHostProcess:
                if (IsScriptHostAction(action)) ValidateScriptHostAction(action);
                else if (IsUpdateHandoffHostAction(action)) ValidateUpdateHandoffHostAction(action);
                else ValidateBoundAction(action);
                break;
            case RemediationActionType.DisableService:
            case RemediationActionType.RemoveRelatedDefenderExclusion:
            case RemediationActionType.DisableRelatedFirewallRule:
                ValidateBoundAction(action);
                break;
            case RemediationActionType.RemoveBoundCertificate:
            case RemediationActionType.RestoreBoundProxyConfiguration:
                ValidateConfigurationAction(action);
                break;
            case RemediationActionType.RollbackIncident:
            case RemediationActionType.DeleteIncident:
                if (!Guid.TryParse(action.IncidentId ?? action.Target, out _)) throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateAction.10"), sourceText => new InvalidDataException(sourceText));
                break;
            case RemediationActionType.PromoteRulePackage:
                if (action.UserSelectedRisk || action.IsKnownMalware ||
                    !FileScopeSafety.IsLocalFilePath(action.Target) ||
                    Validation.ContainsReparsePoint(action.Target) ||
                    !Validation.IsHexSha256(action.ExpectedSha256))
                    throw MessageExceptions.Create(MessageText.Create("V050.Rules.InvalidPromoteAction"), sourceText => new InvalidDataException(sourceText));
                break;
            default:
                throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateAction.11", (action.Type)), sourceText => new NotSupportedException(sourceText));
        }
    }

    private async Task<MessageText> ExecuteActionAsync(RemediationAction action, CancellationToken cancellationToken) => action.Type switch
    {
        RemediationActionType.StopProcess => await StopProcessAsync(action, cancellationToken),
        RemediationActionType.QuarantineFile => await QuarantineFileAsync(action, cancellationToken),
        RemediationActionType.RepairSteamConfiguration => await RepairSteamConfigurationAsync(action, cancellationToken),
        RemediationActionType.QuarantineDirectory => await QuarantineDirectoryAsync(action, cancellationToken),
        RemediationActionType.RemoveRegistryValue => await RemoveRegistryValueAsync(action, cancellationToken),
        RemediationActionType.RemoveScheduledTask => await RemoveScheduledTaskAsync(action, cancellationToken),
        RemediationActionType.RemoveDefenderExclusion => await ChangeDefenderExclusionAsync(action, add: false, cancellationToken),
        RemediationActionType.AddProgramFirewallBlock => await AddFirewallRuleAsync(action, cancellationToken),
        RemediationActionType.BlockKnownDomains => await BlockDomainsAsync(action, cancellationToken),
        RemediationActionType.RestoreSecurityControls => await RestoreSecurityControlsAsync(cancellationToken),
        RemediationActionType.StopHostProcess => IsScriptHostAction(action)
            ? await StopScriptHostAsync(action, cancellationToken)
            : IsUpdateHandoffHostAction(action) ? await StopUpdateHandoffHostAsync(action, cancellationToken)
            : await StopHostAsync(action, cancellationToken),
        RemediationActionType.DisableService => await DisableServiceAsync(action, cancellationToken),
        RemediationActionType.RemoveRelatedDefenderExclusion => await ChangeRelatedExclusionAsync(action, false, cancellationToken),
        RemediationActionType.DisableRelatedFirewallRule => await ChangeRelatedFirewallAsync(action, false, cancellationToken),
        RemediationActionType.RemoveBoundCertificate or RemediationActionType.RestoreBoundProxyConfiguration =>
            await ExecuteConfigurationActionAsync(action, cancellationToken),
        RemediationActionType.RollbackIncident => await RollbackIncidentAsync(action, cancellationToken),
        RemediationActionType.DeleteIncident => await DeleteIncidentAsync(action, cancellationToken),
        RemediationActionType.PromoteRulePackage => await PromoteRulePackageAsync(action, cancellationToken),
        _ => throw new NotSupportedException()
    };

    /// <summary>锁定待提升规则包句柄，重新校验哈希与签名并原子写入 ProgramData\SteamSentinel\Rules 并单调推进 HKLM 水位线。</summary>
    private async Task<MessageText> PromoteRulePackageAsync(RemediationAction action, CancellationToken cancellationToken)
    {
        await using SecureFileLease lease = SecureFileLease.Open(action.Target);
        byte[] packageBytes = await lease.ReadBytesAsync(RulePackageManager.MaximumPackageBytes, cancellationToken);
        string actualHash = Convert.ToHexString(SHA256.HashData(packageBytes));
        if (!actualHash.Equals(action.ExpectedSha256, StringComparison.OrdinalIgnoreCase))
            throw MessageExceptions.Create(MessageText.Create("V050.Rules.InvalidPromoteAction"), sourceText => new InvalidDataException(sourceText));

        ActiveRuleSnapshot snapshot = RulePackageManager.PromoteToMachineStore(
            packageBytes,
            action.ExpectedSha256!,
            machineDirectory: _testMachineRulesDirectory,
            watermarkStore: _testRuleWatermarkStore,
            publicKey: _testRulePublicKey,
            applyProtectedAcl: _testMachineRulesDirectory is null);
        return MessageText.Create("V050.Rules.BrokerPromoted", snapshot.Metadata.Version);
    }

    private async Task<MessageText> StopProcessAsync(RemediationAction action, CancellationToken cancellationToken)
    {
        using Process process = Process.GetProcessById(action.ProcessId!.Value);
        if (action.ProcessStartedAtUtc is { } expectedStart && process.StartTime.ToUniversalTime() != expectedStart.UtcDateTime)
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.StopProcessAsync.01"), sourceText => new InvalidOperationException(sourceText));
        string? image = process.MainModule?.FileName;
        if (image is null || !PathsEquivalent(image, action.Target))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.StopProcessAsync.02"), sourceText => new InvalidOperationException(sourceText));
        using BrokerDirectoryLease? userRiskParent = action.UserSelectedRisk ? BrokerDirectoryLease.OpenParent(image, action.ExpectedParentIdentity) : null;
        await using SecureFileLease lease = SecureFileLease.Open(image);
        string currentHash = await lease.ComputeSha256Async(cancellationToken);
        if (!currentHash.Equals(action.ExpectedSha256, StringComparison.OrdinalIgnoreCase))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.StopProcessAsync.03"), sourceText => new InvalidOperationException(sourceText));
        await VerifyDirectProcessContentAsync(action, lease, cancellationToken);
        if (!PathsEquivalent(process.MainModule?.FileName ?? string.Empty, lease.FinalPath))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.StopProcessAsync.04"), sourceText => new InvalidOperationException(sourceText));
        process.Kill(entireProcessTree: false);
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        await process.WaitForExitAsync(timeout.Token);
        return MessageText.Create("Backend.Broker.BrokerEngine.StopProcessAsync.05", (action.ProcessId));
    }

    private async Task<MessageText> QuarantineFileAsync(RemediationAction action, CancellationToken cancellationToken)
    {
        string source = Path.GetFullPath(action.Target);
        if (_confirmedFileTargets is not null)
        {
            string explicitItemRoot = Path.Combine(_incidentRoot, "items", action.ActionId.ToString("N"));
            PreparePayloadDirectory(explicitItemRoot);
            string explicitDestination = Path.Combine(explicitItemRoot, SafeName(Path.GetFileName(source)) + ".quarantined");
            await QuarantineExplicitFileAsync(action, _confirmedFileTargets, explicitDestination,
                async (record, token) => { _manifest.Records.Add(record); await PersistManifestAsync(token); },
                ProtectPayloadFile, cancellationToken, _rules);
            return MessageText.Create("Backend.Broker.BrokerEngine.QuarantineFileAsync.04", explicitDestination);
        }
        if (!File.Exists(source)) return MessageText.Create("Backend.Broker.BrokerEngine.QuarantineFileAsync.01");
        using BrokerDirectoryLease? contentParent = action.ContentEvidenceRuleId is not null
            ? BrokerDirectoryLease.OpenParent(source, action.ExpectedParentIdentity) : null;
        await using SecureFileLease lease = SecureFileLease.Open(source);
        if (!IsAllowedActionFileTarget(action, lease.FinalPath, action.ExpectedSha256))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.QuarantineFileAsync.02"), sourceText => new UnauthorizedAccessException(sourceText));
        string currentHash = await lease.ComputeSha256Async(cancellationToken);
        if (!currentHash.Equals(action.ExpectedSha256, StringComparison.OrdinalIgnoreCase))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.QuarantineFileAsync.03"), sourceText => new InvalidOperationException(sourceText));
        string? contentProof = await VerifyQuarantineContentEvidenceAsync(action, lease, cancellationToken, _rules);
        await using SteamAlertHandoffLease? handoffProof = action.ContentEvidenceRuleId == SteamAlertUpdateHandoff.RuleId
            ? await OpenHandoffProofLeaseAsync(source, action.ExpectedSha256!, cancellationToken, lease, _rules) : null;

        string itemRoot = Path.Combine(_incidentRoot, "items", action.ActionId.ToString("N"));
        PreparePayloadDirectory(itemRoot);
        string destination = Path.Combine(itemRoot, SafeName(Path.GetFileName(source)) + ".quarantined");
        QuarantineRecord record = new()
        {
            ActionId = action.ActionId,
            Type = action.Type,
            OriginalTarget = lease.FinalPath,
            QuarantinedPath = destination,
            Sha256 = currentHash,
            VerifiedContentRuleId = contentProof,
            OriginalFileIdentity = contentProof is null ? null : action.ExpectedFileIdentity,
            OriginalParentIdentity = contentProof is null ? null : action.ExpectedParentIdentity
        };
        _manifest.Records.Add(record);
        await PersistManifestAsync(cancellationToken);
        await lease.CopyToAsync(destination, currentHash, cancellationToken);
        ProtectPayloadFile(destination);
        lease.DeleteOnClose();
        return MessageText.Create("Backend.Broker.BrokerEngine.QuarantineFileAsync.04", (destination));
    }

    private async Task<MessageText> QuarantineDirectoryAsync(RemediationAction action, CancellationToken cancellationToken)
    {
        string source = Path.TrimEndingDirectorySeparator(Path.GetFullPath(action.Target));
        if (!Directory.Exists(source)) return MessageText.Create("Backend.Broker.BrokerEngine.QuarantineDirectoryAsync.01");
        EnsureTreeHasNoReparsePoints(source);
        string currentFingerprint = await DirectoryFingerprint.ComputeAsync(source, cancellationToken);
        if (!currentFingerprint.Equals(action.ExpectedSha256, StringComparison.OrdinalIgnoreCase))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.QuarantineDirectoryAsync.02"), sourceText => new InvalidOperationException(sourceText));
        string itemRoot = Path.Combine(_incidentRoot, "items", action.ActionId.ToString("N"));
        PreparePayloadDirectory(itemRoot);
        string destination = Path.Combine(itemRoot, SafeName(Path.GetFileName(source)) + ".quarantined");
        QuarantineRecord record = new()
        {
            ActionId = action.ActionId,
            Type = action.Type,
            OriginalTarget = source,
            QuarantinedPath = destination,
            Sha256 = currentFingerprint
        };
        _manifest.Records.Add(record);
        await PersistManifestAsync(cancellationToken);

        // Always copy into a newly ACL-protected tree. A same-volume rename would preserve
        // attacker-controlled source ACLs and make the elevated rollback input writable.
        await CopyDirectoryVerifiedAsync(source, destination, currentFingerprint, cancellationToken);
        MachineStateSecurity.EnsureProtectedSubtree(destination);
        await DeleteDirectorySnapshotAsync(source, currentFingerprint, cancellationToken);
        return MessageText.Create("Backend.Broker.BrokerEngine.QuarantineDirectoryAsync.03", (destination));
    }

    private async Task<MessageText> RemoveRegistryValueAsync(RemediationAction action, CancellationToken cancellationToken)
    {
        RegistryView view = Enum.Parse<RegistryView>(action.RegistryView!, ignoreCase: false);
        RegistryHive hive = action.RegistryHive == "HKCU" ? RegistryHive.CurrentUser : RegistryHive.LocalMachine;
        using RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, view);
        using RegistryKey? key = baseKey.OpenSubKey(action.RegistryKey!, writable: true);
        if (key is null) return MessageText.Create("Backend.Broker.BrokerEngine.RemoveRegistryValueAsync.01");
        object? value = key.GetValue(action.RegistryValueName!, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        if (value is null) return MessageText.Create("Backend.Broker.BrokerEngine.RemoveRegistryValueAsync.02");
        if (!string.Equals(value.ToString(), action.ExpectedValueData, StringComparison.Ordinal))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RemoveRegistryValueAsync.03"), sourceText => new InvalidOperationException(sourceText));
        using BrokerDirectoryLease? userRiskParent = action.UserSelectedRisk ? BrokerDirectoryLease.OpenParent(action.RelatedFilePath!, action.ExpectedParentIdentity) : null;
        await using SecureFileLease? bound = HasPersistenceBinding(action) || action.UserSelectedRisk
            ? await OpenBoundLeaseAsync(action, value.ToString(), cancellationToken) : null;
        RegistryValueKind kind = key.GetValueKind(action.RegistryValueName!);
        if (kind is not (RegistryValueKind.String or RegistryValueKind.ExpandString))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RemoveRegistryValueAsync.04"), sourceText => new InvalidDataException(sourceText));
        QuarantineRecord record = new()
        {
            ActionId = action.ActionId,
            Type = action.Type,
            OriginalTarget = action.Target,
            RegistryHive = action.RegistryHive,
            RegistryView = action.RegistryView,
            RegistryKey = action.RegistryKey,
            RegistryValueName = action.RegistryValueName,
            RegistryValueData = value.ToString(),
            RegistryValueKind = (int)kind,
            UserSelectedRisk = action.UserSelectedRisk,
            MutationConfirmed = false,
            OriginalFileIdentity = action.UserSelectedRisk ? action.ExpectedFileIdentity : null,
            OriginalParentIdentity = action.UserSelectedRisk ? action.ExpectedParentIdentity : null,
            RelatedFilePath = action.RelatedFilePath,
            RelatedFileSha256 = action.RelatedFileSha256,
            VerifiedContentRuleId = _contentProofs.GetValueOrDefault(action.ActionId)
        };
        _manifest.Records.Add(record);
        await PersistManifestAsync(cancellationToken);
        object? latest = key.GetValue(action.RegistryValueName!, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        if (!string.Equals(latest?.ToString(), action.ExpectedValueData, StringComparison.Ordinal) || key.GetValueKind(action.RegistryValueName!) != kind)
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RemoveRegistryValueAsync.05"), sourceText => new InvalidOperationException(sourceText));
        key.DeleteValue(action.RegistryValueName!, throwOnMissingValue: false);
        record.MutationConfirmed = true;
        await PersistManifestAsync(cancellationToken);
        return MessageText.Create("Backend.Broker.BrokerEngine.RemoveRegistryValueAsync.06", (action.RegistryHive), (action.RegistryKey), (action.RegistryValueName));
    }

    private async Task<MessageText> RemoveScheduledTaskAsync(RemediationAction action, CancellationToken cancellationToken)
    {
        Validation.TryNormalizeScheduledTaskName(action.TaskName ?? action.Target, out string taskName);
        string relative = taskName.TrimStart('\\').Replace('\\', Path.DirectorySeparatorChar);
        string tasksRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Tasks");
        string taskFile = Path.GetFullPath(Path.Combine(tasksRoot, relative));
        if (!IsWithin(taskFile, tasksRoot) || Validation.ContainsReparsePoint(Path.GetDirectoryName(taskFile)!))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RemoveScheduledTaskAsync.01"), sourceText => new UnauthorizedAccessException(sourceText));
        string? backup = null;
        await using SecureFileLease? bound = HasPersistenceBinding(action) ? await OpenBoundLeaseAsync(action, action.ConfigurationSnapshot, cancellationToken) : null;
        if (!File.Exists(taskFile)) throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RemoveScheduledTaskAsync.02"), sourceText => new InvalidOperationException(sourceText));
        if (File.Exists(taskFile))
        {
            backup = Path.Combine(_incidentRoot, "tasks", action.ActionId.ToString("N") + ".xml");
            PreparePayloadDirectory(Path.GetDirectoryName(backup)!);
            await using SecureFileLease taskLease = SecureFileLease.Open(taskFile);
            string taskHash = await taskLease.ComputeSha256Async(cancellationToken);
            RequireTaskSnapshotHash(taskHash, action.ExpectedSha256);
            await taskLease.CopyToAsync(backup, taskHash, cancellationToken);
            ProtectPayloadFile(backup);
            if (HasPersistenceBinding(action))
            {
                string xml = await File.ReadAllTextAsync(backup, cancellationToken);
                if (!CommandTargetsAreBound(action, TaskCommands(xml))) throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RemoveScheduledTaskAsync.03"), sourceText => new InvalidOperationException(sourceText));
            }
        }
        _manifest.Records.Add(new QuarantineRecord
        {
            ActionId = action.ActionId,
            Type = action.Type,
            OriginalTarget = taskName,
            QuarantinedPath = backup,
            TaskName = taskName,
            Sha256 = action.ExpectedSha256,
            MutationConfirmed = false,
            RelatedFilePath = action.RelatedFilePath,
            RelatedFileSha256 = action.RelatedFileSha256,
            VerifiedContentRuleId = _contentProofs.GetValueOrDefault(action.ActionId)
        });
        await PersistManifestAsync(cancellationToken);
        // Scheduler deletion cannot share our deny-delete lease. Recheck after all awaited backup work,
        // then release immediately before invoking the fixed, exact-name Scheduler operation.
        await using (SecureFileLease finalTask = SecureFileLease.Open(taskFile))
            RequireTaskSnapshotHash(await finalTask.ComputeSha256Async(cancellationToken), action.ExpectedSha256);
        ProcessResult result = await RunProcessAsync(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "schtasks.exe"),
            ["/Delete", "/TN", taskName, "/F"], cancellationToken);
        if (result.ExitCode != 0) throw new InvalidOperationException(result.Error);
        _manifest.Records.Last(record => record.ActionId == action.ActionId).MutationConfirmed = true;
        await PersistManifestAsync(cancellationToken);
        return MessageText.Create("Backend.Broker.BrokerEngine.RemoveScheduledTaskAsync.04");
    }

    private async Task<MessageText> ChangeDefenderExclusionAsync(RemediationAction action, bool add, CancellationToken cancellationToken)
    {
        string path = action.Target;
        string operation = add ? "Add-MpPreference" : "Remove-MpPreference";
        string script = "$p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:STEAMSENTINEL_PATH_B64));" +
                        operation + " -ExclusionPath $p -ErrorAction Stop";
        if (!add)
        {
            _manifest.Records.Add(new QuarantineRecord
            {
                ActionId = action.ActionId,
                Type = action.Type,
                OriginalTarget = path,
                DefenderExclusionPath = path
            });
            await PersistManifestAsync(cancellationToken);
        }
        ProcessResult result = await RunEncodedPowerShellAsync(script,
            new Dictionary<string, string> { ["STEAMSENTINEL_PATH_B64"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(path)) },
            cancellationToken);
        if (result.ExitCode != 0) throw new InvalidOperationException(result.Error);
        return add ? MessageText.Create("Backend.Broker.BrokerEngine.ChangeDefenderExclusionAsync.01") : MessageText.Create("Backend.Broker.BrokerEngine.ChangeDefenderExclusionAsync.02");
    }

    private async Task<MessageText> AddFirewallRuleAsync(RemediationAction action, CancellationToken cancellationToken)
    {
        using BrokerDirectoryLease? parent = _confirmedFileTargets is null ? null :
            BrokerDirectoryLease.OpenParent(action.Target, action.ExpectedParentIdentity);
        await using SecureFileLease? authorizedFile = _confirmedFileTargets is null ? null : SecureFileLease.Open(action.Target);
        if (authorizedFile is not null)
            await _confirmedFileTargets!.VerifyLockedAsync(action, authorizedFile, parent!, cancellationToken);
        else if (File.Exists(action.Target))
        {
            if (Validation.ContainsReparsePoint(action.Target))
                throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.AddFirewallRuleAsync.01"), sourceText => new UnauthorizedAccessException(sourceText));
            string hash = await Hashing.Sha256FileExclusiveAsync(action.Target, cancellationToken);
            if (!hash.Equals(action.ExpectedSha256, StringComparison.OrdinalIgnoreCase))
                throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.AddFirewallRuleAsync.02"), sourceText => new InvalidOperationException(sourceText));
        }
        else if (!_rules.KnownHashes.Any(rule => rule.Malware && rule.Sha256.Equals(action.ExpectedSha256, StringComparison.OrdinalIgnoreCase)))
        {
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.AddFirewallRuleAsync.03"), sourceText => new FileNotFoundException(sourceText, action.Target));
        }

        string name = $"SteamSentinel-{_result.IncidentId:N}-{action.ActionId:N}";
        _manifest.Records.Add(new QuarantineRecord
        {
            ActionId = action.ActionId,
            Type = action.Type,
            OriginalTarget = action.Target,
            FirewallRuleName = name,
            Sha256 = action.ExpectedSha256
        });
        await PersistManifestAsync(cancellationToken);
        string netsh = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "netsh.exe");
        ProcessResult command = await RunProcessAsync(netsh,
            ["advfirewall", "firewall", "add", "rule", $"name={name}", "dir=out", "action=block", "enable=yes", "profile=any", $"program={action.Target}"],
            cancellationToken);
        if (command.ExitCode != 0) throw new InvalidOperationException(command.Error);
        return MessageText.Create("Backend.Broker.BrokerEngine.AddFirewallRuleAsync.04", (name));
    }

    private async Task<MessageText> BlockDomainsAsync(RemediationAction action, CancellationToken cancellationToken)
    {
        string hosts = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");
        return await BlockDomainsInHostsFileAsync(
            hosts,
            _result.IncidentId,
            action.Domains,
            async domains =>
            {
                _manifest.Records.Add(new QuarantineRecord
                {
                    ActionId = action.ActionId,
                    Type = action.Type,
                    OriginalTarget = hosts,
                    HostsDomains = domains
                });
                await PersistManifestAsync(cancellationToken);
            },
            cancellationToken);
    }

    /// <summary>
    /// 在指定 hosts 文件中幂等追加 C2 屏蔽段，支持临时清除并恢复 ReadOnly 属性；
    /// 重解析点校验始终置于异常包装之前，避免伪装成“安全软件锁定”。
    /// </summary>
    internal static async Task<MessageText> BlockDomainsInHostsFileAsync(
        string hostsPath,
        Guid incidentId,
        IReadOnlyList<string> rawDomains,
        Func<List<string>, Task> recordBeforeWrite,
        CancellationToken cancellationToken)
    {
        EnsureHostsPathNotReparsePoint(hostsPath);
        string marker = incidentId.ToString("N");
        List<string> domains = rawDomains.Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        try
        {
            string original = File.Exists(hostsPath) ? await File.ReadAllTextAsync(hostsPath, cancellationToken) : string.Empty;
            if (original.Contains($"# SteamSentinel BEGIN {marker}", StringComparison.Ordinal))
                return MessageText.Create("Backend.Broker.BrokerEngine.BlockDomainsAsync.01");

            StringBuilder addition = new();
            if (original.Length > 0 && !original.EndsWith('\n')) addition.AppendLine();
            addition.AppendLine($"# SteamSentinel BEGIN {marker}");
            foreach (string domain in domains)
            {
                addition.AppendLine($"0.0.0.0 {domain}");
                addition.AppendLine($":: {domain}");
            }
            addition.AppendLine($"# SteamSentinel END {marker}");

            await recordBeforeWrite(domains);
            await AppendHostsBlockAsync(hostsPath, addition.ToString(), cancellationToken);
            return MessageText.Create("Backend.Broker.BrokerEngine.BlockDomainsAsync.02", (domains.Count));
        }
        catch (UnauthorizedAccessException ex)
        {
            throw CreateHostsAccessDeniedException(ex);
        }
    }

    internal static async Task AppendHostsBlockAsync(string hostsPath, string addition, CancellationToken cancellationToken)
    {
        EnsureHostsPathNotReparsePoint(hostsPath);
        bool restoreReadOnly = false;
        try
        {
            restoreReadOnly = ClearReadOnlyAttributeIfSet(hostsPath);
            await File.AppendAllTextAsync(hostsPath, addition, new UTF8Encoding(false), cancellationToken);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw CreateHostsAccessDeniedException(ex);
        }
        finally
        {
            if (restoreReadOnly) RestoreReadOnlyAttributeBestEffort(hostsPath);
        }
    }

    private static void EnsureHostsPathNotReparsePoint(string hostsPath)
    {
        if (Validation.ContainsReparsePoint(hostsPath))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateQuarantinePath.01"), sourceText => new UnauthorizedAccessException(sourceText));
    }

    private static bool ClearReadOnlyAttributeIfSet(string hostsPath)
    {
        if (!File.Exists(hostsPath)) return false;
        FileAttributes attributes = File.GetAttributes(hostsPath);
        if ((attributes & FileAttributes.ReadOnly) == 0) return false;
        File.SetAttributes(hostsPath, attributes & ~FileAttributes.ReadOnly);
        return true;
    }

    private static void RestoreReadOnlyAttributeBestEffort(string hostsPath)
    {
        try
        {
            if (!File.Exists(hostsPath)) return;
            FileAttributes attributes = File.GetAttributes(hostsPath);
            if ((attributes & FileAttributes.ReadOnly) == 0)
                File.SetAttributes(hostsPath, attributes | FileAttributes.ReadOnly);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // 恢复只读属性失败不应掩盖已完成的主体写入结果。
        }
    }

    private static UnauthorizedAccessException CreateHostsAccessDeniedException(UnauthorizedAccessException inner) =>
        MessageExceptions.Create(
            MessageText.Create("Backend.Broker.BrokerEngine.BlockDomainsAsync.AccessDenied"),
            sourceText => new UnauthorizedAccessException(sourceText, inner));

    private static async Task<MessageText> RestoreSecurityControlsAsync(CancellationToken cancellationToken)
    {
        const string script = "$problems=[Collections.Generic.List[string]]::new();$mayChange=$false;" +
            "try{$m=Get-MpComputerStatus -ErrorAction Stop;$av=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop|" +
            "Where-Object {$_.displayName -notmatch '^(Microsoft|Windows) Defender'});" +
            "$mayChange=($m.AMRunningMode -eq 'Normal' -and $av.Count -eq 0);" +
            "if(-not $mayChange){$problems.Add('Defender mode/third-party antivirus requires manual review, no Defender changes requested')}}catch{$problems.Add('Cannot confirm antivirus ownership: '+$_.Exception.Message)};" +
            "if($mayChange){try{Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop}catch{$problems.Add('Realtime: '+$_.Exception.Message)};" +
            "try{Set-MpPreference -DisableBehaviorMonitoring $false -ErrorAction Stop}catch{$problems.Add('Behavior: '+$_.Exception.Message)}};" +
            "try{Set-NetFirewallProfile -All -Enabled True -ErrorAction Stop}catch{$problems.Add('Firewall: '+$_.Exception.Message)};" +
            "if($problems.Count -gt 0){throw ($problems -join ', ')}";
        ProcessResult result = await RunEncodedPowerShellAsync(script, null, cancellationToken);
        if (result.ExitCode != 0) throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RestoreSecurityControlsAsync.01") + result.Error, sourceText => new InvalidOperationException(sourceText));
        return MessageText.Create("Backend.Broker.BrokerEngine.RestoreSecurityControlsAsync.02");
    }

    private async Task<MessageText> RollbackIncidentAsync(RemediationAction action, CancellationToken cancellationToken)
    {
        Guid incidentId = Guid.Parse(action.IncidentId ?? action.Target);
        string incidentRoot = GetIncidentRoot(incidentId);
        string manifestPath = Path.Combine(incidentRoot, "manifest.json");
        QuarantineManifest manifest = await LoadTrustedManifestAsync(incidentId, incidentRoot, manifestPath, cancellationToken);
        SetConfigurationRollbackContext(manifest, manifestPath);
        await ValidateRollbackManifestAsync(manifest, incidentRoot, incidentId, cancellationToken);
        if (manifest.Records.Any(record => record.Type == RemediationActionType.RepairSteamConfiguration && !record.RolledBack))
            await EnsureSteamClosedForConfigurationAsync(cancellationToken);

        foreach (QuarantineRecord record in RemediationDependencies.RollbackOrder(manifest))
        {
            if (record.RolledBack) continue;
            bool configurationRecord = record.Type is RemediationActionType.RemoveBoundCertificate or RemediationActionType.RestoreBoundProxyConfiguration;
            if (configurationRecord && !record.ConfigurationMutationAttempted)
            {
                record.RolledBack = true; // Only a prepared backup exists; no configuration setter was attempted.
                await PersistTrustedManifestAsync(manifestPath, manifest, cancellationToken);
                continue;
            }
            if (!record.MutationConfirmed && !record.UserSelectedRisk && !configurationRecord && record.Type != RemediationActionType.RepairSteamConfiguration) throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RollbackIncidentAsync.01"), sourceText => new InvalidOperationException(sourceText));
            switch (record.Type)
            {
                case RemediationActionType.RepairSteamConfiguration:
                    await RestoreSteamConfigurationAsync(record, cancellationToken,
                        (_, token) => PersistTrustedManifestAsync(manifestPath, manifest, token));
                    break;
                case RemediationActionType.QuarantineFile:
                    await RestoreFileAsync(record, cancellationToken);
                    break;
                case RemediationActionType.QuarantineDirectory:
                    await RestoreDirectoryAsync(record, cancellationToken);
                    break;
                case RemediationActionType.RemoveRegistryValue:
                    if (record.UserSelectedRisk) await RestoreUserRiskRegistryValueAsync(record, cancellationToken);
                    else RestoreRegistryValue(record);
                    break;
                case RemediationActionType.RemoveScheduledTask:
                    await RestoreScheduledTaskAsync(record, cancellationToken);
                    break;
                case RemediationActionType.RemoveDefenderExclusion:
                    await ChangeDefenderExclusionAsync(new RemediationAction
                    {
                        Type = RemediationActionType.RemoveDefenderExclusion,
                        Target = record.DefenderExclusionPath ?? record.OriginalTarget
                    }, add: true, cancellationToken);
                    break;
                case RemediationActionType.AddProgramFirewallBlock:
                    await RemoveFirewallRuleAsync(record.FirewallRuleName, cancellationToken);
                    break;
                case RemediationActionType.BlockKnownDomains:
                    await RemoveHostsMarkerAsync(incidentId, record.OriginalTarget, cancellationToken);
                    break;
                case RemediationActionType.DisableService:
                    await RestoreServiceAsync(record, cancellationToken);
                    break;
                case RemediationActionType.RemoveRelatedDefenderExclusion:
                    await ChangeRelatedExclusionAsync(FromRecord(record), true, cancellationToken);
                    break;
                case RemediationActionType.DisableRelatedFirewallRule:
                    await ChangeRelatedFirewallAsync(FromRecord(record), true, cancellationToken);
                    break;
                case RemediationActionType.RemoveBoundCertificate:
                case RemediationActionType.RestoreBoundProxyConfiguration:
                    await RestoreConfigurationAsync(record, incidentRoot, cancellationToken);
                    break;
            }
            record.RolledBack = true;
            await PersistTrustedManifestAsync(manifestPath, manifest, cancellationToken);
        }
        return MessageText.Create("Backend.Broker.BrokerEngine.RollbackIncidentAsync.02", (incidentId));
    }

    internal async Task ValidateRollbackManifestAsync(QuarantineManifest manifest, string incidentRoot,
        Guid incidentId, CancellationToken token)
    {
        foreach (QuarantineRecord record in manifest.Records)
            ValidateQuarantineRecord(record, incidentRoot, incidentId);
        foreach (QuarantineRecord record in manifest.Records)
            await VerifyRecordedContentAsync(record, manifest, token);
    }

    private async Task<MessageText> DeleteIncidentAsync(RemediationAction action, CancellationToken cancellationToken)
    {
        Guid incidentId = Guid.Parse(action.IncidentId ?? action.Target);
        string incidentRoot = GetIncidentRoot(incidentId);
        if (!Directory.Exists(incidentRoot)) return MessageText.Create("Backend.Broker.BrokerEngine.DeleteIncidentAsync.01");
        string manifestPath = Path.Combine(incidentRoot, "manifest.json");
        QuarantineManifest manifestData = await LoadTrustedManifestAsync(
            incidentId, incidentRoot, manifestPath, cancellationToken);
        EnsureIncidentDeletionAllowed(manifestData);
        DeleteDirectoryContentsExact(incidentRoot);
        Directory.Delete(incidentRoot, recursive: false);
        _incidentTrustStore.Delete(incidentId);
        return MessageText.Create("Backend.Broker.BrokerEngine.DeleteIncidentAsync.02", (incidentId));
    }

    internal static void EnsureIncidentDeletionAllowed(QuarantineManifest manifest)
    {
        // 允许直接永久删除尚未回滚的隔离事件及其目录备份（必须存在至少一条记录）
        if (manifest is null || manifest.IncidentId == Guid.Empty || manifest.Records.Count == 0)
        {
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.EnsureIncidentDeletionAllowed.01") +
                MessageText.Create("Backend.Broker.BrokerEngine.EnsureIncidentDeletionAllowed.02"), sourceText => new InvalidOperationException(
sourceText));
        }
    }

    private async Task RestoreFileAsync(QuarantineRecord record, CancellationToken cancellationToken)
    {
        if (record.UserSelectedRisk)
        {
            await RestoreUserRiskFileAsync(record, cancellationToken);
            return;
        }
        if (record.ExplicitFileAuthorization)
        {
            await RestoreExplicitFileAsync(record, cancellationToken);
            return;
        }
        if (record.QuarantinedPath is null || !File.Exists(record.QuarantinedPath))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RestoreFileAsync.01"), sourceText => new FileNotFoundException(sourceText, record.QuarantinedPath));
        if (File.Exists(record.OriginalTarget) || Directory.Exists(record.OriginalTarget))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RestoreFileAsync.02", (record.OriginalTarget)), sourceText => new IOException(sourceText));
        if (!IsAllowedFileTarget(record.OriginalTarget, record.Sha256) ||
            Validation.ContainsReparsePoint(Path.GetDirectoryName(record.OriginalTarget)!))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RestoreFileAsync.03"), sourceText => new UnauthorizedAccessException(sourceText));
        if (!Directory.Exists(Path.GetDirectoryName(record.OriginalTarget)!))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RestoreFileAsync.04"), sourceText => new DirectoryNotFoundException(sourceText));
        await using SecureFileLease lease = SecureFileLease.Open(record.QuarantinedPath);
        string hash = await lease.ComputeSha256Async(cancellationToken);
        if (!hash.Equals(record.Sha256, StringComparison.OrdinalIgnoreCase))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RestoreFileAsync.05"), sourceText => new InvalidDataException(sourceText));
        await lease.CopyToAsync(record.OriginalTarget, hash, cancellationToken);
        lease.DeleteOnClose();
    }

    private static Task RestoreDirectoryAsync(QuarantineRecord record, CancellationToken cancellationToken)
    {
        if (record.QuarantinedPath is null || !Directory.Exists(record.QuarantinedPath))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RestoreDirectoryAsync.01"), sourceText => new DirectoryNotFoundException(sourceText));
        cancellationToken.ThrowIfCancellationRequested();
        throw SteamSentinel.Core.Reporting.MessageExceptions.Create(DirectoryRollbackSafetyMessage, sourceText => new InvalidOperationException(sourceText));
    }

    private static void RestoreRegistryValue(QuarantineRecord record)
    {
        RegistryView view = Enum.Parse<RegistryView>(record.RegistryView!, ignoreCase: false);
        RegistryHive hive = record.RegistryHive == "HKCU" ? RegistryHive.CurrentUser : RegistryHive.LocalMachine;
        using RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, view);
        using RegistryKey key = baseKey.CreateSubKey(record.RegistryKey!, writable: true);
        if (key.GetValue(record.RegistryValueName!) is not null)
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RestoreRegistryValue.01"), sourceText => new IOException(sourceText));
        key.SetValue(record.RegistryValueName!, record.RegistryValueData ?? string.Empty,
            (RegistryValueKind)(record.RegistryValueKind ?? (int)RegistryValueKind.String));
    }

    private static async Task RestoreScheduledTaskAsync(QuarantineRecord record, CancellationToken cancellationToken)
    {
        if (record.QuarantinedPath is null || !File.Exists(record.QuarantinedPath) || record.TaskName is null)
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RestoreScheduledTaskAsync.01"), sourceText => new FileNotFoundException(sourceText, record.QuarantinedPath));
        if (!Validation.TryNormalizeScheduledTaskName(record.TaskName, out string normalizedTask))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RestoreScheduledTaskAsync.02"), sourceText => new InvalidDataException(sourceText));
        string tasksRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Tasks");
        string taskFile = Path.Combine(tasksRoot, normalizedTask.TrimStart('\\').Replace('\\', Path.DirectorySeparatorChar));
        if (File.Exists(taskFile)) throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RestoreScheduledTaskAsync.03"), sourceText => new IOException(sourceText));
        string backupHash = await Hashing.Sha256FileExclusiveAsync(record.QuarantinedPath, cancellationToken);
        if (!backupHash.Equals(record.Sha256, StringComparison.OrdinalIgnoreCase))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RestoreScheduledTaskAsync.04"), sourceText => new InvalidDataException(sourceText));
        ProcessResult result = await RunProcessAsync(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "schtasks.exe"),
            ["/Create", "/TN", normalizedTask, "/XML", record.QuarantinedPath], cancellationToken);
        if (result.ExitCode != 0) throw new InvalidOperationException(result.Error);
    }

    private static async Task RemoveFirewallRuleAsync(string? name, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(name)) return;
        ProcessResult result = await RunProcessAsync(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "netsh.exe"),
            ["advfirewall", "firewall", "delete", "rule", $"name={name}"], cancellationToken);
        if (result.ExitCode != 0) throw new InvalidOperationException(result.Error);
    }

    internal static async Task RemoveHostsMarkerAsync(Guid incidentId, string hosts, CancellationToken cancellationToken)
    {
        if (!File.Exists(hosts)) return;
        EnsureHostsPathNotReparsePoint(hosts);
        string begin = $"# SteamSentinel BEGIN {incidentId:N}";
        string end = $"# SteamSentinel END {incidentId:N}";
        bool restoreReadOnly = false;
        try
        {
            string[] lines = await File.ReadAllLinesAsync(hosts, cancellationToken);
            if (!lines.Any(line => line.Trim().Equals(begin, StringComparison.Ordinal))) return;
            List<string> kept = [];
            bool inside = false;
            foreach (string line in lines)
            {
                if (line.Trim().Equals(begin, StringComparison.Ordinal)) { inside = true; continue; }
                if (inside && line.Trim().Equals(end, StringComparison.Ordinal)) { inside = false; continue; }
                if (!inside) kept.Add(line);
            }
            if (inside) throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RemoveHostsMarkerAsync.01"), sourceText => new InvalidDataException(sourceText));
            restoreReadOnly = ClearReadOnlyAttributeIfSet(hosts);
            await File.WriteAllLinesAsync(hosts, kept, new UTF8Encoding(false), cancellationToken);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw CreateHostsAccessDeniedException(ex);
        }
        finally
        {
            if (restoreReadOnly) RestoreReadOnlyAttributeBestEffort(hosts);
        }
    }

    private void ValidateQuarantineRecord(QuarantineRecord record, string incidentRoot, Guid incidentId)
    {
        if (record.OriginalTarget.Length is 0 or > 32_768)
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateQuarantineRecord.01"), sourceText => new InvalidDataException(sourceText));
        if (record.UserSelectedRisk && (record.Type is not (RemediationActionType.QuarantineFile or RemediationActionType.RemoveRegistryValue) ||
            record.Type == RemediationActionType.QuarantineFile && !record.ExplicitFileAuthorization)) throw InvalidRiskRequest();
        if (record.QuarantinedPath is { } quarantined)
        {
            if (!IsWithin(quarantined, incidentRoot))
                throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateQuarantineRecord.02"), sourceText => new UnauthorizedAccessException(sourceText));
            string existing = File.Exists(quarantined) || Directory.Exists(quarantined)
                ? quarantined
                : Path.GetDirectoryName(quarantined)!;
            if (Validation.ContainsReparsePoint(existing))
                throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateQuarantineRecord.03"), sourceText => new UnauthorizedAccessException(sourceText));
        }

        switch (record.Type)
        {
            case RemediationActionType.RepairSteamConfiguration:
                ValidateSteamConfigurationRecord(record, _steamLayout);
                break;
            case RemediationActionType.QuarantineFile:
                if (record.ExplicitFileAuthorization)
                    ValidateExplicitRestoreRecord(record);
                else if (!Validation.IsHexSha256(record.Sha256) || !IsAllowedFileTarget(record.OriginalTarget, record.Sha256))
                    throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateQuarantineRecord.04"), sourceText => new InvalidDataException(sourceText));
                break;
            case RemediationActionType.QuarantineDirectory:
                if (!Validation.IsHexSha256(record.Sha256) || !IsAllowedDirectoryTarget(record.OriginalTarget))
                    throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateQuarantineRecord.05"), sourceText => new InvalidDataException(sourceText));
                break;
            case RemediationActionType.RemoveRegistryValue:
                if (record.RegistryHive is not ("HKCU" or "HKLM") ||
                    record.RegistryView is not ("Default" or "Registry32" or "Registry64") ||
                    record.RegistryKey is not (@"Software\Microsoft\Windows\CurrentVersion\Run" or @"Software\Microsoft\Windows\CurrentVersion\RunOnce") ||
                    string.IsNullOrWhiteSpace(record.RegistryValueName) ||
                    record.RegistryValueKind is not ((int)RegistryValueKind.String or (int)RegistryValueKind.ExpandString) ||
                    (!_rules.KnownRunValueNames.Contains(record.RegistryValueName, StringComparer.OrdinalIgnoreCase) && !HasKnownBinding(FromRecord(record)) && !HasHeuristicRecord(record) && !IsUserRiskRegistryRecord(record)))
                    throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateQuarantineRecord.06"), sourceText => new InvalidDataException(sourceText));
                break;
            case RemediationActionType.RemoveScheduledTask:
                if (!Validation.IsHexSha256(record.Sha256) ||
                    !Validation.TryNormalizeScheduledTaskName(record.TaskName, out string normalizedTask) ||
                    (!_rules.KnownTaskNames.Any(known =>
                        Validation.TryNormalizeScheduledTaskName(known, out string normalizedKnown) &&
                        normalizedTask.Equals(normalizedKnown, StringComparison.OrdinalIgnoreCase)) && !HasKnownBinding(FromRecord(record)) && !HasHeuristicRecord(record)))
                    throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateQuarantineRecord.07"), sourceText => new InvalidDataException(sourceText));
                break;
            case RemediationActionType.RemoveDefenderExclusion:
                if (!IsKnownPath(record.DefenderExclusionPath ?? record.OriginalTarget))
                    throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateQuarantineRecord.08"), sourceText => new InvalidDataException(sourceText));
                break;
            case RemediationActionType.AddProgramFirewallBlock:
                if (record.FirewallRuleName is null ||
                    !record.FirewallRuleName.StartsWith($"SteamSentinel-{incidentId:N}-", StringComparison.Ordinal))
                    throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateQuarantineRecord.09"), sourceText => new InvalidDataException(sourceText));
                break;
            case RemediationActionType.DisableService:
            case RemediationActionType.RemoveRelatedDefenderExclusion:
            case RemediationActionType.DisableRelatedFirewallRule:
                ValidateBoundAction(FromRecord(record));
                break;
            case RemediationActionType.RemoveBoundCertificate:
            case RemediationActionType.RestoreBoundProxyConfiguration:
                ValidateConfigurationRecord(record, incidentRoot);
                break;
            case RemediationActionType.BlockKnownDomains:
                string expectedHosts = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");
                if (!PathsEquivalent(record.OriginalTarget, expectedHosts) ||
                    record.HostsDomains.Any(domain => !_rules.KnownDomains.Contains(domain, StringComparer.OrdinalIgnoreCase)))
                    throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateQuarantineRecord.10"), sourceText => new InvalidDataException(sourceText));
                break;
            default:
                throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateQuarantineRecord.11"), sourceText => new InvalidDataException(sourceText));
        }
    }

    private void ValidateQuarantinePath(string path, bool isDirectory, string? expectedHash, RemediationAction? action = null)
    {
        if (!Validation.IsSafeExactTarget(path) || Validation.ContainsReparsePoint(path))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateQuarantinePath.01"), sourceText => new UnauthorizedAccessException(sourceText));
        if (isDirectory)
        {
            if (!Directory.Exists(path) || !Validation.IsHexSha256(expectedHash) || !IsAllowedDirectoryTarget(path))
                throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateQuarantinePath.02"), sourceText => new UnauthorizedAccessException(sourceText));
        }
        else
        {
            if (!File.Exists(path) || !Validation.IsHexSha256(expectedHash) ||
                !(action is null ? IsAllowedFileTarget(path, expectedHash) : IsAllowedActionFileTarget(action, path, expectedHash)))
                throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ValidateQuarantinePath.03"), sourceText => new UnauthorizedAccessException(sourceText));
        }
    }

    private bool IsAllowedDirectoryTarget(string path)
    {
        if (IsWithin(path, AppPaths.UserStateRoot) || IsWithin(path, AppPaths.MachineStateRoot) ||
            IsWithin(path, AppContext.BaseDirectory) ||
            IsWithin(path, Environment.GetFolderPath(Environment.SpecialFolder.Windows))) return false;
        return IsKnownPath(path) || IsWithin(path, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)) ||
               _steamLayout.WorkshopRoots.Any(root => IsWithin(path, root));
    }

    private bool IsAllowedFileTarget(string path, string? hash) =>
        FileRemediationScope.IsAllowed(path, hash, _rules, _steamLayout);

    private bool IsKnownPath(string path) => _rules.KnownPathTemplates.Any(template =>
        PathsEquivalent(path, Environment.ExpandEnvironmentVariables(template)) ||
        IsWithin(path, Environment.ExpandEnvironmentVariables(template)));

    private static bool IsWithin(string candidate, string root)
    {
        if (string.IsNullOrWhiteSpace(root)) return false;
        try
        {
            string fullCandidate = Path.TrimEndingDirectorySeparator(Path.GetFullPath(candidate));
            string fullRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
            return fullCandidate.Equals(fullRoot, StringComparison.OrdinalIgnoreCase) ||
                   fullCandidate.StartsWith(fullRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    private static bool PathsEquivalent(string left, string right)
    {
        try
        {
            return Path.TrimEndingDirectorySeparator(Path.GetFullPath(left))
                .Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(right)), StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    private async Task CopyDirectoryVerifiedAsync(
        string source,
        string destination,
        string expectedFingerprint,
        CancellationToken cancellationToken)
    {
        DirectoryFingerprintSnapshot snapshot = await DirectoryFingerprint.CaptureAsync(source, cancellationToken);
        if (!snapshot.Sha256.Equals(expectedFingerprint, StringComparison.OrdinalIgnoreCase))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.CopyDirectoryVerifiedAsync.01"), sourceText => new InvalidOperationException(sourceText));
        if (File.Exists(destination) || Directory.Exists(destination))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.CopyDirectoryVerifiedAsync.02"), sourceText => new IOException(sourceText));

        PreparePayloadDirectory(destination);
        bool completed = false;
        try
        {
            foreach (DirectoryFingerprintEntry entry in snapshot.Entries.Where(entry => entry.IsDirectory))
            {
                string targetDirectory = ResolveSnapshotPath(destination, entry.RelativePath);
                PreparePayloadDirectory(targetDirectory);
            }
            foreach (DirectoryFingerprintEntry entry in snapshot.Entries.Where(entry => !entry.IsDirectory))
            {
                cancellationToken.ThrowIfCancellationRequested();
                string sourceFile = ResolveSnapshotPath(source, entry.RelativePath);
                string targetFile = ResolveSnapshotPath(destination, entry.RelativePath);
                await using SecureFileLease lease = SecureFileLease.Open(sourceFile);
                if (!IsWithin(lease.FinalPath, source))
                    throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.CopyDirectoryVerifiedAsync.03"), sourceText => new UnauthorizedAccessException(sourceText));
                string sourceHash = await lease.ComputeSha256Async(cancellationToken);
                if (!sourceHash.Equals(entry.Sha256, StringComparison.OrdinalIgnoreCase))
                    throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.CopyDirectoryVerifiedAsync.04", (entry.RelativePath)), sourceText => new InvalidOperationException(sourceText));
                await lease.CopyToAsync(targetFile, sourceHash, cancellationToken);
                ProtectPayloadFile(targetFile);
            }

            string sourceAfter = await DirectoryFingerprint.ComputeAsync(source, cancellationToken);
            string destinationAfter = await DirectoryFingerprint.ComputeAsync(destination, cancellationToken);
            if (!sourceAfter.Equals(expectedFingerprint, StringComparison.OrdinalIgnoreCase) ||
                !destinationAfter.Equals(expectedFingerprint, StringComparison.OrdinalIgnoreCase))
                throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.CopyDirectoryVerifiedAsync.05"), sourceText => new IOException(sourceText));
            completed = true;
        }
        finally
        {
            if (!completed && Directory.Exists(destination) && !Validation.ContainsReparsePoint(destination))
            {
                try
                {
                    DeleteDirectoryContentsExact(destination);
                    Directory.Delete(destination, recursive: false);
                }
                catch { }
            }
        }
    }

    private static async Task DeleteDirectorySnapshotAsync(
        string source,
        string expectedFingerprint,
        CancellationToken cancellationToken)
    {
        DirectoryFingerprintSnapshot snapshot = await DirectoryFingerprint.CaptureAsync(source, cancellationToken);
        if (!snapshot.Sha256.Equals(expectedFingerprint, StringComparison.OrdinalIgnoreCase))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.DeleteDirectorySnapshotAsync.01"), sourceText => new InvalidOperationException(sourceText));

        foreach (DirectoryFingerprintEntry entry in snapshot.Entries.Where(entry => !entry.IsDirectory))
        {
            string sourceFile = ResolveSnapshotPath(source, entry.RelativePath);
            await using SecureFileLease lease = SecureFileLease.Open(sourceFile);
            if (!IsWithin(lease.FinalPath, source))
                throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.DeleteDirectorySnapshotAsync.02"), sourceText => new UnauthorizedAccessException(sourceText));
            string currentHash = await lease.ComputeSha256Async(cancellationToken);
            if (!currentHash.Equals(entry.Sha256, StringComparison.OrdinalIgnoreCase))
                throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.DeleteDirectorySnapshotAsync.03", (entry.RelativePath)), sourceText => new InvalidOperationException(sourceText));
            lease.DeleteOnClose();
        }

        foreach (DirectoryFingerprintEntry entry in snapshot.Entries.Where(entry => entry.IsDirectory)
                     .OrderByDescending(entry => entry.RelativePath.Count(c => c == '/'))
                     .ThenByDescending(entry => entry.RelativePath.Length))
        {
            string directory = ResolveSnapshotPath(source, entry.RelativePath);
            if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
                throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.DeleteDirectorySnapshotAsync.04"), sourceText => new UnauthorizedAccessException(sourceText));
            SecureDirectoryDeletion.DeleteEmpty(directory);
        }
        SecureDirectoryDeletion.DeleteEmpty(source);
    }

    private static string ResolveSnapshotPath(string root, string relative)
    {
        string fullRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        string result = Path.GetFullPath(Path.Combine(fullRoot, relative.Replace('/', Path.DirectorySeparatorChar)));
        if (!result.StartsWith(fullRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.ResolveSnapshotPath.01"), sourceText => new UnauthorizedAccessException(sourceText));
        return result;
    }

    private static void EnsureTreeHasNoReparsePoints(string root)
    {
        if (Validation.ContainsReparsePoint(root)) throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.EnsureTreeHasNoReparsePoints.01"), sourceText => new UnauthorizedAccessException(sourceText));
        _ = EnumerateTreeWithoutReparsePoints(root);
    }

    private static void DeleteDirectoryContentsExact(string root)
    {
        string fullRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        if (!Validation.IsSafeExactTarget(fullRoot) || Validation.ContainsReparsePoint(fullRoot))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.DeleteDirectoryContentsExact.01"), sourceText => new UnauthorizedAccessException(sourceText));
        string[] entries = EnumerateTreeWithoutReparsePoints(fullRoot);
        foreach (string file in entries.Where(File.Exists)) File.Delete(file);
        foreach (string directory in entries.Where(Directory.Exists).OrderByDescending(value => value.Length))
            Directory.Delete(directory, recursive: false);
    }

    private static string[] EnumerateTreeWithoutReparsePoints(string root)
    {
        List<string> entries = [];
        Stack<string> pending = new();
        pending.Push(root);
        while (pending.Count > 0)
        {
            string directory = pending.Pop();
            if (Validation.ContainsReparsePoint(directory))
                throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.EnumerateTreeWithoutReparsePoints.01", (directory)), sourceText => new UnauthorizedAccessException(sourceText));
            foreach (string entry in Directory.EnumerateFileSystemEntries(directory, "*", SearchOption.TopDirectoryOnly))
            {
                FileAttributes attributes = File.GetAttributes(entry);
                if ((attributes & FileAttributes.ReparsePoint) != 0)
                    throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.EnumerateTreeWithoutReparsePoints.02", (entry)), sourceText => new UnauthorizedAccessException(sourceText));
                entries.Add(entry);
                if ((attributes & FileAttributes.Directory) != 0) pending.Push(entry);
            }
        }
        return [.. entries];
    }

    private static string SafeName(string name)
    {
        string safe = string.Concat(name.Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c));
        return string.IsNullOrWhiteSpace(safe) ? "item" : safe[..Math.Min(safe.Length, 120)];
    }

    private string GetIncidentRoot(Guid incidentId)
    {
        string root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(_testQuarantineRoot ?? AppPaths.QuarantineRoot));
        string incident = Path.GetFullPath(Path.Combine(root, incidentId.ToString("D")));
        if (!incident.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.GetIncidentRoot.01"), sourceText => new UnauthorizedAccessException(sourceText));
        return incident;
    }

    private void PrepareIncidentDirectory(string path, string requestedBySid)
    {
        if (_testQuarantineRoot is null) MachineStateSecurity.PrepareIncidentDirectory(path, requestedBySid);
        else Directory.CreateDirectory(path);
    }

    private void PreparePayloadDirectory(string path)
    {
        if (_testQuarantineRoot is null) MachineStateSecurity.PreparePayloadDirectory(path);
        else Directory.CreateDirectory(path);
    }

    private void ProtectPayloadFile(string path)
    {
        if (_testQuarantineRoot is null) MachineStateSecurity.ProtectPayloadFile(path);
    }

    private sealed class BrokerScopedStateProbe(
        IRemediationStateProbe inner,
        SteamLayout? steamLayout,
        string? machineRulesDirectory,
        RSA? rulePublicKey) : IRemediationStateProbe
    {
        public async Task<RemediationVerificationObservation> ObserveAsync(RemediationAction action, CancellationToken cancellationToken)
        {
            if (action.Type == RemediationActionType.PromoteRulePackage &&
                (machineRulesDirectory is not null || rulePublicKey is not null))
            {
                return WindowsRemediationStateProbe.VerifyPromotedRulePackageState(
                    machineRulesDirectory ?? RulePackageManager.MachineDirectory,
                    action.ExpectedSha256,
                    rulePublicKey);
            }
            if (action.Type != RemediationActionType.RepairSteamConfiguration || steamLayout is null)
                return await inner.ObserveAsync(action, cancellationToken).ConfigureAwait(false);
            bool repaired = await SteamConfigurationRepairTarget.IsRepairedAsync(action, steamLayout, cancellationToken).ConfigureAwait(false);
            return new RemediationVerificationObservation
            {
                Status = repaired ? RemediationVerificationStatus.Verified : RemediationVerificationStatus.Unknown,
                MessageText = RemediationVerification.Limit(MessageText.Create(repaired ? "SteamConfig.Verified" : "SteamConfig.VerificationUnavailable"))
            };
        }
    }

    private async Task InitializeManifestAsync(CancellationToken cancellationToken)
    {
        byte[] content = SerializeManifest(_manifest);
        string sha256 = Convert.ToHexString(SHA256.HashData(content));
        _incidentTrustStore.RegisterPending(_manifest, sha256);
        await WriteManifestAtomicAsync(_manifestPath, content, _manifest.RequestedBySid, cancellationToken);
        _incidentTrustStore.CommitManifestUpdate(_manifest.IncidentId, sha256);
    }

    private Task PersistManifestAsync(CancellationToken cancellationToken) =>
        PersistTrustedManifestAsync(_manifestPath, _manifest, cancellationToken);

    private async Task PersistTrustedManifestAsync(
        string manifestPath,
        QuarantineManifest manifest,
        CancellationToken cancellationToken)
    {
        byte[] content = SerializeManifest(manifest);
        string sha256 = Convert.ToHexString(SHA256.HashData(content));
        _incidentTrustStore.BeginManifestUpdate(manifest.IncidentId, sha256);
        await WriteManifestAtomicAsync(manifestPath, content, manifest.RequestedBySid, cancellationToken);
        _incidentTrustStore.CommitManifestUpdate(manifest.IncidentId, sha256);
    }

    internal async Task<QuarantineManifest> LoadTrustedManifestAsync(
        Guid incidentId,
        string incidentRoot,
        string manifestPath,
        CancellationToken cancellationToken,
        string? requestedBySidForTest = null)
    {
        IncidentTrustRecord trust = _incidentTrustStore.GetRequired(incidentId);
        _incidentStateSecurity.EnsureProtectedPath(incidentRoot);
        _incidentStateSecurity.EnsureProtectedPath(manifestPath);
        QuarantineManifest manifest;
        string actualSha256;
        await using (SecureFileLease lease = SecureFileLease.Open(manifestPath))
        {
            if (lease.Length is <= 0 or > MaximumManifestBytes)
                throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.LoadTrustedManifestAsync.01"), sourceText => new InvalidDataException(sourceText));
            actualSha256 = await lease.ComputeSha256Async(cancellationToken);
            if (!trust.AcceptsManifestHash(actualSha256))
                throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.LoadTrustedManifestAsync.02"), sourceText => new UnauthorizedAccessException(sourceText));
            manifest = await lease.ReadJsonAsync<QuarantineManifest>(cancellationToken);
        }

        if (manifest.SchemaVersion != "1" || !trust.MatchesIdentity(manifest) || manifest.IncidentId != incidentId)
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.LoadTrustedManifestAsync.03"), sourceText => new InvalidDataException(sourceText));
        string expectedRequester = requestedBySidForTest ?? _requestedBySid;
        if (!manifest.RequestedBySid.Equals(expectedRequester, StringComparison.OrdinalIgnoreCase))
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.LoadTrustedManifestAsync.04"), sourceText => new UnauthorizedAccessException(sourceText));
        if (manifest.Records is null || manifest.Records.Count > RemediationLimits.MaximumActionsPerPlan ||
            manifest.Records.Any(record => record is null || record.ActionId == Guid.Empty) ||
            manifest.Records.Select(record => record.ActionId).Distinct().Count() != manifest.Records.Count)
        {
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.LoadTrustedManifestAsync.05"), sourceText => new InvalidDataException(sourceText));
        }

        // The registry keeps both committed and pending hashes. If a broker crashed after the
        // atomic file replacement, accepting only that pre-authorized pending hash recovers safely.
        if (!actualSha256.Equals(trust.ManifestSha256, StringComparison.OrdinalIgnoreCase))
            _incidentTrustStore.CommitManifestUpdate(incidentId, actualSha256);
        _incidentStateSecurity.EnsureProtectedSubtree(incidentRoot);
        return manifest;
    }

    private static byte[] SerializeManifest(QuarantineManifest manifest)
    {
        byte[] content = JsonSerializer.SerializeToUtf8Bytes(manifest, JsonFile.Options);
        if (content.Length is <= 0 or > MaximumManifestBytes)
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.SerializeManifest.01"), sourceText => new InvalidDataException(sourceText));
        return content;
    }

    private async Task WriteManifestAtomicAsync(
        string path,
        byte[] content,
        string requestedBySid,
        CancellationToken cancellationToken)
    {
        string fullPath = Path.GetFullPath(path);
        string directory = Path.GetDirectoryName(fullPath)
            ?? throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.WriteManifestAtomicAsync.01"), sourceText => new InvalidOperationException(sourceText));
        if (_testQuarantineRoot is null) MachineStateSecurity.EnsureProtectedPath(directory);
        string temporary = Path.Combine(directory, $".{Path.GetFileName(path)}.{Guid.NewGuid():N}.tmp");
        try
        {
            await using (FileStream stream = new(
                             temporary,
                             FileMode.CreateNew,
                             FileAccess.Write,
                             FileShare.None,
                             bufferSize: 64 * 1024,
                             FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await stream.WriteAsync(content, cancellationToken);
                await stream.FlushAsync(cancellationToken);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporary, fullPath, overwrite: true);
            if (_testQuarantineRoot is null) MachineStateSecurity.ProtectManifestFile(fullPath, requestedBySid);
        }
        finally
        {
            if (File.Exists(temporary) && !Validation.ContainsReparsePoint(temporary))
            {
                try { File.Delete(temporary); } catch { }
            }
        }
    }

    private static async Task<ProcessResult> RunEncodedPowerShellAsync(
        string fixedScript,
        IReadOnlyDictionary<string, string>? environment,
        CancellationToken cancellationToken)
    {
        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(
            "$ProgressPreference='SilentlyContinue';$ErrorActionPreference='Stop';$PSModuleAutoLoadingPreference='All';" + fixedScript));
        return await RunProcessAsync(
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe"),
            ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", "-EncodedCommand", encoded],
            cancellationToken,
            environment);
    }

    private static async Task<ProcessResult> RunProcessAsync(
        string fileName,
        IEnumerable<string> arguments,
        CancellationToken cancellationToken,
        IReadOnlyDictionary<string, string>? environment = null)
    {
        ProcessStartInfo startInfo = new()
        {
            FileName = fileName,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            WorkingDirectory = AppContext.BaseDirectory
        };
        startInfo.Environment.Clear();
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string system = Environment.GetFolderPath(Environment.SpecialFolder.System);
        string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        startInfo.Environment["SystemRoot"] = windows;
        startInfo.Environment["WINDIR"] = windows;
        startInfo.Environment["COMSPEC"] = Path.Combine(system, "cmd.exe");
        startInfo.Environment["PATH"] = system;
        startInfo.Environment["TEMP"] = AppPaths.BrokerTemporaryRoot;
        startInfo.Environment["TMP"] = AppPaths.BrokerTemporaryRoot;
        startInfo.Environment["ProgramFiles"] = programFiles;
        startInfo.Environment["PROGRAMDATA"] = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        startInfo.Environment["PSModulePath"] = string.Join(Path.PathSeparator,
            Path.Combine(system, "WindowsPowerShell", "v1.0", "Modules"),
            Path.Combine(programFiles, "WindowsPowerShell", "Modules"));
        foreach (string argument in arguments) startInfo.ArgumentList.Add(argument);
        if (environment is not null)
        {
            foreach ((string key, string value) in environment) startInfo.Environment[key] = value;
        }
        using Process process = new() { StartInfo = startInfo };
        process.Start();
        Task<string> output = process.StandardOutput.ReadToEndAsync(cancellationToken);
        Task<string> error = process.StandardError.ReadToEndAsync(cancellationToken);
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(60));
        try
        {
            await process.WaitForExitAsync(timeout.Token);
        }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); } catch { }
            cancellationToken.ThrowIfCancellationRequested();
            throw MessageExceptions.Create(MessageText.Create("Backend.Broker.BrokerEngine.RunProcessAsync.01", (Path.GetFileName(fileName))), sourceText => new TimeoutException(sourceText));
        }
        return new ProcessResult(process.ExitCode, await output, await error);
    }

    private sealed record ProcessResult(int ExitCode, string Output, string Error);
}
