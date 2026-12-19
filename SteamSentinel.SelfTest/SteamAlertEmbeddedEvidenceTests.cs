using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Win32;
using SteamSentinel.Broker;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    private static async Task TestSteamAlertEmbeddedEvidenceAsync(string root)
    {
        // These PEs are metadata-only fixtures with throwing type initializers. Never load or execute them.
        byte[] core = EmbeddedCoreFixture();
        string coreHash = Hashing.Sha256Bytes(core);
        RuleSet rules = new() { KnownHashes = [new() { Id = "STEAMALERT-CORE", Sha256 = coreHash, Malware = true, Severity = FindingSeverity.Critical }] };
        SteamAlertEmbeddedProof? Inspect(byte[] bytes, RuleSet? ruleSet = null)
        {
            using MemoryStream stream = new(bytes);
            return SteamAlertEmbeddedEvidence.Inspect(stream, ruleSet ?? rules);
        }
        foreach (EmbeddedHostCase mode in new[] { EmbeddedHostCase.Valid, EmbeddedHostCase.TypeHandle, EmbeddedHostCase.Finally })
        {
            SteamAlertEmbeddedProof? proof = Inspect(EmbeddedHostFixture(core, mode));
            Check("Embedded Core: follows real resource-to-invocation data flow " + mode,
                proof is { RuleId: SteamAlertEmbeddedEvidence.RuleId, ResourceName: "renamed.payload" } && proof.PayloadSha256 == coreHash);
        }
        foreach (EmbeddedHostCase mode in Enum.GetValues<EmbeddedHostCase>().Except([EmbeddedHostCase.Valid, EmbeddedHostCase.TypeHandle, EmbeddedHostCase.Finally]))
            Check("Embedded Core: refuses disconnected or modified binding " + mode, Inspect(EmbeddedHostFixture(core, mode)) is null);
        Check("Embedded Core: old behavior-only cooccurrence fixture is not proof", Inspect(HostFixture("renamed.payload", core)) is null);
        Check("Embedded Core: an unknown payload never becomes confirmed", Inspect(EmbeddedHostFixture(EmbeddedCoreFixture())) is null);
        Check("Embedded Core: benign hash classification cannot authorize a host", Inspect(EmbeddedHostFixture(core),
            new RuleSet { KnownHashes = [new() { Id = "STEAMALERT-CORE", Sha256 = coreHash, Malware = false }] }) is null);
        Check("Embedded Core: an unrelated known-hash rule cannot authorize a host", Inspect(EmbeddedHostFixture(core),
            new RuleSet { KnownHashes = [new() { Id = "OTHER-FAMILY", Sha256 = coreHash, Malware = true }] }) is null);
        byte[] incompatibleCore = InnerFixture(true, true);
        Check("Embedded Core: requires the core's unambiguous public Run(string)", Inspect(EmbeddedHostFixture(incompatibleCore),
            new RuleSet { KnownHashes = [new() { Id = "STEAMALERT-CORE", Sha256 = Hashing.Sha256Bytes(incompatibleCore), Malware = true }] }) is null);
        byte[] host = EmbeddedHostFixture(core);
        Check("Embedded Core: rejects truncated and oversized images", Inspect(host[..128]) is null &&
            Inspect(new byte[checked((int)SteamAlertEmbeddedEvidence.MaximumBytes + 1)]) is null);
        using (MemoryStream positioned = new(host))
        {
            positioned.Position = 19;
            bool found = SteamAlertEmbeddedEvidence.Inspect(positioned, rules) is not null;
            Check("Embedded Core: preserves the caller's stream position", found && positioned.Position == 19);
            bool cancelled = false;
            try { SteamAlertEmbeddedEvidence.Inspect(positioned, rules, new CancellationToken(true)); }
            catch (OperationCanceledException) { cancelled = true; }
            Check("Embedded Core: cancellation propagates and preserves position", cancelled && positioned.Position == 19);
        }

        string directory = Path.Combine(root, "embedded-core-" + Guid.NewGuid().ToString("N"));
        string resident = Path.Combine(directory, "profile", "SteamAlertDemo"), downloads = Path.Combine(directory, "Downloads");
        Directory.CreateDirectory(resident); Directory.CreateDirectory(downloads);
        string path = Path.Combine(resident, "Application Frame Host.exe"), copy = Path.Combine(downloads, "evidence.exe");
        await File.WriteAllBytesAsync(path, host); File.Copy(path, copy);
        string hostHash = Hashing.Sha256Bytes(host);
        string zip = Path.Combine(directory, "fixture.zip");
        using (ZipArchive archive = ZipFile.Open(zip, ZipArchiveMode.Create))
        using (Stream member = archive.CreateEntry("member.exe").Open()) member.Write(host);
        ScanReport scan = await new ScanCoordinator(rules, new SteamLayout()).RunAsync(new ScanOptions
        {
            Mode = ScanMode.Custom,
            IncludeSystem = false,
            IncludeSteam = false,
            IncludeWorkshop = false,
            UseAmsi = false,
            InspectArchives = true,
            InspectDeepSignatures = false,
            CustomRoots = [directory]
        });
        Finding[] foundHosts = scan.Findings.Where(f => f.RuleId == SteamAlertEmbeddedEvidence.RuleId).ToArray();
        Check("Embedded Core: loose hosts and archive members retain their distinct identities",
            foundHosts.Any(f => f.Target == path && f.Sha256 == hostHash && f.TargetSha256 == hostHash) &&
            foundHosts.Any(f => f.Target == zip && f.Sha256 == hostHash && f.TargetSha256 != hostHash));
        Check("Embedded Core: confirmation does not pretend the whole host hash is known",
            foundHosts.Length == 3 && foundHosts.All(f => f is { IsKnownMalware: false, Score: 100 } &&
                f.ReasonCode == SteamAlertEmbeddedEvidence.ReasonCode) &&
            foundHosts.Where(f => f.Target != zip).All(f => f.CanRemediate && f.SuggestedActions.SequenceEqual([SuggestedActionKind.QuarantineFile])));
        Check("Embedded Core: unimplemented outer-archive proof remains review-only",
            foundHosts.FirstOrDefault(f => f.Target == zip) is { CanRemediate: false } packed && packed.SuggestedActions.SequenceEqual([SuggestedActionKind.ReviewOnly]));
        Check("Embedded Core: Broker verifier uses embedded production rules, not a report's synthetic allowlist",
            await BoundContentEvidence.VerifyAsync(path, hostHash) is null);

        Finding Source(string source, string? expected = null) => new()
        {
            RuleId = SteamAlertEmbeddedEvidence.RuleId,
            ReasonCode = SteamAlertEmbeddedEvidence.ReasonCode,
            Category = FindingCategory.File,
            Target = source,
            ContentPath = source,
            Sha256 = expected ?? hostHash,
            TargetSha256 = expected ?? hostHash,
            CanRemediate = true,
            Score = 100,
            Severity = FindingSeverity.Critical,
            SuggestedActions = [SuggestedActionKind.QuarantineFile]
        };
        RelatedArtifactScanner related = new(rules);
        Finding? verified = related.RegisterVerifiedFileFinding(path, hostHash, Source(path));
        Check("Embedded Core: association independently rechecks the physical host bytes", verified is { CanRemediate: true, IsKnownMalware: false });
        string wceHost = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WceStudents", "renamed.exe");
        string localWceDir = Path.Combine(directory, "WceStudents");
        Directory.CreateDirectory(localWceDir);
        string localWceHost = Path.Combine(localWceDir, "renamed.exe");
        File.Copy(path, localWceHost);
        string systemExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "renamed.exe");
        string programFilesExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "InertApp", "renamed.exe");
        string nonExe = Path.Combine(downloads, "evidence.tmp");
        File.Copy(path, nonExe);
        string appBaseExe = Path.Combine(AppContext.BaseDirectory, "renamed.exe");
        Check("Embedded Core: safe user .exe paths are eligible for entry closure while protected/non-exe paths remain rejected",
            verified is not null &&
            RelatedArtifactRelations.SupportsBoundEntry(verified, resident) &&
            RelatedArtifactRelations.SupportsBoundEntry(Source(copy), resident) &&
            RelatedArtifactRelations.SupportsBoundEntry(Source(localWceHost), resident) &&
            !RelatedArtifactRelations.SupportsBoundEntry(Source(systemExe), resident) &&
            !RelatedArtifactRelations.SupportsBoundEntry(Source(programFilesExe), resident) &&
            !RelatedArtifactRelations.SupportsBoundEntry(Source(nonExe), resident) &&
            SteamAlertInstallation.IsEmbeddedBoundTargetPath(path) &&
            SteamAlertInstallation.IsEmbeddedBoundTargetPath(copy) &&
            SteamAlertInstallation.IsEmbeddedBoundTargetPath(wceHost) &&
            SteamAlertInstallation.IsEmbeddedBoundTargetPath(localWceHost) &&
            !SteamAlertInstallation.IsEmbeddedBoundTargetPath(systemExe) &&
            !SteamAlertInstallation.IsEmbeddedBoundTargetPath(programFilesExe) &&
            !SteamAlertInstallation.IsEmbeddedBoundTargetPath(nonExe) &&
            !SteamAlertInstallation.IsEmbeddedBoundTargetPath(appBaseExe));
        Check("Embedded Core: only direct commands bind to a host",
            BoundContentEvidence.IsDirectInvocation('"' + path + '"', path) &&
            BoundContentEvidence.IsDirectInvocation('"' + copy + '"', copy) &&
            !BoundContentEvidence.IsDirectInvocation("cmd.exe /c echo " + '"' + path + '"', path) &&
            !BoundContentEvidence.IsDirectInvocation('"' + copy + '"', path));
        Finding? direct = related.CreateProcessAssociation(path, hostHash, path, hostHash, 54321, DateTimeOffset.UnixEpoch, resident);
        Finding? loaded = related.CreateProcessAssociation(copy, hostHash, path, hostHash, 54322, DateTimeOffset.UnixEpoch, resident);
        Check("Embedded Core: confirmed direct image may stop, unrelated loading host remains review-only",
            direct is { CanRemediate: true, IsKnownMalware: false, ReasonCode: SteamAlertEmbeddedEvidence.ReasonCode } &&
            loaded is { CanRemediate: false, IsKnownMalware: false } && loaded.SuggestedActions.SequenceEqual([SuggestedActionKind.ReviewOnly]));
        related.RegisterVerifiedFileFinding(copy, hostHash, Source(copy));
        related.RegisterVerifiedFileFinding(nonExe, hostHash, Source(nonExe));
        Check("Embedded Core: byte-proven user-safe .exe outside fixed directory may stop itself, while protected/non-exe paths remain review-only",
            related.CreateProcessAssociation(copy, hostHash, copy, hostHash, 54323, DateTimeOffset.UnixEpoch, resident) is
                { CanRemediate: true, IsKnownMalware: false, ReasonCode: SteamAlertEmbeddedEvidence.ReasonCode } &&
            related.CreateProcessAssociation(systemExe, hostHash, systemExe, hostHash, 54324, DateTimeOffset.UnixEpoch, resident) is null or { CanRemediate: false } &&
            related.CreateProcessAssociation(nonExe, hostHash, nonExe, hostHash, 54325, DateTimeOffset.UnixEpoch, resident) is null or { CanRemediate: false });
        Check("Embedded Core: changed or fabricated source identity is refused",
            related.RegisterVerifiedFileFinding(path, new string('A', 64), Source(path, new string('A', 64))) is null);

        string mods = Path.Combine(directory, "game", "Mods"), loaderPath = Path.Combine(mods, "3835179592", "PWLoader.dll");
        Directory.CreateDirectory(Path.GetDirectoryName(loaderPath)!);
        await File.WriteAllTextAsync(loaderPath, "inert exact-hash loader fixture; never executed");
        string loaderHash = await Hashing.Sha256FileAsync(loaderPath);
        rules.KnownHashes.Add(new() { Id = SteamAlertInstallation.LoaderRule, Sha256 = loaderHash, Malware = true });
        SteamLayout layout = new(); layout.ContentRoots.Add(new(mods, "1234", "mod", "Test"));
        Finding loaderFinding = new()
        {
            RuleId = SteamAlertInstallation.LoaderRule,
            Category = FindingCategory.File,
            Target = loaderPath,
            ContentPath = loaderPath,
            Sha256 = loaderHash,
            TargetSha256 = loaderHash,
            IsKnownMalware = true,
            CanRemediate = true,
            Score = 100,
            SuggestedActions = [SuggestedActionKind.QuarantineFile]
        };
        async Task<RelatedArtifactExpansion> Expand(Finding selected) => await new RelatedArtifactScanner(rules, LiveAssociationProbeMode.InertEmptyHost).ExpandLocalAsync([selected],
            new ScanReport { Findings = [selected] }, default, RelatedArtifactScanner.MaximumVerificationBytes, true, layout, resident);
        Check("Embedded Core: installed loader discovers and verifies a rebuilt resident",
            (await Expand(loaderFinding)).Findings.Any(f => f.Target == path && f.RuleId == SteamAlertEmbeddedEvidence.RuleId && f.CanRemediate));
        Check("Embedded Core: installed confirmed resident closes its exact loader dependency",
            (await Expand(Source(path))).Findings.Any(f => f.Target == loaderPath && f.IsKnownMalware && f.CanRemediate));
        Check("Embedded Core: downloaded evidence does not introduce installation dependencies",
            !(await Expand(Source(copy))).Findings.Any(f => f.Target == loaderPath));
        await File.AppendAllTextAsync(path, "identity changed");
        Check("Embedded Core: stale resident cannot introduce a loader dependency",
            !(await Expand(Source(path))).Findings.Any(f => f.Target == loaderPath));
        await TestEmbeddedBrokerBoundariesAsync(directory, host);
        await TestEmbeddedQuarantineRequestAsync(directory, host);
        TestXorLoadFromEmbeddedEvidence(core, coreHash);
        TestCrossVersionEmbeddedResourceProof();
        await TestStandaloneCoreEvidenceAsync(directory);
    }

    private enum XorHostCase { ValidLoadFrom, ValidWithReaper, WrongKey, SkipXor, MutateAfterXor, DeleteBeforeLoadFrom, LeakBytesToHelper }

    private static void TestXorLoadFromEmbeddedEvidence(byte[] core, string coreHash)
    {
        RuleSet rules = new()
        {
            KnownHashes = [new() { Id = "STEAMALERT-CORE-20261201", Sha256 = coreHash, Malware = true, Severity = FindingSeverity.Critical }]
        };
        byte[] key = [0x5A, 0x3C, 0x91, 0xE7, 0x24, 0xB8, 0x6D, 0x13];
        SteamAlertEmbeddedProof? Inspect(byte[] bytes)
        {
            using MemoryStream stream = new(bytes);
            return SteamAlertEmbeddedEvidence.Inspect(stream, rules);
        }

        foreach (XorHostCase mode in new[] { XorHostCase.ValidLoadFrom, XorHostCase.ValidWithReaper })
        {
            byte[] fixture = XorEmbeddedHostFixture(core, key, mode);
            SteamAlertEmbeddedProof? proof = Inspect(fixture);
            Check("Embedded Core XOR: 静态还原 FieldRVA 密钥并追踪 WriteAllBytes->LoadFrom " + mode,
                proof is { RuleId: SteamAlertEmbeddedEvidence.RuleId, ResourceName: "SteamAlertCore.dat" } && proof.PayloadSha256 == coreHash);
        }
        foreach (XorHostCase mode in new[] { XorHostCase.WrongKey, XorHostCase.SkipXor, XorHostCase.MutateAfterXor, XorHostCase.DeleteBeforeLoadFrom, XorHostCase.LeakBytesToHelper })
            Check("Embedded Core XOR: 拒绝错密钥/未解密/篡改/提前删除/泄露 " + mode,
                Inspect(XorEmbeddedHostFixture(core, key, mode)) is null);

        // 同时核验深层托管行为检查器也能对 XOR 加密内嵌核心识别出 ResidentHost。
        byte[] debugCore = InnerFixture(true, true);
        byte[] xorBehaviorHost = XorEmbeddedHostFixture(debugCore, key, XorHostCase.ValidLoadFrom);
        using MemoryStream behaviorStream = new(xorBehaviorHost);
        Check("Managed Inspector XOR: 能静态异或还原并检出加密内嵌核心宿主",
            ManagedSteamAlertInspector.Inspect(behaviorStream, CancellationToken.None) == ManagedSteamAlertMatch.ResidentHost);
    }

    private static byte[] XorEmbeddedHostFixture(byte[] core, byte[] key, XorHostCase mode)
    {
        byte[] encoded = new byte[core.Length];
        for (int i = 0; i < core.Length; i++)
            encoded[i] = (byte)(core[i] ^ key[i % key.Length]);
        byte[] cctorKey = mode == XorHostCase.WrongKey ? [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88] : key;

        ManagedModFixture fixture = new("inert-xor-host-" + Guid.NewGuid().ToString("N"));
        TypeBuilder type = fixture.Module.DefineType("DeskMateXorHost", TypeAttributes.Public);
        FieldBuilder keyField = type.DefineField("PayloadKey", typeof(byte[]), FieldAttributes.Private | FieldAttributes.Static);
        FieldBuilder keyData = type.DefineInitializedData("PayloadKeyData", cctorKey, FieldAttributes.Assembly | FieldAttributes.Static);
        ILGenerator cctor = type.DefineTypeInitializer().GetILGenerator();
        cctor.Emit(OpCodes.Ldc_I4, cctorKey.Length);
        cctor.Emit(OpCodes.Newarr, typeof(byte));
        cctor.Emit(OpCodes.Dup);
        cctor.Emit(OpCodes.Ldtoken, keyData);
        cctor.Emit(OpCodes.Call, typeof(RuntimeHelpers).GetMethod("InitializeArray", [typeof(Array), typeof(RuntimeFieldHandle)])!);
        cctor.Emit(OpCodes.Stsfld, keyField);
        cctor.Emit(OpCodes.Newobj, typeof(NotSupportedException).GetConstructor(Type.EmptyTypes)!);
        cctor.Emit(OpCodes.Throw);

        MethodBuilder reaper = type.DefineMethod("StartPayloadReaper", MethodAttributes.Private | MethodAttributes.Static, typeof(void), [typeof(string)]);
        reaper.GetILGenerator().Emit(OpCodes.Ret);
        MethodBuilder leakHelper = type.DefineMethod("LeakBytes", MethodAttributes.Private | MethodAttributes.Static, typeof(void), [typeof(byte[])]);
        leakHelper.GetILGenerator().Emit(OpCodes.Ret);

        MethodBuilder entry = type.DefineMethod("Main", MethodAttributes.Public | MethodAttributes.Static, typeof(void), Type.EmptyTypes);
        ILGenerator il = entry.GetILGenerator();
        LocalBuilder tempPath = il.DeclareLocal(typeof(string));
        LocalBuilder bytes = il.DeclareLocal(typeof(byte[]));
        LocalBuilder loaded = il.DeclareLocal(typeof(Assembly));
        LocalBuilder input = il.DeclareLocal(typeof(Stream));
        LocalBuilder output = il.DeclareLocal(typeof(MemoryStream));
        LocalBuilder index = il.DeclareLocal(typeof(int));
        LocalBuilder guid = il.DeclareLocal(typeof(Guid));

        il.Emit(OpCodes.Call, typeof(Assembly).GetMethod("GetExecutingAssembly")!);
        il.Emit(OpCodes.Ldstr, "SteamAlertCore.dat");
        il.Emit(OpCodes.Callvirt, typeof(Assembly).GetMethod("GetManifestResourceStream", [typeof(string)])!);
        il.Emit(OpCodes.Stloc, input);
        il.Emit(OpCodes.Newobj, typeof(MemoryStream).GetConstructor(Type.EmptyTypes)!);
        il.Emit(OpCodes.Stloc, output);
        il.Emit(OpCodes.Ldloc, input);
        il.Emit(OpCodes.Ldloc, output);
        il.Emit(OpCodes.Callvirt, typeof(Stream).GetMethod("CopyTo", [typeof(Stream)])!);
        il.Emit(OpCodes.Ldloc, output);
        il.Emit(OpCodes.Callvirt, typeof(MemoryStream).GetMethod("ToArray")!);
        il.Emit(OpCodes.Stloc, bytes);

        if (mode != XorHostCase.SkipXor)
        {
            Label loopBody = il.DefineLabel(), loopCond = il.DefineLabel();
            il.Emit(OpCodes.Ldc_I4_0);
            il.Emit(OpCodes.Stloc, index);
            il.Emit(OpCodes.Br_S, loopCond);
            il.MarkLabel(loopBody);
            il.Emit(OpCodes.Ldloc, bytes);
            il.Emit(OpCodes.Ldloc, index);
            il.Emit(OpCodes.Ldloc, bytes);
            il.Emit(OpCodes.Ldloc, index);
            il.Emit(OpCodes.Ldelem_U1);
            il.Emit(OpCodes.Ldsfld, keyField);
            il.Emit(OpCodes.Ldloc, index);
            il.Emit(OpCodes.Ldsfld, keyField);
            il.Emit(OpCodes.Ldlen);
            il.Emit(OpCodes.Conv_I4);
            il.Emit(OpCodes.Rem);
            il.Emit(OpCodes.Ldelem_U1);
            il.Emit(OpCodes.Xor);
            il.Emit(OpCodes.Conv_U1);
            il.Emit(OpCodes.Stelem_I1);
            il.Emit(OpCodes.Ldloc, index);
            il.Emit(OpCodes.Ldc_I4_1);
            il.Emit(OpCodes.Add);
            il.Emit(OpCodes.Stloc, index);
            il.MarkLabel(loopCond);
            il.Emit(OpCodes.Ldloc, index);
            il.Emit(OpCodes.Ldloc, bytes);
            il.Emit(OpCodes.Ldlen);
            il.Emit(OpCodes.Conv_I4);
            il.Emit(OpCodes.Blt_S, loopBody);
        }

        if (mode == XorHostCase.MutateAfterXor)
        {
            il.Emit(OpCodes.Ldloc, bytes);
            il.Emit(OpCodes.Ldc_I4_0);
            il.Emit(OpCodes.Ldc_I4_0);
            il.Emit(OpCodes.Stelem_I1);
        }
        if (mode == XorHostCase.LeakBytesToHelper)
        {
            il.Emit(OpCodes.Ldloc, bytes);
            il.Emit(OpCodes.Call, leakHelper);
        }

        il.Emit(OpCodes.Call, typeof(Path).GetMethod("GetTempPath", Type.EmptyTypes)!);
        il.Emit(OpCodes.Ldstr, "dm_");
        il.Emit(OpCodes.Call, typeof(Guid).GetMethod("NewGuid", Type.EmptyTypes)!);
        il.Emit(OpCodes.Stloc, guid);
        il.Emit(OpCodes.Ldloca_S, guid);
        il.Emit(OpCodes.Ldstr, "N");
        il.Emit(OpCodes.Call, typeof(Guid).GetMethod("ToString", [typeof(string)])!);
        il.Emit(OpCodes.Ldc_I4_0);
        il.Emit(OpCodes.Ldc_I4_S, (sbyte)10);
        il.Emit(OpCodes.Callvirt, typeof(string).GetMethod("Substring", [typeof(int), typeof(int)])!);
        il.Emit(OpCodes.Ldstr, ".tmp");
        il.Emit(OpCodes.Call, typeof(string).GetMethod("Concat", [typeof(string), typeof(string), typeof(string)])!);
        il.Emit(OpCodes.Call, typeof(Path).GetMethod("Combine", [typeof(string), typeof(string)])!);
        il.Emit(OpCodes.Stloc, tempPath);

        il.Emit(OpCodes.Ldloc, tempPath);
        il.Emit(OpCodes.Ldloc, bytes);
        il.Emit(OpCodes.Call, typeof(File).GetMethod("WriteAllBytes", [typeof(string), typeof(byte[])])!);
        il.Emit(OpCodes.Ldloc, tempPath);
        il.Emit(OpCodes.Ldc_I4_6);
        il.Emit(OpCodes.Call, typeof(File).GetMethod("SetAttributes", [typeof(string), typeof(FileAttributes)])!);
        if (mode == XorHostCase.DeleteBeforeLoadFrom)
        {
            il.Emit(OpCodes.Ldloc, tempPath);
            il.Emit(OpCodes.Call, typeof(File).GetMethod("Delete", [typeof(string)])!);
        }

        il.Emit(OpCodes.Ldloc, tempPath);
        il.Emit(OpCodes.Call, typeof(Assembly).GetMethod("LoadFrom", [typeof(string)])!);
        il.Emit(OpCodes.Stloc, loaded);
        if (mode == XorHostCase.ValidWithReaper)
        {
            il.Emit(OpCodes.Ldloc, tempPath);
            il.Emit(OpCodes.Call, reaper);
        }

        il.Emit(OpCodes.Ldloc, loaded);
        il.Emit(OpCodes.Ldstr, "SteamAlertCore.Core");
        il.Emit(OpCodes.Callvirt, typeof(Assembly).GetMethod("GetType", [typeof(string)])!);
        il.Emit(OpCodes.Ldstr, "Run");
        il.Emit(OpCodes.Callvirt, typeof(Type).GetMethod("GetMethod", [typeof(string)])!);
        il.Emit(OpCodes.Ldnull);
        il.Emit(OpCodes.Ldc_I4_1);
        il.Emit(OpCodes.Newarr, typeof(object));
        il.Emit(OpCodes.Dup);
        il.Emit(OpCodes.Ldc_I4_0);
        il.Emit(OpCodes.Ldstr, "");
        il.Emit(OpCodes.Stelem_Ref);
        il.Emit(OpCodes.Callvirt, typeof(MethodBase).GetMethod("Invoke", [typeof(object), typeof(object[])])!);
        il.Emit(OpCodes.Pop);
        il.Emit(OpCodes.Ret);
        type.CreateType();
        return fixture.Emit(entry, "SteamAlertCore.dat", encoded);
    }

    private static async Task TestEmbeddedQuarantineRequestAsync(string directory, byte[] inertHost)
    {
        string path = Path.Combine(directory, "quarantine-proof-request.exe");
        await File.WriteAllBytesAsync(path, inertHost);
        string hash = Hashing.Sha256Bytes(inertHost);
        Finding finding = new()
        {
            RuleId = SteamAlertEmbeddedEvidence.RuleId,
            ReasonCode = SteamAlertEmbeddedEvidence.ReasonCode,
            Category = FindingCategory.File,
            Target = path,
            ContentPath = path,
            Sha256 = hash,
            TargetSha256 = hash,
            CanRemediate = true,
            Score = 100,
            Severity = FindingSeverity.Critical,
            SuggestedActions = [SuggestedActionKind.QuarantineFile]
        };
        RemediationPlan plan = await new RemediationPlanBuilder(new RuleSet()).BuildAsync([finding], false, requestExplicitFileTargets: true);
        RemediationAction file = plan.Actions.Single();
        Check("Embedded quarantine: plan requests independent evidence and captures the exact object",
            file.ContentEvidenceRuleId == SteamAlertEmbeddedEvidence.RuleId && !file.UserSelectedRisk && !file.IsKnownMalware &&
            FileScopeSafety.IsValidIdentity(file.ExpectedFileIdentity) && FileScopeSafety.IsValidIdentity(file.ExpectedParentIdentity));
        BrokerEngine.ValidateContentEvidenceRequestShape(plan);
        string fingerprint = RemediationPlanIdentity.Fingerprint(plan);
        JsonObject original = JsonSerializer.SerializeToNode(plan, JsonFile.Options)!.AsObject();
        JsonObject removed = original.DeepClone().AsObject();
        removed[nameof(RemediationPlan.Actions)]![0]!.AsObject().Remove(nameof(RemediationAction.ContentEvidenceRuleId));
        RemediationPlan legacy = removed.Deserialize<RemediationPlan>(JsonFile.Options)!;
        Check("Embedded quarantine: the confirmation fingerprint binds the verifier request",
            RemediationPlanIdentity.Fingerprint(legacy) != fingerprint && legacy.Actions[0].ContentEvidenceRuleId is null);
        Check("Embedded quarantine: old actions omit the new optional field",
            !JsonSerializer.Serialize(new RemediationAction(), JsonFile.Options).Contains(nameof(RemediationAction.ContentEvidenceRuleId), StringComparison.Ordinal));
        foreach ((string property, JsonNode? value) in new (string, JsonNode?)[]
        {
            (nameof(RemediationAction.ContentEvidenceRuleId), JsonValue.Create("UNSUPPORTED-PROOF")),
            (nameof(RemediationAction.ContentEvidenceRuleId), JsonValue.Create("")),
            (nameof(RemediationAction.UserSelectedRisk), JsonValue.Create(true)),
            (nameof(RemediationAction.IsKnownMalware), JsonValue.Create(true)),
            (nameof(RemediationAction.ConfidenceScore), JsonValue.Create(99)),
            (nameof(RemediationAction.ExpectedFileIdentity), null)
        })
        {
            JsonObject changed = original.DeepClone().AsObject(); changed[nameof(RemediationPlan.Actions)]![0]![property] = value;
            Check("Embedded quarantine: malformed or conflicting request is refused " + property + "=" + value,
                ScopeRejects(() => BrokerEngine.ValidateContentEvidenceRequestShape(changed.Deserialize<RemediationPlan>(JsonFile.Options)!)));
        }
        async Task<bool> Refused(Func<Task> action)
        {
            try { await action(); return false; }
            catch (InvalidDataException) { return true; }
        }
        // A harmless fixture present only in a test scanner's catalog cannot obtain production Broker authority.
        Check("Embedded quarantine: explicit preparation independently refuses invented production evidence",
            await Refused(async () => { _ = await new BrokerEngine().PrepareForConfirmationAsync(plan); }));
        Check("Embedded quarantine: legacy preparation also verifies actual bytes",
            await Refused(async () => { _ = await new BrokerEngine().PrepareForConfirmationAsync(new() { Actions = [file] }); }));
        await using (SecureFileLease lease = SecureFileLease.Open(path))
            Check("Embedded quarantine: the locked execution gate independently refuses invented evidence",
                await Refused(async () => { _ = await BrokerEngine.VerifyQuarantineContentEvidenceAsync(file, lease, CancellationToken.None); }));
        Check("Embedded quarantine: every failed gate leaves the original bytes intact", await Hashing.Sha256FileAsync(path) == hash);
    }

    private static async Task TestEmbeddedBrokerBoundariesAsync(string directory, byte[] inertHost)
    {
        string resident = Path.Combine(directory, "scope", "SteamAlertDemo"), installed = Path.Combine(resident, "renamed.exe");
        string wceHost = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WceStudents", "renamed.exe");
        string other = Path.Combine(directory, "Downloads", "renamed.exe"), hash = Hashing.Sha256Bytes(inertHost);
        string systemExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "renamed.exe");
        string programFilesExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "InertVendor", "renamed.exe");
        string nonExe = Path.Combine(directory, "Downloads", "renamed.tmp");
        string appBaseExe = Path.Combine(AppContext.BaseDirectory, "renamed.exe");
        RemediationAction Action(RemediationActionType type = RemediationActionType.RemoveRegistryValue, string? path = null,
            string hive = "HKCU", string key = @"Software\Microsoft\Windows\CurrentVersion\Run", string? image = null,
            string? imageHash = null, bool known = false, bool risk = false, int score = 100) => new()
            {
                Type = type,
                Target = image ?? path ?? installed,
                RelatedFilePath = path ?? installed,
                RelatedFileSha256 = hash,
                ExpectedSha256 = imageHash ?? hash,
                ConfidenceScore = score,
                ProcessId = 54321,
                ProcessStartedAtUtc = DateTimeOffset.UnixEpoch,
                RegistryHive = hive,
                RegistryView = "Default",
                RegistryKey = key,
                RegistryValueName = "inert-fixture",
                IsKnownMalware = known,
                UserSelectedRisk = risk
            };
        string command = '"' + installed + '"';
        string wceCommand = '"' + wceHost + '"';
        string otherCommand = '"' + other + '"';
        Check("Embedded Broker: safe user-path .exe hosts allow direct HKCU\\Run scope",
            BrokerEngine.SupportsEmbeddedBoundAction(Action(), command, resident) &&
            BrokerEngine.SupportsEmbeddedBoundAction(Action(path: wceHost), wceCommand, resident) &&
            BrokerEngine.SupportsEmbeddedBoundAction(Action(path: other), otherCommand, resident));
        Check("Embedded Broker: safe user-path .exe hosts allow direct self StopProcess",
            BrokerEngine.SupportsEmbeddedBoundAction(Action(RemediationActionType.StopProcess), null, resident) &&
            BrokerEngine.SupportsEmbeddedBoundAction(Action(RemediationActionType.StopProcess, path: wceHost), null, resident) &&
            BrokerEngine.SupportsEmbeddedBoundAction(Action(RemediationActionType.StopProcess, path: other), null, resident));
        Check("Embedded Broker: protected system paths, product directory and non-exe paths are strictly excluded",
            new[] { systemExe, programFilesExe, nonExe, appBaseExe }.All(blocked =>
                !BrokerEngine.SupportsEmbeddedBoundAction(Action(path: blocked), '"' + blocked + '"', resident) &&
                !BrokerEngine.SupportsEmbeddedBoundAction(Action(RemediationActionType.StopProcess, path: blocked), null, resident)));
        Check("Embedded Broker: unrelated loading process and mismatched image hash remain excluded",
            !BrokerEngine.SupportsEmbeddedBoundAction(Action(RemediationActionType.StopProcess, image: other), null, resident) &&
            !BrokerEngine.SupportsEmbeddedBoundAction(Action(RemediationActionType.StopProcess, imageHash: new string('B', 64)), null, resident));
        Check("Embedded Broker: HKLM, RunOnce and shell text do not inherit Run permission",
            !BrokerEngine.SupportsEmbeddedBoundAction(Action(hive: "HKLM"), command, resident) &&
            !BrokerEngine.SupportsEmbeddedBoundAction(Action(key: @"Software\Microsoft\Windows\CurrentVersion\RunOnce"), command, resident) &&
            !BrokerEngine.SupportsEmbeddedBoundAction(Action(), "cmd.exe /c echo " + command, resident));
        Check("Embedded Broker: services, tasks and loaded-host termination remain excluded",
            new[] { RemediationActionType.DisableService, RemediationActionType.RemoveScheduledTask, RemediationActionType.StopHostProcess }
                .All(type => !BrokerEngine.SupportsEmbeddedBoundAction(Action(type), command, resident)));
        Check("Embedded Broker: report flags cannot substitute for exact embedded proof",
            !BrokerEngine.SupportsEmbeddedBoundAction(Action(known: true), command, resident) &&
            !BrokerEngine.SupportsEmbeddedBoundAction(Action(risk: true), command, resident) &&
            !BrokerEngine.SupportsEmbeddedBoundAction(Action(score: 99), command, resident));
        QuarantineRecord Record(string path, string? proof = SteamAlertEmbeddedEvidence.RuleId, string hive = "HKCU",
            string key = @"Software\Microsoft\Windows\CurrentVersion\Run", string? saved = null, bool risk = false, string? originalTarget = null) => new()
            {
                Type = RemediationActionType.RemoveRegistryValue,
                OriginalTarget = originalTarget ?? path,
                RelatedFilePath = path,
                RelatedFileSha256 = hash,
                VerifiedContentRuleId = proof,
                RegistryHive = hive,
                RegistryView = "Default",
                RegistryKey = key,
                RegistryValueName = "inert-fixture",
                RegistryValueData = saved ?? ('"' + path + '"'),
                RegistryValueKind = (int)RegistryValueKind.String,
                UserSelectedRisk = risk,
                MutationConfirmed = true
            };
        Check("Embedded Broker: trusted rollback shape preserves exact safe user-path Run binding (plain path or original command)",
            BrokerEngine.SupportsEmbeddedRegistryRecord(Record(installed), resident) &&
            BrokerEngine.SupportsEmbeddedRegistryRecord(Record(installed, originalTarget: command), resident) &&
            BrokerEngine.SupportsEmbeddedRegistryRecord(Record(wceHost), resident) &&
            BrokerEngine.SupportsEmbeddedRegistryRecord(Record(wceHost, originalTarget: wceCommand), resident) &&
            BrokerEngine.SupportsEmbeddedRegistryRecord(Record(other), resident));
        Check("Embedded Broker: rollback rejects tampered OriginalTarget, protected/non-exe paths, missing or standalone-core proof and changed command",
            !BrokerEngine.SupportsEmbeddedRegistryRecord(Record(installed, originalTarget: other), resident) &&
            !BrokerEngine.SupportsEmbeddedRegistryRecord(Record(installed, originalTarget: otherCommand), resident) &&
            !BrokerEngine.SupportsEmbeddedRegistryRecord(Record(systemExe), resident) &&
            !BrokerEngine.SupportsEmbeddedRegistryRecord(Record(programFilesExe), resident) &&
            !BrokerEngine.SupportsEmbeddedRegistryRecord(Record(nonExe), resident) &&
            !BrokerEngine.SupportsEmbeddedRegistryRecord(Record(installed, proof: null), resident) &&
            !BrokerEngine.SupportsEmbeddedRegistryRecord(Record(installed, proof: SteamAlertEmbeddedEvidence.StandaloneCoreRuleId), resident) &&
            !BrokerEngine.SupportsEmbeddedRegistryRecord(Record(installed, saved: "cmd.exe /c echo " + command), resident));
        Check("Embedded Broker: rollback cannot change authority into another registry scope or user risk",
            !BrokerEngine.SupportsEmbeddedRegistryRecord(Record(installed, hive: "HKLM"), resident) &&
            !BrokerEngine.SupportsEmbeddedRegistryRecord(Record(installed, key: @"Software\Microsoft\Windows\CurrentVersion\RunOnce"), resident) &&
            !BrokerEngine.SupportsEmbeddedRegistryRecord(Record(installed, risk: true), resident));

        // Verification only: no registry value is read/written, and no fixture process is started/stopped.
        string absentInstalled = Path.Combine(SteamAlertInstallation.ResidentDirectory, "SteamSentinel-inert-" + Guid.NewGuid().ToString("N") + ".exe");
        string backup = Path.Combine(directory, "inert-quarantine-backup.bin");
        await File.WriteAllBytesAsync(backup, inertHost);
        QuarantineRecord record = Record(absentInstalled);
        QuarantineManifest manifest = new()
        {
            Records = [record, new() { Type = RemediationActionType.QuarantineFile, OriginalTarget = absentInstalled, Sha256 = hash, QuarantinedPath = backup }]
        };
        MethodInfo verify = typeof(BrokerEngine).GetMethod("VerifyRecordedContentAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;
        bool rejected = false;
        try { await (Task)verify.Invoke(new BrokerEngine(), [record, manifest, CancellationToken.None])!; }
        catch (Exception error) when (error is InvalidOperationException or UnauthorizedAccessException or InvalidDataException or TargetInvocationException)
        { rejected = true; }
        Check("Embedded Broker: protected record claims still require production-known payload bytes", rejected);
        Check("Embedded Broker: verification leaves the backup bytes unchanged", await Hashing.Sha256FileAsync(backup) == hash);
    }

    private enum EmbeddedHostCase { Valid, TypeHandle, Finally, MissingResource, ForeignAssembly, DeadBranch, DifferentBytes, MutatedBytes, FinallyReplacesBytes, WrongType, WrongMethod, NoInvoke, NullArguments, ConsumedResource, DisposedResource, ReopenedResourceAlias }

    private static byte[] EmbeddedCoreFixture()
    {
        ManagedModFixture fixture = new("inert-core-" + Guid.NewGuid().ToString("N"));
        TypeBuilder type = fixture.DefineGuardedType("SteamAlertCore.Core");
        type.DefineMethod("Run", MethodAttributes.Public | MethodAttributes.Static, typeof(void), [typeof(string)]).GetILGenerator().Emit(OpCodes.Ret);
        type.CreateType(); return fixture.Emit();
    }

    private static byte[] EmbeddedHostFixture(byte[] core, EmbeddedHostCase mode = EmbeddedHostCase.Valid)
    {
        ManagedModFixture fixture = new("inert-host-" + Guid.NewGuid().ToString("N"));
        TypeBuilder type = fixture.DefineGuardedType("RenamedHost");
        MethodBuilder entry = type.DefineMethod("Main", MethodAttributes.Public | MethodAttributes.Static, typeof(void), Type.EmptyTypes);
        ILGenerator il = entry.GetILGenerator();
        LocalBuilder bytes = il.DeclareLocal(typeof(byte[])), input = il.DeclareLocal(typeof(Stream)), output = il.DeclareLocal(typeof(MemoryStream));
        Label done = il.DefineLabel();
        if (mode == EmbeddedHostCase.DeadBranch) { il.Emit(OpCodes.Ldc_I4_0); il.Emit(OpCodes.Brfalse, done); }
        if (mode == EmbeddedHostCase.TypeHandle)
        {
            il.Emit(OpCodes.Ldtoken, type); il.Emit(OpCodes.Call, typeof(Type).GetMethod("GetTypeFromHandle")!);
            il.Emit(OpCodes.Callvirt, typeof(Type).GetProperty("Assembly")!.GetMethod!);
        }
        else il.Emit(OpCodes.Call, typeof(Assembly).GetMethod(mode == EmbeddedHostCase.ForeignAssembly ? "GetEntryAssembly" : "GetExecutingAssembly")!);
        il.Emit(OpCodes.Ldstr, mode == EmbeddedHostCase.MissingResource ? "missing.payload" : "renamed.payload");
        il.Emit(OpCodes.Callvirt, typeof(Assembly).GetMethod("GetManifestResourceStream", [typeof(string)])!); il.Emit(OpCodes.Stloc, input);
        bool withFinally = mode is EmbeddedHostCase.Finally or EmbeddedHostCase.FinallyReplacesBytes;
        if (withFinally) il.BeginExceptionBlock();
        if (mode is EmbeddedHostCase.DisposedResource or EmbeddedHostCase.ReopenedResourceAlias)
        {
            il.Emit(OpCodes.Ldloc, input); il.Emit(OpCodes.Callvirt, typeof(IDisposable).GetMethod("Dispose")!);
            if (mode == EmbeddedHostCase.ReopenedResourceAlias)
            {
                il.Emit(OpCodes.Call, typeof(Assembly).GetMethod("GetExecutingAssembly")!); il.Emit(OpCodes.Ldstr, "renamed.payload");
                il.Emit(OpCodes.Callvirt, typeof(Assembly).GetMethod("GetManifestResourceStream", [typeof(string)])!); il.Emit(OpCodes.Pop);
            }
        }
        il.Emit(OpCodes.Newobj, typeof(MemoryStream).GetConstructor(Type.EmptyTypes)!); il.Emit(OpCodes.Stloc, output);
        il.Emit(OpCodes.Ldloc, input); il.Emit(OpCodes.Ldloc, output); il.Emit(OpCodes.Callvirt, typeof(Stream).GetMethod("CopyTo", [typeof(Stream)])!);
        if (mode == EmbeddedHostCase.ConsumedResource)
        {
            il.Emit(OpCodes.Newobj, typeof(MemoryStream).GetConstructor(Type.EmptyTypes)!); il.Emit(OpCodes.Stloc, output);
            il.Emit(OpCodes.Ldloc, input); il.Emit(OpCodes.Ldloc, output); il.Emit(OpCodes.Callvirt, typeof(Stream).GetMethod("CopyTo", [typeof(Stream)])!);
        }
        il.Emit(OpCodes.Ldloc, output); il.Emit(OpCodes.Callvirt, typeof(MemoryStream).GetMethod("ToArray")!); il.Emit(OpCodes.Stloc, bytes);
        if (withFinally)
        {
            il.BeginFinallyBlock();
            if (mode == EmbeddedHostCase.FinallyReplacesBytes) { il.Emit(OpCodes.Ldnull); il.Emit(OpCodes.Stloc, bytes); }
            il.Emit(OpCodes.Ldloc, input); il.Emit(OpCodes.Callvirt, typeof(IDisposable).GetMethod("Dispose")!); il.EndExceptionBlock();
        }
        if (mode == EmbeddedHostCase.MutatedBytes)
        { il.Emit(OpCodes.Ldloc, bytes); il.Emit(OpCodes.Ldc_I4_0); il.Emit(OpCodes.Ldc_I4_0); il.Emit(OpCodes.Stelem_I1); }
        if (mode == EmbeddedHostCase.DifferentBytes) il.Emit(OpCodes.Ldnull); else il.Emit(OpCodes.Ldloc, bytes);
        il.Emit(OpCodes.Call, typeof(Assembly).GetMethod("Load", [typeof(byte[])])!);
        il.Emit(OpCodes.Ldstr, mode == EmbeddedHostCase.WrongType ? "Unrelated.Type" : "SteamAlertCore.Core");
        il.Emit(OpCodes.Callvirt, typeof(Assembly).GetMethod("GetType", [typeof(string)])!);
        il.Emit(OpCodes.Ldstr, mode == EmbeddedHostCase.WrongMethod ? "Unused" : "Run");
        il.Emit(OpCodes.Callvirt, typeof(Type).GetMethod("GetMethod", [typeof(string)])!);
        if (mode == EmbeddedHostCase.NoInvoke) il.Emit(OpCodes.Pop);
        else
        {
            il.Emit(OpCodes.Ldnull);
            if (mode == EmbeddedHostCase.NullArguments) il.Emit(OpCodes.Ldnull);
            else
            {
                il.Emit(OpCodes.Ldc_I4_1); il.Emit(OpCodes.Newarr, typeof(object)); il.Emit(OpCodes.Dup);
                il.Emit(OpCodes.Ldc_I4_0); il.Emit(OpCodes.Ldstr, ""); il.Emit(OpCodes.Stelem_Ref);
            }
            il.Emit(OpCodes.Callvirt, typeof(MethodBase).GetMethod("Invoke", [typeof(object), typeof(object[])])!); il.Emit(OpCodes.Pop);
        }
        il.MarkLabel(done); il.Emit(OpCodes.Ret); type.CreateType();
        return fixture.Emit(entry, "renamed.payload", core);
    }

    private static void TestCrossVersionEmbeddedResourceProof()
    {
        byte[] comp1 = Encoding.UTF8.GetBytes("STEAMALERT-STEAMWRAP-20261201-INERT-" + new string('A', 96));
        byte[] comp2 = Encoding.UTF8.GetBytes("STEAMALERT-LNKSETUP-20261201-INERT-" + new string('B', 96));
        byte[] benign = Encoding.UTF8.GetBytes("INERT-BENIGN-RESOURCE-" + new string('C', 110));
        string h1 = Hashing.Sha256Bytes(comp1);
        string h2 = Hashing.Sha256Bytes(comp2);
        byte[] key = [0x5A, 0x3C, 0x91, 0xE7, 0x24, 0xB8, 0x6D, 0x13];

        RuleSet componentRules = new()
        {
            KnownHashes =
            [
                new() { Id = "STEAMALERT-STEAMWRAP-20261201", Sha256 = h1, Malware = true, Severity = FindingSeverity.Critical },
                new() { Id = "STEAMALERT-LNKSETUP-20261201", Sha256 = h2, Malware = true, Severity = FindingSeverity.Critical }
            ]
        };

        static SteamAlertEmbeddedProof? Inspect(byte[] hostBytes, RuleSet rules)
        {
            using MemoryStream stream = new(hostBytes);
            return SteamAlertEmbeddedEvidence.Inspect(stream, rules);
        }

        byte[] unknownCore = CrossVersionCoreFixture(includeRun: true, ("steamwrap.exe", comp1), ("LnkSetup.exe", comp2));
        string unknownCoreHash = Hashing.Sha256Bytes(unknownCore);
        SteamAlertEmbeddedProof? plainProof = Inspect(EmbeddedHostFixture(unknownCore), componentRules);
        Check("Embedded Core 跨版本证明: 未知 Core 整包哈希内嵌 >= 2 个已知恶意组件经明文宿主应通过",
            plainProof is { RuleId: SteamAlertEmbeddedEvidence.RuleId, ResourceName: "renamed.payload" } &&
            plainProof.PayloadSha256 == unknownCoreHash);

        SteamAlertEmbeddedProof? xorProof = Inspect(XorEmbeddedHostFixture(unknownCore, key, XorHostCase.ValidLoadFrom), componentRules);
        Check("Embedded Core 跨版本证明: 未知 Core 整包哈希内嵌 >= 2 个已知恶意组件经 XOR+LoadFrom 宿主应通过",
            xorProof is { RuleId: SteamAlertEmbeddedEvidence.RuleId, ResourceName: "SteamAlertCore.dat" } &&
            xorProof.PayloadSha256 == unknownCoreHash);

        byte[] exactCore = EmbeddedCoreFixture();
        string exactCoreHash = Hashing.Sha256Bytes(exactCore);
        RuleSet rule20261203 = new()
        {
            KnownHashes = [new() { Id = "STEAMALERT-CORE-20261203", Sha256 = exactCoreHash, Malware = true, Severity = FindingSeverity.Critical }]
        };
        Check("Embedded Core 跨版本证明: STEAMALERT-CORE-20261203 显式规则在明文与 XOR 宿主中均应通过",
            Inspect(EmbeddedHostFixture(exactCore), rule20261203)?.PayloadSha256 == exactCoreHash &&
            Inspect(XorEmbeddedHostFixture(exactCore, key, XorHostCase.ValidLoadFrom), rule20261203)?.PayloadSha256 == exactCoreHash);

        byte[] oneMaliciousOneBenign = CrossVersionCoreFixture(includeRun: true, ("steamwrap.exe", comp1), ("benign.bin", benign));
        byte[] onlyOneResource = CrossVersionCoreFixture(includeRun: true, ("steamwrap.exe", comp1));
        byte[] duplicateSameResource = CrossVersionCoreFixture(includeRun: true, ("copy1.exe", comp1), ("copy2.exe", comp1));
        Check("Embedded Core 跨版本证明: 仅 1 个或重复同一已知恶意组件资源必须返回 null",
            Inspect(EmbeddedHostFixture(oneMaliciousOneBenign), componentRules) is null &&
            Inspect(XorEmbeddedHostFixture(oneMaliciousOneBenign, key, XorHostCase.ValidLoadFrom), componentRules) is null &&
            Inspect(EmbeddedHostFixture(onlyOneResource), componentRules) is null &&
            Inspect(EmbeddedHostFixture(duplicateSameResource), componentRules) is null);

        RuleSet nonMalwareRules = new()
        {
            KnownHashes =
            [
                new() { Id = "STEAMALERT-STEAMWRAP-20261201", Sha256 = h1, Malware = false },
                new() { Id = "STEAMALERT-LNKSETUP-20261201", Sha256 = h2, Malware = false }
            ]
        };
        Check("Embedded Core 跨版本证明: 2 个资源均为 Malware=false 时必须返回 null",
            Inspect(EmbeddedHostFixture(unknownCore), nonMalwareRules) is null &&
            Inspect(XorEmbeddedHostFixture(unknownCore, key, XorHostCase.ValidLoadFrom), nonMalwareRules) is null);

        RuleSet nonWhitelistRules = new()
        {
            KnownHashes =
            [
                new() { Id = "OTHER-FAMILY-1", Sha256 = h1, Malware = true },
                new() { Id = "OTHER-FAMILY-2", Sha256 = h2, Malware = true }
            ]
        };
        Check("Embedded Core 跨版本证明: 非白名单规则 ID（如 OTHER-FAMILY-1/2）必须返回 null",
            Inspect(EmbeddedHostFixture(unknownCore), nonWhitelistRules) is null &&
            Inspect(XorEmbeddedHostFixture(unknownCore, key, XorHostCase.ValidLoadFrom), nonWhitelistRules) is null);

        byte[] missingRunCore = CrossVersionCoreFixture(includeRun: false, ("steamwrap.exe", comp1), ("LnkSetup.exe", comp2));
        Check("Embedded Core 跨版本证明: 缺少 Run(string) 入口时即使内嵌 2 个已知恶意组件也必须返回 null",
            Inspect(EmbeddedHostFixture(missingRunCore), componentRules) is null &&
            Inspect(XorEmbeddedHostFixture(missingRunCore, key, XorHostCase.ValidLoadFrom), componentRules) is null);
    }

    private static async Task TestStandaloneCoreEvidenceAsync(string directory)
    {
        byte[] comp1 = Encoding.UTF8.GetBytes("STEAMALERT-STEAMWRAP-20261201-STANDALONE-" + new string('X', 96));
        byte[] comp2 = Encoding.UTF8.GetBytes("STEAMALERT-LNKSETUP-20261201-STANDALONE-" + new string('Y', 96));
        byte[] benign = Encoding.UTF8.GetBytes("INERT-STANDALONE-BENIGN-" + new string('Z', 110));
        string h1 = Hashing.Sha256Bytes(comp1);
        string h2 = Hashing.Sha256Bytes(comp2);

        RuleSet componentRules = new()
        {
            KnownHashes =
            [
                new() { Id = "STEAMALERT-STEAMWRAP-20261201", Sha256 = h1, Malware = true, Severity = FindingSeverity.Critical },
                new() { Id = "STEAMALERT-LNKSETUP-20261201", Sha256 = h2, Malware = true, Severity = FindingSeverity.Critical }
            ]
        };

        static SteamAlertEmbeddedProof? InspectCore(byte[] bytes, RuleSet rules)
        {
            using MemoryStream stream = new(bytes);
            return SteamAlertEmbeddedEvidence.InspectStandaloneCore(stream, rules);
        }

        byte[] validCore = CrossVersionCoreFixture(includeRun: true, ("steamwrap.exe", comp1), ("LnkSetup.exe", comp2));
        string coreHash = Hashing.Sha256Bytes(validCore);
        SteamAlertEmbeddedProof? proof = InspectCore(validCore, componentRules);
        Check("Standalone Core: 唯一 Run(string) + >=2 个已知恶意内嵌组件通过双因子静态证明",
            proof is { RuleId: SteamAlertEmbeddedEvidence.StandaloneCoreRuleId, ResourceName: "" } &&
            proof.PayloadSha256 == coreHash && proof.EntryPointToken != 0);

        using (MemoryStream positioned = new(validCore))
        {
            positioned.Position = 17;
            bool ok = SteamAlertEmbeddedEvidence.InspectStandaloneCore(positioned, componentRules) is not null;
            bool cancelled = false;
            try { SteamAlertEmbeddedEvidence.InspectStandaloneCore(positioned, componentRules, new CancellationToken(true)); }
            catch (OperationCanceledException) { cancelled = true; }
            Check("Standalone Core: 保留流位置并正确传播取消异常", ok && cancelled && positioned.Position == 17);
        }

        byte[] missingRunCore = CrossVersionCoreFixture(includeRun: false, ("steamwrap.exe", comp1), ("LnkSetup.exe", comp2));
        byte[] onlyOneComp = CrossVersionCoreFixture(includeRun: true, ("steamwrap.exe", comp1));
        byte[] oneCompOneBenign = CrossVersionCoreFixture(includeRun: true, ("steamwrap.exe", comp1), ("benign.bin", benign));
        byte[] duplicateComp = CrossVersionCoreFixture(includeRun: true, ("dup1.exe", comp1), ("dup2.exe", comp1));
        byte[] nonMz = Encoding.ASCII.GetBytes(new string('N', 256));
        RuleSet nonMalwareRules = new()
        {
            KnownHashes =
            [
                new() { Id = "STEAMALERT-STEAMWRAP-20261201", Sha256 = h1, Malware = false },
                new() { Id = "STEAMALERT-LNKSETUP-20261201", Sha256 = h2, Malware = false }
            ]
        };
        RuleSet nonWhitelistRules = new()
        {
            KnownHashes =
            [
                new() { Id = "OTHER-COMPONENT-1", Sha256 = h1, Malware = true },
                new() { Id = "OTHER-COMPONENT-2", Sha256 = h2, Malware = true }
            ]
        };
        Check("Standalone Core: 缺少入口、不足 2 个不同已知恶意组件、非 MZ、截断或超限均返回 null",
            InspectCore(missingRunCore, componentRules) is null &&
            InspectCore(onlyOneComp, componentRules) is null &&
            InspectCore(oneCompOneBenign, componentRules) is null &&
            InspectCore(duplicateComp, componentRules) is null &&
            InspectCore(validCore, nonMalwareRules) is null &&
            InspectCore(validCore, nonWhitelistRules) is null &&
            InspectCore(validCore[..64], componentRules) is null &&
            InspectCore(nonMz, componentRules) is null &&
            InspectCore(new byte[checked((int)SteamAlertEmbeddedEvidence.MaximumBytes + 1)], componentRules) is null);

        string coreDir = Path.Combine(directory, "standalone-core-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(coreDir);
        string coreTmp = Path.Combine(coreDir, "rebuilt_core.tmp");
        string coreZip = Path.Combine(coreDir, "standalone.zip");
        await File.WriteAllBytesAsync(coreTmp, validCore);
        using (ZipArchive archive = ZipFile.Open(coreZip, ZipArchiveMode.Create))
        using (Stream member = archive.CreateEntry("core.tmp").Open())
            member.Write(validCore);

        ScanReport scan = await new ScanCoordinator(componentRules, new SteamLayout()).RunAsync(new ScanOptions
        {
            Mode = ScanMode.Custom,
            IncludeSystem = false,
            IncludeSteam = false,
            IncludeWorkshop = false,
            UseAmsi = false,
            InspectArchives = true,
            InspectDeepSignatures = false,
            CustomRoots = [coreDir]
        });
        Finding[] coreFindings = scan.Findings.Where(f => f.RuleId == SteamAlertEmbeddedEvidence.StandaloneCoreRuleId).ToArray();
        Finding? looseCore = coreFindings.FirstOrDefault(f => f.Target == coreTmp);
        Finding? zippedCore = coreFindings.FirstOrDefault(f => f.Target == coreZip);
        Check("Standalone Core: 改后缀 .tmp 的独立 PE 产出可处置 STEAMALERT-CORE-VERIFIED 检出，压缩包内成员保持 ReviewOnly",
            looseCore is
            {
                ReasonCode: SteamAlertEmbeddedEvidence.StandaloneCoreReasonCode,
                Severity: FindingSeverity.Critical,
                Score: 100,
                IsKnownMalware: false,
                CanRemediate: true
            } &&
            looseCore.Sha256 == coreHash && looseCore.TargetSha256 == coreHash &&
            looseCore.SuggestedActions.SequenceEqual([SuggestedActionKind.QuarantineFile]) &&
            zippedCore is { CanRemediate: false } &&
            zippedCore.SuggestedActions.SequenceEqual([SuggestedActionKind.ReviewOnly]));

        if (looseCore is not null)
        {
            RemediationPlan plan = await new RemediationPlanBuilder(componentRules).BuildAsync([looseCore], false, requestExplicitFileTargets: true);
            RemediationAction action = plan.Actions.Single();
            BrokerEngine.ValidateContentEvidenceRequestShape(plan);
            Check("Standalone Core: 规划层生成带 STEAMALERT-CORE-VERIFIED 证明的隔离动作并纳入家族链",
                action.Type == RemediationActionType.QuarantineFile &&
                action.ContentEvidenceRuleId == SteamAlertEmbeddedEvidence.StandaloneCoreRuleId &&
                RemediationDependencies.IsSteamAlertChainAction(action));

            string fakeExe = Path.Combine(coreDir, "core.exe");
            Finding exeCoreFinding = new()
            {
                RuleId = SteamAlertEmbeddedEvidence.StandaloneCoreRuleId,
                ReasonCode = SteamAlertEmbeddedEvidence.StandaloneCoreReasonCode,
                Category = FindingCategory.File,
                Target = fakeExe,
                ContentPath = fakeExe,
                Sha256 = coreHash,
                TargetSha256 = coreHash,
                CanRemediate = true,
                Score = 100,
                Severity = FindingSeverity.Critical,
                SuggestedActions = [SuggestedActionKind.QuarantineFile]
            };
            Check("Standalone Core: StandaloneCoreRuleId 不授予绑定 Run/StopProcess 权限",
                !RelatedArtifactRelations.SupportsBoundEntry(looseCore, coreDir) &&
                !RelatedArtifactRelations.SupportsBoundEntry(exeCoreFinding, coreDir) &&
                !BrokerEngine.SupportsEmbeddedRegistryRecord(new QuarantineRecord
                {
                    Type = RemediationActionType.RemoveRegistryValue,
                    OriginalTarget = fakeExe,
                    RelatedFilePath = fakeExe,
                    RelatedFileSha256 = coreHash,
                    VerifiedContentRuleId = SteamAlertEmbeddedEvidence.StandaloneCoreRuleId,
                    RegistryHive = "HKCU",
                    RegistryView = "Default",
                    RegistryKey = @"Software\Microsoft\Windows\CurrentVersion\Run",
                    RegistryValueName = "inert-standalone",
                    RegistryValueData = '"' + fakeExe + '"',
                    RegistryValueKind = (int)RegistryValueKind.String,
                    MutationConfirmed = true
                }, coreDir));
        }
    }

    private static byte[] CrossVersionCoreFixture(bool includeRun, params (string Name, byte[] Payload)[] resources)
    {
        ManagedModFixture fixture = new("inert-cross-core-" + Guid.NewGuid().ToString("N"));
        TypeBuilder type = fixture.DefineGuardedType("SteamAlertCore.Core");
        if (includeRun)
            type.DefineMethod("Run", MethodAttributes.Public | MethodAttributes.Static, typeof(void), [typeof(string)]).GetILGenerator().Emit(OpCodes.Ret);
        type.CreateType();
        return fixture.EmitWithResources(null, resources);
    }
}
