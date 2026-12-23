using System.Collections.Immutable;
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Rules;

namespace SteamSentinel.Core.Inspection;

public sealed record SteamAlertEmbeddedProof(string RuleId, string ResourceName, string PayloadSha256, int EntryPointToken);

/// <summary>
/// Bounded, static proof of the supported resident bootstrap. Tracks the actual resource bytes through
/// CopyTo/ToArray/Assembly.Load and reflection, rather than treating API/string cooccurrence as proof.
/// Unsupported transformations, escaped values and exhausted analysis budgets fail closed.
/// </summary>
public static class SteamAlertEmbeddedEvidence
{
    public const string RuleId = "STEAMALERT-EMBEDDED-CORE-HOST";
    public const string ReasonCode = "EmbeddedKnownCoreBoundToEntryPoint";
    public const string StandaloneCoreRuleId = "STEAMALERT-CORE-VERIFIED";
    public const string StandaloneCoreReasonCode = "ConfirmedStandaloneCoreByEmbeddedResources";
    public const long MaximumBytes = 8L * 1024 * 1024;
    private const int MaximumResourceBytes = BoundedPayloadUnpacker.MaximumOutputBytes;
    private static readonly Dictionary<short, OpCode> Opcodes = typeof(OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static)
        .Where(f => f.FieldType == typeof(OpCode)).Select(f => (OpCode)f.GetValue(null)!).ToDictionary(op => op.Value);

    public static SteamAlertEmbeddedProof? Inspect(Stream stream, RuleSet? rules = null, CancellationToken token = default)
    {
        if (!stream.CanSeek || !stream.CanRead) return null;
        long position = stream.Position;
        try
        {
            token.ThrowIfCancellationRequested();
            if (stream.Length is < 128 or > MaximumBytes) return null;
            stream.Position = 0;
            using PEReader pe = new(stream, PEStreamOptions.LeaveOpen);
            if (!pe.HasMetadata || pe.PEHeaders.CorHeader is not { MetadataDirectory.Size: > 0 and <= 2 * 1024 * 1024 } cor ||
                cor.Flags.HasFlag(CorFlags.NativeEntryPoint) || pe.PEHeaders.CoffHeader.Characteristics.HasFlag(Characteristics.Dll)) return null;
            MetadataReader metadata = pe.GetMetadataReader(MetadataReaderOptions.None);
            if (metadata.ManifestResources.Count is 0 or > 128 || metadata.MethodDefinitions.Count > 8192) return null;
            EntityHandle entry = MetadataTokens.EntityHandle(cor.EntryPointTokenOrRelativeVirtualAddress);
            if (entry.Kind != HandleKind.MethodDefinition) return null;
            MethodDefinitionHandle entryHandle = (MethodDefinitionHandle)entry;
            MethodDefinition method = metadata.GetMethodDefinition(entryHandle);
            TypeDefinitionHandle declaringType = method.GetDeclaringType();
            if (declaringType.IsNil || !method.Attributes.HasFlag(MethodAttributes.Static) || method.RelativeVirtualAddress == 0 ||
                (method.ImplAttributes & MethodImplAttributes.CodeTypeMask) != MethodImplAttributes.IL) return null;
            MethodBodyBlock body = pe.GetMethodBody(method.RelativeVirtualAddress);
            if (body.GetILReader().Length > 64 * 1024 || body.ExceptionRegions.Length > 32) return null;
            return new Analysis(pe, metadata, declaringType, entryHandle, body, rules ?? RuleLoader.LoadEmbedded(), token).Run(cor.EntryPointTokenOrRelativeVirtualAddress);
        }
        catch (Exception error) when (error is BadImageFormatException or ArgumentException or InvalidOperationException or OverflowException or IndexOutOfRangeException)
        { return null; }
        finally { stream.Position = position; }
    }

    /// <summary>
    /// 对独立落盘的 .NET PE（不超过 <see cref="MaximumBytes"/>）执行双因子静态证明：
    /// 要求具备唯一公开静态 <c>SteamAlertCore.Core.Run(string)</c> 入口，且精确命中已知 Core 哈希或内嵌至少 2 个不同已确认家族组件资源。
    /// 返回的 <see cref="SteamAlertEmbeddedProof.ResourceName"/> 为空串，<see cref="SteamAlertEmbeddedProof.EntryPointToken"/> 为 Run 方法元数据令牌。
    /// </summary>
    public static SteamAlertEmbeddedProof? InspectStandaloneCore(Stream stream, RuleSet? rules = null, CancellationToken token = default)
    {
        if (!stream.CanSeek || !stream.CanRead) return null;
        long position = stream.Position;
        try
        {
            token.ThrowIfCancellationRequested();
            if (stream.Length is < 128 or > MaximumBytes) return null;
            stream.Position = 0;
            Span<byte> magic = stackalloc byte[2];
            int magicRead = stream.Read(magic);
            if (magicRead != 2 || magic[0] != (byte)'M' || magic[1] != (byte)'Z') return null;
            byte[] buffer = new byte[checked((int)stream.Length)];
            magic.CopyTo(buffer);
            stream.ReadExactly(buffer.AsSpan(2));
            string? verifiedHash = VerifyCoreBytes(buffer, rules ?? RuleLoader.LoadEmbedded(), token, out int runMethodToken);
            return verifiedHash is null
                ? null
                : new(StandaloneCoreRuleId, string.Empty, verifiedHash, runMethodToken);
        }
        catch (Exception error) when (error is BadImageFormatException or ArgumentException or InvalidOperationException or OverflowException or IndexOutOfRangeException)
        { return null; }
        finally { stream.Position = position; }
    }

    private enum ValueKind
    {
        Unknown, Null, Integer, Text, TempPath, FieldRva,
        HostTypeHandle, HostType, OwnAssembly, Resource, Memory,
        DecompressStream, AesAlgorithm, Decryptor, CryptoStream, StaticBytes,
        RawBytes, Bytes, LoadedAssembly, CoreType, RunMethod, Arguments
    }
    private readonly record struct Value(ValueKind Kind = ValueKind.Unknown, string? Text = null, int Number = 0)
    {
        internal bool Tracked => (int)Kind >= (int)ValueKind.HostTypeHandle;
        internal bool? Truth => Kind switch { ValueKind.Unknown => null, ValueKind.Null => false, ValueKind.Integer => Number != 0, _ => true };
    }
    private sealed record PayloadSnapshot(string ResourceName, byte[] Bytes, int Depth, string? VerifiedCoreHash);
    private sealed record AesState(byte[]? Key, byte[]? Iv, CipherMode Mode, PaddingMode Padding);
    private sealed record DecryptorState(byte[] Key, byte[]? Iv, CipherMode Mode, PaddingMode Padding);
    private sealed record DecompressStreamState(int SourceSnapshotId, bool IsGZip);
    private sealed record CryptoStreamState(int TargetOrSourceId, int DecryptorId, bool IsWriteMode, int StagedInputSnapshotId);

    private sealed class State
    {
        internal int Offset, NextId;
        internal readonly List<Value> Stack = [];
        internal readonly Dictionary<int, Value> Locals = [];
        internal readonly Dictionary<int, Value> Arguments = [];
        internal readonly Dictionary<int, string?> Memories = [];
        internal readonly Dictionary<int, int> MemorySnapshots = [];
        internal readonly Dictionary<int, int> StreamSnapshots = [];
        internal readonly Dictionary<int, Value[]> Arrays = [];
        internal readonly Dictionary<int, int> StaticByteLengths = [];
        internal readonly Dictionary<int, byte[]> StaticBytes = [];
        internal readonly Dictionary<int, AesState> AesStates = [];
        internal readonly Dictionary<int, DecryptorState> Decryptors = [];
        internal readonly Dictionary<int, DecompressStreamState> DecompressStreams = [];
        internal readonly Dictionary<int, CryptoStreamState> CryptoStreams = [];
        internal readonly Dictionary<int, string> WrittenTempFiles = [];
        internal readonly HashSet<int> DisposedResources = [];
        internal readonly HashSet<int> ConsumedResources = [];
        internal readonly List<int> FinallyReturns = [];
        internal bool HasTracked => Stack.Any(v => v.Tracked) || Locals.Values.Any(v => v.Tracked) || WrittenTempFiles.Count > 0;
        internal State Clone()
        {
            State result = new() { Offset = Offset, NextId = NextId };
            result.Stack.AddRange(Stack);
            foreach (var pair in Locals) result.Locals.Add(pair.Key, pair.Value);
            foreach (var pair in Arguments) result.Arguments.Add(pair.Key, pair.Value);
            foreach (var pair in Memories) result.Memories.Add(pair.Key, pair.Value);
            foreach (var pair in MemorySnapshots) result.MemorySnapshots.Add(pair.Key, pair.Value);
            foreach (var pair in StreamSnapshots) result.StreamSnapshots.Add(pair.Key, pair.Value);
            foreach (var pair in Arrays) result.Arrays.Add(pair.Key, (Value[])pair.Value.Clone());
            foreach (var pair in StaticByteLengths) result.StaticByteLengths.Add(pair.Key, pair.Value);
            foreach (var pair in StaticBytes) result.StaticBytes.Add(pair.Key, pair.Value);
            foreach (var pair in AesStates) result.AesStates.Add(pair.Key, pair.Value);
            foreach (var pair in Decryptors) result.Decryptors.Add(pair.Key, pair.Value);
            foreach (var pair in DecompressStreams) result.DecompressStreams.Add(pair.Key, pair.Value);
            foreach (var pair in CryptoStreams) result.CryptoStreams.Add(pair.Key, pair.Value);
            foreach (var pair in WrittenTempFiles) result.WrittenTempFiles.Add(pair.Key, pair.Value);
            result.DisposedResources.UnionWith(DisposedResources);
            result.ConsumedResources.UnionWith(ConsumedResources);
            result.FinallyReturns.AddRange(FinallyReturns);
            return result;
        }
        internal Value Pop()
        {
            if (Stack.Count == 0) throw new BadImageFormatException();
            Value value = Stack[^1]; Stack.RemoveAt(Stack.Count - 1); return value;
        }
    }
    private readonly record struct Instruction(int Offset, int Next, OpCode Op, int Operand);

    private sealed class Analysis(PEReader pe, MetadataReader metadata, TypeDefinitionHandle declaringType, MethodDefinitionHandle entryHandle,
        MethodBodyBlock body, RuleSet rules, CancellationToken token)
    {
        private const int MaximumStaticKeyBytes = 256;
        private const int MaximumStaticConstructorIlBytes = 2048;
        private const int MaximumKeyAuditIlBytes = 512 * 1024;
        private const int MaximumSnapshots = 64;
        private readonly Dictionary<int, Instruction> _instructions = [];
        private readonly Dictionary<string, ImmutableArray<byte>?> _rawResources = new(StringComparer.Ordinal);
        private readonly Dictionary<string, int> _rawResourceSnapshots = new(StringComparer.Ordinal);
        private readonly Dictionary<string, string?> _verifiedPayloads = new(StringComparer.Ordinal);
        private readonly Dictionary<FieldDefinitionHandle, byte[]> _staticKeys = [];
        private readonly Dictionary<FieldDefinitionHandle, MethodDefinitionHandle> _staticKeyInitializers = [];
        private readonly Dictionary<FieldDefinitionHandle, int> _staticFieldIds = [];
        private readonly Dictionary<int, byte[]> _staticByteRegistry = [];
        private readonly List<PayloadSnapshot> _snapshots = [new(string.Empty, [], 0, null)];
        private int _resourceBytes;
        private readonly Types _types = new(metadata);

        internal SteamAlertEmbeddedProof? Run(int entryToken)
        {
            DecodeMethodInto(body, _instructions);
            LoadStaticByteArrayKeys();
            return ExecuteMethod(_instructions, body, new State(), entryToken, helperDepth: 0, out _);
        }

        private SteamAlertEmbeddedProof? ExecuteMethod(
            Dictionary<int, Instruction> instructions,
            MethodBodyBlock methodBody,
            State initialState,
            int entryToken,
            int helperDepth,
            out Value? helperReturnValue)
        {
            helperReturnValue = null;
            Queue<State> pending = new();
            pending.Enqueue(initialState);
            int steps = 0, forks = 0;
            List<Value> returnedValues = [];
            while (pending.TryDequeue(out State? state))
            {
                while (instructions.TryGetValue(state.Offset, out Instruction instruction))
                {
                    if (++steps > 16384 || state.Stack.Count > 64 || state.Locals.Count > 128 || state.NextId > 256) return null;
                    if ((steps & 127) == 0) token.ThrowIfCancellationRequested();
                    short code = instruction.Op.Value;
                    state.Offset = instruction.Next;
                    if (code == OpCodes.Nop.Value) continue;
                    if (code == OpCodes.Ret.Value)
                    {
                        if (helperDepth > 0)
                        {
                            if (state.Stack.Count != 1) return null;
                            returnedValues.Add(state.Pop());
                        }
                        break;
                    }
                    if (code == OpCodes.Throw.Value || code == OpCodes.Rethrow.Value) break;
                    if (code == OpCodes.Ldnull.Value) { state.Stack.Add(new(ValueKind.Null)); continue; }
                    if (code == OpCodes.Ldstr.Value) { state.Stack.Add(new(ValueKind.Text, UserString(instruction.Operand))); continue; }
                    if (code is >= 0x15 and <= 0x1e) { state.Stack.Add(new(ValueKind.Integer, Number: code - 0x16)); continue; }
                    if (code == OpCodes.Ldc_I4.Value || code == OpCodes.Ldc_I4_S.Value)
                    { state.Stack.Add(new(ValueKind.Integer, Number: instruction.Operand)); continue; }
                    if (helperDepth > 0)
                    {
                        int? argIndex = code switch { >= 0x02 and <= 0x05 => code - 0x02, 0x0e or unchecked((short)0xfe09) => instruction.Operand, _ => null };
                        if (argIndex is int argSlot)
                        {
                            state.Stack.Add(state.Arguments.GetValueOrDefault(argSlot));
                            continue;
                        }
                    }
                    int? local = code switch { >= 0x06 and <= 0x09 => code - 0x06, 0x11 or unchecked((short)0xfe0c) => instruction.Operand, _ => null };
                    if (local is int load) { state.Stack.Add(state.Locals.GetValueOrDefault(load)); continue; }
                    // 对非追踪值类型（如 Guid 局部变量调用 ToString）允许取地址；严禁对任何受追踪载荷槽位取地址。
                    if (code == OpCodes.Ldloca_S.Value || code == OpCodes.Ldloca.Value)
                    {
                        int slot = instruction.Operand;
                        if (state.Locals.GetValueOrDefault(slot).Tracked) break;
                        state.Locals[slot] = default;
                        state.Stack.Add(default);
                        continue;
                    }
                    local = code switch { >= 0x0a and <= 0x0d => code - 0x0a, 0x13 or unchecked((short)0xfe0e) => instruction.Operand, _ => null };
                    if (local is int store)
                    {
                        Value stored = state.Pop();
                        state.Locals[store] = stored;
                        if (stored is { Kind: ValueKind.Integer, Number: 0 } && _staticKeys.Count > 0 &&
                            TryMatchInPlaceXorLoop(instructions, methodBody, state, store, out int bufSlot, out FieldDefinitionHandle keyField, out int afterLoop, out int? tempSlot))
                        {
                            if (!ApplyInPlaceXorLoop(state, bufSlot, store, keyField, afterLoop, tempSlot)) break;
                        }
                        continue;
                    }
                    if (code == OpCodes.Dup.Value) { Value value = state.Pop(); state.Stack.Add(value); state.Stack.Add(value); continue; }
                    if (code == OpCodes.Pop.Value) { state.Pop(); continue; }
                    if (code == OpCodes.Ldlen.Value)
                    {
                        Value arr = state.Pop();
                        if (arr.Kind is ValueKind.RawBytes or ValueKind.Bytes && arr.Number > 0 && arr.Number < _snapshots.Count)
                        {
                            state.Stack.Add(new(ValueKind.Integer, Number: _snapshots[arr.Number].Bytes.Length));
                            continue;
                        }
                        if (arr.Kind == ValueKind.StaticBytes && TryResolveStaticBytes(state, arr.Number, out byte[]? sb))
                        {
                            state.Stack.Add(new(ValueKind.Integer, Number: sb.Length));
                            continue;
                        }
                        if (state.HasTracked) break;
                        state.Stack.Add(default);
                        continue;
                    }
                    if (code == OpCodes.Conv_I4.Value)
                    {
                        Value top = state.Pop();
                        state.Stack.Add(top.Kind == ValueKind.Integer ? top : default);
                        continue;
                    }
                    if (code == OpCodes.Ldsfld.Value)
                    {
                        EntityHandle fh = MetadataTokens.EntityHandle(instruction.Operand);
                        if (fh.Kind == HandleKind.FieldDefinition &&
                            _staticKeys.TryGetValue((FieldDefinitionHandle)fh, out byte[]? keyBytes))
                        {
                            if (!_staticFieldIds.TryGetValue((FieldDefinitionHandle)fh, out int staticId))
                            {
                                staticId = -(_staticFieldIds.Count + 1);
                                _staticFieldIds[(FieldDefinitionHandle)fh] = staticId;
                                _staticByteRegistry[staticId] = keyBytes;
                            }
                            state.Stack.Add(new(ValueKind.StaticBytes, Number: staticId));
                            continue;
                        }
                        if (state.HasTracked) break;
                        state.Stack.Add(default);
                        continue;
                    }
                    if (code == OpCodes.Ldtoken.Value)
                    {
                        EntityHandle handle = MetadataTokens.EntityHandle(instruction.Operand);
                        if (handle.Kind == HandleKind.TypeDefinition)
                        {
                            state.Stack.Add(new(ValueKind.HostTypeHandle));
                        }
                        else if (handle.Kind == HandleKind.FieldDefinition &&
                            metadata.GetFieldDefinition((FieldDefinitionHandle)handle).GetRelativeVirtualAddress() > 0)
                        {
                            state.Stack.Add(new(ValueKind.FieldRva, Number: instruction.Operand));
                        }
                        else
                        {
                            state.Stack.Add(default);
                        }
                        continue;
                    }
                    if (code == OpCodes.Br.Value || code == OpCodes.Br_S.Value)
                    { if (!Branch(instructions, methodBody, state, instruction, instruction.Next + instruction.Operand)) break; continue; }
                    if (code == OpCodes.Brtrue.Value || code == OpCodes.Brtrue_S.Value || code == OpCodes.Brfalse.Value || code == OpCodes.Brfalse_S.Value)
                    {
                        bool whenTrue = code == OpCodes.Brtrue.Value || code == OpCodes.Brtrue_S.Value;
                        bool? truth = state.Pop().Truth;
                        if (truth is null)
                        {
                            if (++forks > 256) return null;
                            State taken = state.Clone();
                            if (Branch(instructions, methodBody, taken, instruction, instruction.Next + instruction.Operand)) pending.Enqueue(taken);
                        }
                        else if (truth == whenTrue && !Branch(instructions, methodBody, state, instruction, instruction.Next + instruction.Operand)) break;
                        continue;
                    }
                    if (code == OpCodes.Leave.Value || code == OpCodes.Leave_S.Value)
                    {
                        int target = instruction.Next + instruction.Operand;
                        if (!instructions.ContainsKey(target) || state.FinallyReturns.Count != 0) break;
                        var handlers = methodBody.ExceptionRegions.Where(r => r.Kind == ExceptionRegionKind.Finally &&
                            In(instruction.Offset, r.TryOffset, r.TryLength) && !In(target, r.TryOffset, r.TryLength)).OrderBy(r => r.TryLength).ToArray();
                        state.Stack.Clear();
                        if (handlers.Length == 0) state.Offset = target;
                        else
                        {
                            state.FinallyReturns.Add(target);
                            for (int index = handlers.Length - 1; index > 0; index--) state.FinallyReturns.Add(handlers[index].HandlerOffset);
                            state.Offset = handlers[0].HandlerOffset;
                        }
                        continue;
                    }
                    if (code == OpCodes.Endfinally.Value)
                    {
                        if (state.FinallyReturns.Count == 0) break;
                        state.Stack.Clear(); state.Offset = state.FinallyReturns[^1]; state.FinallyReturns.RemoveAt(state.FinallyReturns.Count - 1); continue;
                    }
                    if (code == OpCodes.Newarr.Value)
                    {
                        Value length = state.Pop();
                        string elemType = _types.Name(MetadataTokens.EntityHandle(instruction.Operand));
                        if (elemType == "System.Object" && length is { Kind: ValueKind.Integer, Number: 1 })
                        {
                            int id = ++state.NextId;
                            state.Arrays.Add(id, [new(ValueKind.Null)]);
                            state.Stack.Add(new(ValueKind.Arguments, Number: id));
                            continue;
                        }
                        if (elemType == "System.Byte" && length is { Kind: ValueKind.Integer, Number: >= 1 and <= MaximumStaticKeyBytes })
                        {
                            int id = ++state.NextId;
                            state.StaticByteLengths[id] = length.Number;
                            state.Stack.Add(new(ValueKind.StaticBytes, Number: id));
                            continue;
                        }
                        break;
                    }
                    if (code == OpCodes.Stelem_Ref.Value)
                    {
                        Value value = state.Pop(), index = state.Pop(), array = state.Pop();
                        if (array.Kind != ValueKind.Arguments || index is not { Kind: ValueKind.Integer, Number: 0 } || value.Kind is not (ValueKind.Text or ValueKind.Null)) break;
                        state.Arrays[array.Number][0] = value; continue;
                    }
                    if (code == OpCodes.Call.Value || code == OpCodes.Callvirt.Value || code == OpCodes.Newobj.Value)
                    {
                        if (!Call(state, instruction, helperDepth, out string? invoked)) break;
                        if (helperDepth == 0 && invoked is not null && _verifiedPayloads.TryGetValue(invoked, out string? verifiedHash) && verifiedHash is not null)
                            return new(RuleId, invoked, verifiedHash, entryToken);
                        continue;
                    }
                    // 未知修改无法保持载荷证明；仅在尚未产生任何受追踪载荷前允许普通固定栈初始化指令。
                    if (state.HasTracked || instruction.Op.FlowControl is FlowControl.Branch or FlowControl.Cond_Branch ||
                        !FixedStack(state, instruction.Op)) break;
                }
            }

            if (helperDepth > 0 && returnedValues.Count > 0 &&
                returnedValues.All(v => v.Kind is ValueKind.Bytes or ValueKind.RawBytes && v.Number == returnedValues[0].Number))
            {
                helperReturnValue = returnedValues[0];
            }

            return null;
        }

        private bool TryResolveStaticBytes(State state, int staticId, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out byte[]? bytes)
        {
            if (staticId < 0)
            {
                return _staticByteRegistry.TryGetValue(staticId, out bytes);
            }

            return state.StaticBytes.TryGetValue(staticId, out bytes);
        }

        private int AddSnapshot(string resourceName, byte[] bytes, int depth, string? verifiedHash)
        {
            if (_snapshots.Count >= MaximumSnapshots)
            {
                return 0;
            }

            _snapshots.Add(new(resourceName, bytes, depth, verifiedHash));
            return _snapshots.Count - 1;
        }

        private bool TryGetSourceSnapshotId(State state, Value streamValue, out int snapshotId)
        {
            snapshotId = 0;
            if (streamValue.Kind == ValueKind.Resource)
            {
                if (state.DisposedResources.Contains(streamValue.Number) ||
                    state.ConsumedResources.Contains(streamValue.Number))
                {
                    return false;
                }

                return state.StreamSnapshots.TryGetValue(streamValue.Number, out snapshotId) && snapshotId > 0;
            }

            if (streamValue.Kind == ValueKind.Memory)
            {
                return state.MemorySnapshots.TryGetValue(streamValue.Number, out snapshotId) && snapshotId > 0;
            }

            return false;
        }

        private bool Call(State state, Instruction instruction, int helperDepth, out string? invoked)
        {
            invoked = null;
            EntityHandle handle = MetadataTokens.EntityHandle(instruction.Operand);
            if (handle.Kind == HandleKind.MethodSpecification) return false;
            MethodSignature<string> signature;
            string owner = "", name = "";
            bool sameDeclaringStaticHelper = false;
            MethodDefinitionHandle helperHandle = default;
            if (handle.Kind == HandleKind.MemberReference)
            {
                MemberReference member = metadata.GetMemberReference((MemberReferenceHandle)handle);
                signature = member.DecodeMethodSignature(_types, (object?)null);
                owner = _types.Name(member.Parent); name = metadata.GetString(member.Name);
            }
            else if (handle.Kind == HandleKind.MethodDefinition)
            {
                helperHandle = (MethodDefinitionHandle)handle;
                MethodDefinition targetMethod = metadata.GetMethodDefinition(helperHandle);
                signature = targetMethod.DecodeSignature(_types, (object?)null);
                sameDeclaringStaticHelper = targetMethod.GetDeclaringType() == declaringType &&
                    targetMethod.Attributes.HasFlag(MethodAttributes.Static) &&
                    !signature.Header.IsInstance && !signature.Header.IsGeneric;
            }
            else return false;
            if (signature.ParameterTypes.Length > 32 || signature.Header.IsGeneric || signature.Header.CallingConvention == SignatureCallingConvention.VarArgs) return false;
            Value[] args = new Value[signature.ParameterTypes.Length];
            for (int index = args.Length - 1; index >= 0; index--) args[index] = state.Pop();
            bool constructor = instruction.Op.Value == OpCodes.Newobj.Value;
            Value receiver = signature.Header.IsInstance && !constructor ? state.Pop() : default;
            bool Api(string type, string method, bool instance, string result, params string[] parameters) => owner == type && name == method &&
                signature.Header.IsInstance == instance && signature.ReturnType == result && signature.ParameterTypes.SequenceEqual(parameters);
            Value value = default;
            bool recognized = true;
            if (Api("System.Reflection.Assembly", "GetExecutingAssembly", false, "System.Reflection.Assembly")) value = new(ValueKind.OwnAssembly);
            else if (Api("System.Type", "GetTypeFromHandle", false, "System.Type", "System.RuntimeTypeHandle") && args[0].Kind == ValueKind.HostTypeHandle) value = new(ValueKind.HostType);
            else if (Api("System.Type", "get_Assembly", true, "System.Reflection.Assembly") && receiver.Kind == ValueKind.HostType) value = new(ValueKind.OwnAssembly);
            else if (Api("System.Reflection.Assembly", "GetManifestResourceStream", true, "System.IO.Stream", "System.String") &&
                receiver.Kind == ValueKind.OwnAssembly && args[0] is { Kind: ValueKind.Text, Text: { } resource } && ReadRawResource(resource) is not null &&
                _rawResourceSnapshots.TryGetValue(resource, out int rawSnapId) && rawSnapId > 0)
            {
                int streamId = ++state.NextId;
                state.StreamSnapshots[streamId] = rawSnapId;
                value = new(ValueKind.Resource, resource, streamId);
            }
            else if (IsInitializeArrayCall(instruction.Operand) &&
                args[0] is { Kind: ValueKind.StaticBytes, Number: int staticArrId } &&
                args[1] is { Kind: ValueKind.FieldRva, Number: int fieldToken } &&
                state.StaticByteLengths.TryGetValue(staticArrId, out int arrLen))
            {
                EntityHandle dataHandle = MetadataTokens.EntityHandle(fieldToken);
                if (dataHandle.Kind == HandleKind.FieldDefinition)
                {
                    int rva = metadata.GetFieldDefinition((FieldDefinitionHandle)dataHandle).GetRelativeVirtualAddress();
                    if (rva > 0)
                    {
                        PEMemoryBlock section = pe.GetSectionData(rva);
                        if (section.Length >= arrLen) state.StaticBytes[staticArrId] = section.GetContent(0, arrLen).ToArray();
                        else recognized = false;
                    }
                    else recognized = false;
                }
                else recognized = false;
            }
            else if (constructor && Api("System.IO.MemoryStream", ".ctor", true, "System.Void"))
            {
                int id = ++state.NextId;
                state.Memories.Add(id, null);
                state.MemorySnapshots[id] = 0;
                value = new(ValueKind.Memory, Number: id);
            }
            else if (constructor && Api("System.IO.MemoryStream", ".ctor", true, "System.Void", "System.Byte[]") &&
                args[0].Kind is ValueKind.RawBytes or ValueKind.Bytes && args[0].Number > 0 && args[0].Number < _snapshots.Count)
            {
                int id = ++state.NextId;
                state.Memories.Add(id, args[0].Text);
                state.MemorySnapshots[id] = args[0].Number;
                value = new(ValueKind.Memory, args[0].Text, id);
            }
            else if (constructor &&
                ((Api("System.IO.Compression.GZipStream", ".ctor", true, "System.Void", "System.IO.Stream", "System.IO.Compression.CompressionMode") ||
                  Api("System.IO.Compression.GZipStream", ".ctor", true, "System.Void", "System.IO.Stream", "System.IO.Compression.CompressionMode", "System.Boolean")) ||
                 (Api("System.IO.Compression.DeflateStream", ".ctor", true, "System.Void", "System.IO.Stream", "System.IO.Compression.CompressionMode") ||
                  Api("System.IO.Compression.DeflateStream", ".ctor", true, "System.Void", "System.IO.Stream", "System.IO.Compression.CompressionMode", "System.Boolean"))) &&
                args[1] is { Kind: ValueKind.Integer, Number: 0 } &&
                TryGetSourceSnapshotId(state, args[0], out int decompSourceSnapId))
            {
                if (args[0].Kind == ValueKind.Resource) state.ConsumedResources.Add(args[0].Number);
                int id = ++state.NextId;
                bool isGZip = owner == "System.IO.Compression.GZipStream";
                state.DecompressStreams[id] = new(decompSourceSnapId, isGZip);
                value = new(ValueKind.DecompressStream, args[0].Text, id);
            }
            else if ((Api("System.Security.Cryptography.Aes", "Create", false, "System.Security.Cryptography.Aes") ||
                      (constructor && (Api("System.Security.Cryptography.AesCryptoServiceProvider", ".ctor", true, "System.Void") ||
                                       Api("System.Security.Cryptography.AesManaged", ".ctor", true, "System.Void")))))
            {
                int id = ++state.NextId;
                state.AesStates[id] = new(null, null, CipherMode.CBC, PaddingMode.PKCS7);
                value = new(ValueKind.AesAlgorithm, Number: id);
            }
            else if ((Api("System.Security.Cryptography.SymmetricAlgorithm", "set_Key", true, "System.Void", "System.Byte[]") ||
                      Api("System.Security.Cryptography.Aes", "set_Key", true, "System.Void", "System.Byte[]")) &&
                receiver.Kind == ValueKind.AesAlgorithm && state.AesStates.TryGetValue(receiver.Number, out AesState? aesForKey) &&
                args[0].Kind == ValueKind.StaticBytes && TryResolveStaticBytes(state, args[0].Number, out byte[]? keyBytes) &&
                keyBytes.Length is 16 or 24 or 32)
            {
                state.AesStates[receiver.Number] = aesForKey with { Key = keyBytes };
            }
            else if ((Api("System.Security.Cryptography.SymmetricAlgorithm", "set_IV", true, "System.Void", "System.Byte[]") ||
                      Api("System.Security.Cryptography.Aes", "set_IV", true, "System.Void", "System.Byte[]")) &&
                receiver.Kind == ValueKind.AesAlgorithm && state.AesStates.TryGetValue(receiver.Number, out AesState? aesForIv) &&
                args[0].Kind == ValueKind.StaticBytes && TryResolveStaticBytes(state, args[0].Number, out byte[]? ivBytes) &&
                ivBytes.Length == 16)
            {
                state.AesStates[receiver.Number] = aesForIv with { Iv = ivBytes };
            }
            else if ((Api("System.Security.Cryptography.SymmetricAlgorithm", "set_Mode", true, "System.Void", "System.Security.Cryptography.CipherMode") ||
                      Api("System.Security.Cryptography.Aes", "set_Mode", true, "System.Void", "System.Security.Cryptography.CipherMode")) &&
                receiver.Kind == ValueKind.AesAlgorithm && state.AesStates.TryGetValue(receiver.Number, out AesState? aesForMode) &&
                args[0] is { Kind: ValueKind.Integer, Number: 1 or 2 })
            {
                state.AesStates[receiver.Number] = aesForMode with { Mode = (CipherMode)args[0].Number };
            }
            else if ((Api("System.Security.Cryptography.SymmetricAlgorithm", "set_Padding", true, "System.Void", "System.Security.Cryptography.PaddingMode") ||
                      Api("System.Security.Cryptography.Aes", "set_Padding", true, "System.Void", "System.Security.Cryptography.PaddingMode")) &&
                receiver.Kind == ValueKind.AesAlgorithm && state.AesStates.TryGetValue(receiver.Number, out AesState? aesForPadding) &&
                args[0] is { Kind: ValueKind.Integer, Number: 2 })
            {
                state.AesStates[receiver.Number] = aesForPadding with { Padding = (PaddingMode)args[0].Number };
            }
            else if ((Api("System.Security.Cryptography.SymmetricAlgorithm", "CreateDecryptor", true, "System.Security.Cryptography.ICryptoTransform") ||
                      Api("System.Security.Cryptography.Aes", "CreateDecryptor", true, "System.Security.Cryptography.ICryptoTransform")) &&
                receiver.Kind == ValueKind.AesAlgorithm && state.AesStates.TryGetValue(receiver.Number, out AesState? aesCfg) &&
                aesCfg.Key is { Length: 16 or 24 or 32 } &&
                (aesCfg.Mode != CipherMode.CBC || aesCfg.Iv is { Length: 16 }) &&
                aesCfg.Padding == PaddingMode.PKCS7)
            {
                int id = ++state.NextId;
                state.Decryptors[id] = new(aesCfg.Key, aesCfg.Iv, aesCfg.Mode, aesCfg.Padding);
                value = new(ValueKind.Decryptor, Number: id);
            }
            else if ((Api("System.Security.Cryptography.SymmetricAlgorithm", "CreateDecryptor", true, "System.Security.Cryptography.ICryptoTransform", "System.Byte[]", "System.Byte[]") ||
                      Api("System.Security.Cryptography.Aes", "CreateDecryptor", true, "System.Security.Cryptography.ICryptoTransform", "System.Byte[]", "System.Byte[]")) &&
                receiver.Kind == ValueKind.AesAlgorithm && state.AesStates.TryGetValue(receiver.Number, out AesState? aesCfg2) &&
                args[0].Kind == ValueKind.StaticBytes && TryResolveStaticBytes(state, args[0].Number, out byte[]? explicitKey) &&
                explicitKey.Length is 16 or 24 or 32 && aesCfg2.Padding == PaddingMode.PKCS7)
            {
                byte[]? explicitIv = null;
                if (aesCfg2.Mode == CipherMode.CBC)
                {
                    if (args[1].Kind != ValueKind.StaticBytes || !TryResolveStaticBytes(state, args[1].Number, out explicitIv) || explicitIv.Length != 16)
                    {
                        recognized = false;
                    }
                }
                else if (args[1].Kind == ValueKind.StaticBytes && TryResolveStaticBytes(state, args[1].Number, out byte[]? unusedIv))
                {
                    explicitIv = unusedIv;
                }
                else if (args[1].Kind != ValueKind.Null)
                {
                    recognized = false;
                }

                if (recognized)
                {
                    int id = ++state.NextId;
                    state.Decryptors[id] = new(explicitKey, explicitIv, aesCfg2.Mode, aesCfg2.Padding);
                    value = new(ValueKind.Decryptor, Number: id);
                }
            }
            else if (Api("System.Security.Cryptography.Aes", "DecryptCbc", true, "System.Byte[]", "System.Byte[]", "System.Byte[]", "System.Security.Cryptography.PaddingMode") &&
                receiver.Kind == ValueKind.AesAlgorithm && state.AesStates.TryGetValue(receiver.Number, out AesState? cbcAes) &&
                cbcAes.Key is { Length: 16 or 24 or 32 } &&
                args[0].Kind is ValueKind.RawBytes or ValueKind.Bytes && args[0].Number > 0 && args[0].Number < _snapshots.Count &&
                args[1].Kind == ValueKind.StaticBytes && TryResolveStaticBytes(state, args[1].Number, out byte[]? cbcIv) && cbcIv.Length == 16 &&
                args[2] is { Kind: ValueKind.Integer, Number: 2 })
            {
                if (!TryDecryptSnapshot(args[0].Number, cbcAes.Key, cbcIv, CipherMode.CBC, PaddingMode.PKCS7, out value)) recognized = false;
            }
            else if (Api("System.Security.Cryptography.Aes", "DecryptEcb", true, "System.Byte[]", "System.Byte[]", "System.Security.Cryptography.PaddingMode") &&
                receiver.Kind == ValueKind.AesAlgorithm && state.AesStates.TryGetValue(receiver.Number, out AesState? ecbAes) &&
                ecbAes.Key is { Length: 16 or 24 or 32 } &&
                args[0].Kind is ValueKind.RawBytes or ValueKind.Bytes && args[0].Number > 0 && args[0].Number < _snapshots.Count &&
                args[1] is { Kind: ValueKind.Integer, Number: 2 })
            {
                if (!TryDecryptSnapshot(args[0].Number, ecbAes.Key, ReadOnlySpan<byte>.Empty, CipherMode.ECB, PaddingMode.PKCS7, out value)) recognized = false;
            }
            else if (Api("System.Security.Cryptography.ICryptoTransform", "TransformFinalBlock", true, "System.Byte[]", "System.Byte[]", "System.Int32", "System.Int32") &&
                receiver.Kind == ValueKind.Decryptor && state.Decryptors.TryGetValue(receiver.Number, out DecryptorState? tfDecryptor) &&
                args[0].Kind is ValueKind.RawBytes or ValueKind.Bytes && args[0].Number > 0 && args[0].Number < _snapshots.Count &&
                args[1] is { Kind: ValueKind.Integer, Number: 0 } &&
                args[2].Kind == ValueKind.Integer && args[2].Number == _snapshots[args[0].Number].Bytes.Length)
            {
                if (!TryDecryptSnapshot(args[0].Number, tfDecryptor.Key, tfDecryptor.Iv ?? ReadOnlySpan<byte>.Empty, tfDecryptor.Mode, tfDecryptor.Padding, out value))
                {
                    recognized = false;
                }
            }
            else if (constructor &&
                (Api("System.Security.Cryptography.CryptoStream", ".ctor", true, "System.Void", "System.IO.Stream", "System.Security.Cryptography.ICryptoTransform", "System.Security.Cryptography.CryptoStreamMode") ||
                 Api("System.Security.Cryptography.CryptoStream", ".ctor", true, "System.Void", "System.IO.Stream", "System.Security.Cryptography.ICryptoTransform", "System.Security.Cryptography.CryptoStreamMode", "System.Boolean")) &&
                args[1].Kind == ValueKind.Decryptor && state.Decryptors.ContainsKey(args[1].Number))
            {
                if (args[2] is { Kind: ValueKind.Integer, Number: 0 } && TryGetSourceSnapshotId(state, args[0], out int cryptoSourceSnapId))
                {
                    if (args[0].Kind == ValueKind.Resource) state.ConsumedResources.Add(args[0].Number);
                    int id = ++state.NextId;
                    state.CryptoStreams[id] = new(cryptoSourceSnapId, args[1].Number, IsWriteMode: false, StagedInputSnapshotId: 0);
                    value = new(ValueKind.CryptoStream, args[0].Text, id);
                }
                else if (args[2] is { Kind: ValueKind.Integer, Number: 1 } && args[0].Kind == ValueKind.Memory &&
                         state.Memories.TryGetValue(args[0].Number, out string? existingName) && existingName is null)
                {
                    int id = ++state.NextId;
                    state.CryptoStreams[id] = new(args[0].Number, args[1].Number, IsWriteMode: true, StagedInputSnapshotId: 0);
                    value = new(ValueKind.CryptoStream, Number: id);
                }
                else recognized = false;
            }
            else if ((Api("System.Security.Cryptography.CryptoStream", "Write", true, "System.Void", "System.Byte[]", "System.Int32", "System.Int32") ||
                      Api("System.IO.Stream", "Write", true, "System.Void", "System.Byte[]", "System.Int32", "System.Int32")) &&
                receiver.Kind == ValueKind.CryptoStream && state.CryptoStreams.TryGetValue(receiver.Number, out CryptoStreamState? writeCs) &&
                writeCs.IsWriteMode && !state.ConsumedResources.Contains(receiver.Number) &&
                args[0].Kind is ValueKind.RawBytes or ValueKind.Bytes && args[0].Number > 0 && args[0].Number < _snapshots.Count &&
                args[1] is { Kind: ValueKind.Integer, Number: 0 } &&
                args[2].Kind == ValueKind.Integer && args[2].Number == _snapshots[args[0].Number].Bytes.Length)
            {
                state.CryptoStreams[receiver.Number] = writeCs with { StagedInputSnapshotId = args[0].Number };
            }
            else if (Api("System.Security.Cryptography.CryptoStream", "FlushFinalBlock", true, "System.Void") &&
                receiver.Kind == ValueKind.CryptoStream && state.CryptoStreams.TryGetValue(receiver.Number, out CryptoStreamState? flushCs) &&
                flushCs.IsWriteMode && !state.ConsumedResources.Contains(receiver.Number))
            {
                if (!TryFinalizeCryptoWriteStream(state, receiver.Number, flushCs)) recognized = false;
            }
            else if (Api("System.IO.Stream", "CopyTo", true, "System.Void", "System.IO.Stream") &&
                !state.DisposedResources.Contains(receiver.Number) && !state.ConsumedResources.Contains(receiver.Number))
            {
                if (args[0].Kind == ValueKind.Memory && state.Memories[args[0].Number] is null)
                {
                    if (receiver is { Kind: ValueKind.Resource, Text: { } copied } &&
                        state.StreamSnapshots.TryGetValue(receiver.Number, out int srcSnapId) && srcSnapId > 0)
                    {
                        state.Memories[args[0].Number] = copied;
                        state.MemorySnapshots[args[0].Number] = srcSnapId;
                        state.ConsumedResources.Add(receiver.Number);
                    }
                    else if (receiver.Kind == ValueKind.DecompressStream &&
                        state.DecompressStreams.TryGetValue(receiver.Number, out DecompressStreamState? decomp) &&
                        decomp.SourceSnapshotId > 0 && decomp.SourceSnapshotId < _snapshots.Count)
                    {
                        PayloadSnapshot src = _snapshots[decomp.SourceSnapshotId];
                        byte[]? output = null;
                        bool ok = src.Depth < BoundedPayloadUnpacker.MaximumNestingDepth &&
                            (decomp.IsGZip
                                ? BoundedPayloadUnpacker.TryDecompressGZip(src.Bytes, out output, MaximumResourceBytes, token)
                                : BoundedPayloadUnpacker.TryDecompressDeflate(src.Bytes, out output, MaximumResourceBytes, token));
                        if (!ok || output is null) recognized = false;
                        else
                        {
                            string? verified = VerifyCoreBytes(output);
                            int snapId = AddSnapshot(src.ResourceName, output, src.Depth + 1, verified);
                            if (snapId <= 0) recognized = false;
                            else
                            {
                                if (verified is not null) _verifiedPayloads[src.ResourceName] = verified;
                                state.Memories[args[0].Number] = src.ResourceName;
                                state.MemorySnapshots[args[0].Number] = snapId;
                                state.ConsumedResources.Add(receiver.Number);
                            }
                        }
                    }
                    else if (receiver.Kind == ValueKind.CryptoStream &&
                        state.CryptoStreams.TryGetValue(receiver.Number, out CryptoStreamState? readCs) &&
                        !readCs.IsWriteMode && state.Decryptors.TryGetValue(readCs.DecryptorId, out DecryptorState? dec) &&
                        TryDecryptSnapshot(readCs.TargetOrSourceId, dec.Key, dec.Iv ?? ReadOnlySpan<byte>.Empty, dec.Mode, dec.Padding, out Value decryptedVal))
                    {
                        state.Memories[args[0].Number] = decryptedVal.Text;
                        state.MemorySnapshots[args[0].Number] = decryptedVal.Number;
                        state.ConsumedResources.Add(receiver.Number);
                    }
                    else recognized = false;
                }
                else if (args[0].Kind == ValueKind.CryptoStream &&
                         state.CryptoStreams.TryGetValue(args[0].Number, out CryptoStreamState? dstWriteCs) &&
                         dstWriteCs.IsWriteMode && !state.ConsumedResources.Contains(args[0].Number) &&
                         TryGetSourceSnapshotId(state, receiver, out int srcSnapForCs))
                {
                    state.ConsumedResources.Add(receiver.Number);
                    CryptoStreamState staged = dstWriteCs with { StagedInputSnapshotId = srcSnapForCs };
                    state.CryptoStreams[args[0].Number] = staged;
                    // 支持 CopyTo(CryptoStream) 后直接 FlushFinalBlock/Dispose 或直接读取关联 MemoryStream
                    if (!TryFinalizeCryptoWriteStream(state, args[0].Number, staged))
                        recognized = false;
                }
                else recognized = false;
            }
            else if (Api("System.IO.MemoryStream", "ToArray", true, "System.Byte[]") && receiver.Kind == ValueKind.Memory && state.Memories[receiver.Number] is { } bytesName)
            {
                int snapId = state.MemorySnapshots.GetValueOrDefault(receiver.Number);
                if (snapId > 0 && snapId < _snapshots.Count)
                {
                    PayloadSnapshot snap = _snapshots[snapId];
                    if (snap.VerifiedCoreHash is not null) _verifiedPayloads[bytesName] = snap.VerifiedCoreHash;
                    value = snap.VerifiedCoreHash is not null
                        ? new(ValueKind.Bytes, bytesName, snapId)
                        : new(ValueKind.RawBytes, bytesName, snapId);
                }
                else
                {
                    value = _verifiedPayloads.TryGetValue(bytesName, out string? verified) && verified is not null
                        ? new(ValueKind.Bytes, bytesName)
                        : new(ValueKind.RawBytes, bytesName);
                }
            }
            else if (Api("System.Reflection.Assembly", "Load", false, "System.Reflection.Assembly", "System.Byte[]") && args[0].Kind == ValueKind.Bytes)
                value = new(ValueKind.LoadedAssembly, args[0].Text);
            else if (Api("System.Reflection.Assembly", "LoadFrom", false, "System.Reflection.Assembly", "System.String") &&
                args[0].Kind == ValueKind.TempPath && state.WrittenTempFiles.TryGetValue(args[0].Number, out string? writtenResource))
                value = new(ValueKind.LoadedAssembly, writtenResource);
            else if (Api("System.IO.File", "WriteAllBytes", false, "System.Void", "System.String", "System.Byte[]"))
            {
                if (args[0].Kind == ValueKind.TempPath && args[1] is { Kind: ValueKind.Bytes, Text: { } payloadResource })
                    state.WrittenTempFiles[args[0].Number] = payloadResource;
                else
                {
                    if (args[0].Kind == ValueKind.TempPath) state.WrittenTempFiles.Remove(args[0].Number);
                    recognized = false;
                }
            }
            else if (Api("System.IO.File", "Delete", false, "System.Void", "System.String") && !args[0].Tracked)
            {
                if (args[0].Kind == ValueKind.TempPath) state.WrittenTempFiles.Remove(args[0].Number);
            }
            else if (Api("System.IO.File", "SetAttributes", false, "System.Void", "System.String", "System.IO.FileAttributes") &&
                !args[0].Tracked && !args[1].Tracked)
            { }
            else if (Api("System.IO.Path", "GetTempPath", false, "System.String") ||
                Api("System.IO.Directory", "Exists", false, "System.Boolean", "System.String") && !args[0].Tracked ||
                Api("System.Guid", "NewGuid", false, "System.Guid") ||
                Api("System.Guid", "ToString", true, "System.String", "System.String") && !receiver.Tracked && !args[0].Tracked ||
                Api("System.String", "Substring", true, "System.String", "System.Int32", "System.Int32") && !receiver.Tracked && !args[0].Tracked && !args[1].Tracked ||
                owner == "System.String" && name == "Concat" && !signature.Header.IsInstance && signature.ReturnType == "System.String" &&
                    signature.ParameterTypes.Length is >= 2 and <= 4 && signature.ParameterTypes.All(p => p == "System.String") && args.All(a => !a.Tracked))
            { }
            else if (owner == "System.IO.Path" && name == "Combine" && !signature.Header.IsInstance && signature.ReturnType == "System.String" &&
                signature.ParameterTypes.Length is >= 2 and <= 4 && signature.ParameterTypes.All(p => p == "System.String") && args.All(a => !a.Tracked))
            { value = new(ValueKind.TempPath, Number: ++state.NextId); }
            else if (Api("System.Reflection.Assembly", "GetType", true, "System.Type", "System.String") && receiver.Kind == ValueKind.LoadedAssembly &&
                args[0] is { Kind: ValueKind.Text, Text: "SteamAlertCore.Core" }) value = new(ValueKind.CoreType, receiver.Text);
            else if (Api("System.Type", "GetMethod", true, "System.Reflection.MethodInfo", "System.String") && receiver.Kind == ValueKind.CoreType &&
                args[0] is { Kind: ValueKind.Text, Text: "Run" }) value = new(ValueKind.RunMethod, receiver.Text);
            else if ((Api("System.Reflection.MethodBase", "Invoke", true, "System.Object", "System.Object", "System.Object[]") ||
                Api("System.Reflection.MethodInfo", "Invoke", true, "System.Object", "System.Object", "System.Object[]")) && receiver.Kind == ValueKind.RunMethod &&
                args[0].Kind == ValueKind.Null && args[1].Kind == ValueKind.Arguments && state.Arrays[args[1].Number][0].Kind is ValueKind.Text or ValueKind.Null)
                invoked = receiver.Text;
            else if (Api("System.Type", "op_Equality", false, "System.Boolean", "System.Type", "System.Type"))
                value = args[0].Kind == ValueKind.CoreType && args[1].Kind == ValueKind.Null || args[1].Kind == ValueKind.CoreType && args[0].Kind == ValueKind.Null
                    ? new(ValueKind.Integer, Number: 0) : default;
            else if (Api("System.IDisposable", "Dispose", true, "System.Void") || Api("System.IO.Stream", "Dispose", true, "System.Void") ||
                Api("System.IO.MemoryStream", "Dispose", true, "System.Void") ||
                Api("System.IO.Compression.GZipStream", "Dispose", true, "System.Void") ||
                Api("System.IO.Compression.DeflateStream", "Dispose", true, "System.Void") ||
                Api("System.Security.Cryptography.CryptoStream", "Dispose", true, "System.Void") ||
                Api("System.Security.Cryptography.SymmetricAlgorithm", "Dispose", true, "System.Void") ||
                Api("System.Security.Cryptography.Aes", "Dispose", true, "System.Void"))
            {
                if (receiver.Kind == ValueKind.Resource) state.DisposedResources.Add(receiver.Number);
                else if (receiver.Kind == ValueKind.DecompressStream) state.DisposedResources.Add(receiver.Number);
                else if (receiver.Kind == ValueKind.CryptoStream)
                {
                    if (state.CryptoStreams.TryGetValue(receiver.Number, out CryptoStreamState? dispCs) &&
                        dispCs.IsWriteMode && dispCs.StagedInputSnapshotId > 0 && !state.ConsumedResources.Contains(receiver.Number))
                    {
                        if (!TryFinalizeCryptoWriteStream(state, receiver.Number, dispCs)) recognized = false;
                    }
                    state.DisposedResources.Add(receiver.Number);
                }
                else if (receiver.Kind is not (ValueKind.Memory or ValueKind.AesAlgorithm or ValueKind.Decryptor)) recognized = false;
            }
            else if (sameDeclaringStaticHelper && args.All(v => !v.Tracked))
            {
                // 同类静态辅助方法（如 Home/Log/StartPayloadReaper）不得接收任何受追踪载荷；若接收临时文件路径则保守失效该路径的后续 LoadFrom 绑定。
                foreach (Value arg in args)
                    if (arg.Kind == ValueKind.TempPath) state.WrittenTempFiles.Remove(arg.Number);
            }
            else if (sameDeclaringStaticHelper && signature.ReturnType == "System.Byte[]" &&
                     helperDepth < BoundedPayloadUnpacker.MaximumNestingDepth && !helperHandle.IsNil &&
                     TryEvaluateByteArrayHelper(helperHandle, args, helperDepth + 1, out Value helperResult))
            {
                value = helperResult;
            }
            else recognized = false;
            if (!recognized && (state.HasTracked || receiver.Tracked || args.Any(v => v.Tracked))) return false;
            if (constructor || signature.ReturnType != "System.Void") state.Stack.Add(value);
            return true;
        }

        private bool TryDecryptSnapshot(
            int sourceSnapshotId,
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> iv,
            CipherMode mode,
            PaddingMode padding,
            out Value decryptedValue)
        {
            decryptedValue = default;
            if (sourceSnapshotId <= 0 || sourceSnapshotId >= _snapshots.Count) return false;
            PayloadSnapshot src = _snapshots[sourceSnapshotId];
            if (src.Depth >= BoundedPayloadUnpacker.MaximumNestingDepth) return false;
            if (!BoundedPayloadUnpacker.TryDecryptAes(src.Bytes, key, iv, mode, out byte[]? plain, padding, MaximumResourceBytes, token))
            {
                return false;
            }

            string? verified = VerifyCoreBytes(plain);
            int snapId = AddSnapshot(src.ResourceName, plain, src.Depth + 1, verified);
            if (snapId <= 0) return false;
            if (verified is not null) _verifiedPayloads[src.ResourceName] = verified;
            decryptedValue = verified is not null
                ? new(ValueKind.Bytes, src.ResourceName, snapId)
                : new(ValueKind.RawBytes, src.ResourceName, snapId);
            return true;
        }

        private bool TryFinalizeCryptoWriteStream(State state, int streamId, CryptoStreamState cs)
        {
            if (cs.StagedInputSnapshotId <= 0 || !state.Decryptors.TryGetValue(cs.DecryptorId, out DecryptorState? dec) ||
                state.Memories[cs.TargetOrSourceId] is not null)
            {
                return false;
            }

            if (!TryDecryptSnapshot(cs.StagedInputSnapshotId, dec.Key, dec.Iv ?? ReadOnlySpan<byte>.Empty, dec.Mode, dec.Padding, out Value decryptedVal))
            {
                return false;
            }

            state.Memories[cs.TargetOrSourceId] = decryptedVal.Text;
            state.MemorySnapshots[cs.TargetOrSourceId] = decryptedVal.Number;
            state.ConsumedResources.Add(streamId);
            state.CryptoStreams[streamId] = cs with { StagedInputSnapshotId = 0 };
            return true;
        }

        private bool TryEvaluateByteArrayHelper(
            MethodDefinitionHandle helperHandle,
            Value[] args,
            int nextDepth,
            out Value result)
        {
            result = default;
            MethodDefinition helperMethod = metadata.GetMethodDefinition(helperHandle);
            if (helperMethod.RelativeVirtualAddress == 0 ||
                (helperMethod.ImplAttributes & MethodImplAttributes.CodeTypeMask) != MethodImplAttributes.IL)
            {
                return false;
            }

            MethodBodyBlock helperBody = pe.GetMethodBody(helperMethod.RelativeVirtualAddress);
            if (helperBody.GetILReader().Length > 16 * 1024 || helperBody.ExceptionRegions.Length > 8)
            {
                return false;
            }

            Dictionary<int, Instruction> helperInstructions = [];
            DecodeMethodInto(helperBody, helperInstructions);
            State helperState = new();
            for (int i = 0; i < args.Length; i++)
            {
                helperState.Arguments[i] = args[i];
            }

            _ = ExecuteMethod(helperInstructions, helperBody, helperState, entryToken: 0, helperDepth: nextDepth, out Value? returned);
            if (returned is { Kind: ValueKind.Bytes or ValueKind.RawBytes } valid)
            {
                result = valid;
                return true;
            }

            return false;
        }

        private ImmutableArray<byte>? ReadRawResource(string name)
        {
            if (_rawResources.TryGetValue(name, out ImmutableArray<byte>? cached)) return cached;
            _rawResources.Add(name, null);
            if (_rawResources.Count > 8) return null;
            ManifestResource[] matches = metadata.ManifestResources.Select(metadata.GetManifestResource)
                .Where(resource => resource.Implementation.IsNil && metadata.StringComparer.Equals(resource.Name, name)).Take(2).ToArray();
            if (matches.Length != 1) return null;
            DirectoryEntry directory = pe.PEHeaders.CorHeader!.ResourcesDirectory;
            if (directory.Size < 4 || directory.Size > MaximumBytes || matches[0].Offset < 0) return null;
            PEMemoryBlock block = pe.GetSectionData(directory.RelativeVirtualAddress);
            long offset = matches[0].Offset;
            int available = Math.Min(directory.Size, block.Length);
            if (offset > available - 4) return null;
            int length = block.GetReader((int)offset, 4).ReadInt32();
            if (length < 16 || length > MaximumResourceBytes - _resourceBytes || length > available - offset - 4) return null;
            _resourceBytes += length;
            ImmutableArray<byte> data = block.GetContent((int)offset + 4, length);
            _rawResources[name] = data;
            string? verifiedHash = VerifyCoreBytes(data.AsSpan());
            if (verifiedHash is not null) _verifiedPayloads[name] = verifiedHash;
            int snapId = AddSnapshot(name, data.ToArray(), 0, verifiedHash);
            _rawResourceSnapshots[name] = snapId;
            return data;
        }

        private string? VerifyCoreBytes(ReadOnlySpan<byte> data) =>
            SteamAlertEmbeddedEvidence.VerifyCoreBytes(data, rules, token, out _);

        /// <summary>从入口类型静态构造函数及初始化方法中解析通过 FieldRVA 初始化的只读静态字节数组密钥与 IV。</summary>
        private void LoadStaticByteArrayKeys()
        {
            TypeDefinition owner = metadata.GetTypeDefinition(declaringType);
            HashSet<MethodDefinitionHandle> initMethods = [];
            foreach (MethodDefinitionHandle mh in owner.GetMethods())
            {
                MethodDefinition m = metadata.GetMethodDefinition(mh);
                if (!m.Attributes.HasFlag(MethodAttributes.Static) || m.RelativeVirtualAddress == 0 ||
                    (m.ImplAttributes & MethodImplAttributes.CodeTypeMask) != MethodImplAttributes.IL)
                {
                    continue;
                }

                MethodBodyBlock initBody = pe.GetMethodBody(m.RelativeVirtualAddress);
                if (initBody.GetILReader().Length > MaximumStaticConstructorIlBytes) continue;
                List<Instruction> ops = DecodeMethod(initBody);
                for (int i = 0; i + 5 < ops.Count && _staticKeys.Count < 16; i++)
                {
                    if (!TryReadInt32Constant(ops[i], out int length) || length is < 1 or > MaximumStaticKeyBytes) continue;
                    if (ops[i + 1].Op.Value != OpCodes.Newarr.Value ||
                        _types.Name(MetadataTokens.EntityHandle(ops[i + 1].Operand)) != "System.Byte") continue;

                    byte[]? keyBytes = null;
                    FieldDefinitionHandle keyFieldHandle = default;

                    // 形式一：RuntimeHelpers.InitializeArray(new byte[n], ldtoken Field) + stsfld
                    if (ops[i + 2].Op.Value == OpCodes.Dup.Value &&
                        ops[i + 3].Op.Value == OpCodes.Ldtoken.Value &&
                        ops[i + 4].Op.Value == OpCodes.Call.Value &&
                        IsInitializeArrayCall(ops[i + 4].Operand) &&
                        ops[i + 5].Op.Value == OpCodes.Stsfld.Value)
                    {
                        EntityHandle dataFieldHandle = MetadataTokens.EntityHandle(ops[i + 3].Operand);
                        EntityHandle targetFieldHandle = MetadataTokens.EntityHandle(ops[i + 5].Operand);
                        if (dataFieldHandle.Kind == HandleKind.FieldDefinition &&
                            targetFieldHandle.Kind == HandleKind.FieldDefinition)
                        {
                            FieldDefinition targetField = metadata.GetFieldDefinition((FieldDefinitionHandle)targetFieldHandle);
                            FieldDefinition dataField = metadata.GetFieldDefinition((FieldDefinitionHandle)dataFieldHandle);
                            int rva = dataField.GetRelativeVirtualAddress();
                            if (targetField.Attributes.HasFlag(FieldAttributes.Static) && rva > 0)
                            {
                                PEMemoryBlock section = pe.GetSectionData(rva);
                                if (section.Length >= length)
                                {
                                    keyBytes = section.GetContent(0, length).ToArray();
                                    keyFieldHandle = (FieldDefinitionHandle)targetFieldHandle;
                                }
                            }
                        }
                    }
                    else
                    {
                        // 形式二：newarr byte 后逐元素 dup/ldc.i4 idx/ldc.i4 val/stelem.i1 + stsfld
                        int cursor = i + 2;
                        byte[] inlineBytes = new byte[length];
                        int filled = 0;
                        while (cursor + 3 < ops.Count &&
                               ops[cursor].Op.Value == OpCodes.Dup.Value &&
                               TryReadInt32Constant(ops[cursor + 1], out int elemIdx) &&
                               TryReadInt32Constant(ops[cursor + 2], out int elemVal) &&
                               ops[cursor + 3].Op.Value == OpCodes.Stelem_I1.Value)
                        {
                            if ((uint)elemIdx < (uint)length)
                            {
                                inlineBytes[elemIdx] = unchecked((byte)elemVal);
                                filled++;
                            }
                            cursor += 4;
                        }

                        if (filled > 0 && cursor < ops.Count && ops[cursor].Op.Value == OpCodes.Stsfld.Value)
                        {
                            EntityHandle targetFieldHandle = MetadataTokens.EntityHandle(ops[cursor].Operand);
                            if (targetFieldHandle.Kind == HandleKind.FieldDefinition &&
                                metadata.GetFieldDefinition((FieldDefinitionHandle)targetFieldHandle).Attributes.HasFlag(FieldAttributes.Static))
                            {
                                keyBytes = inlineBytes;
                                keyFieldHandle = (FieldDefinitionHandle)targetFieldHandle;
                                i = cursor;
                            }
                        }
                    }

                    if (keyBytes is null || keyFieldHandle.IsNil) continue;
                    if (_staticKeys.TryAdd(keyFieldHandle, keyBytes))
                    {
                        _staticKeyInitializers[keyFieldHandle] = mh;
                        initMethods.Add(mh);
                    }
                    else
                    {
                        _staticKeys.Remove(keyFieldHandle);
                        _staticKeyInitializers.Remove(keyFieldHandle);
                    }
                }
            }

            if (_staticKeys.Count == 0) return;
            // 审计同程序集内所有方法，确认静态密钥字段在初始化之后从未被改写或暴露给外部类型方法。
            int auditedBytes = 0;
            foreach (MethodDefinitionHandle mh in metadata.MethodDefinitions)
            {
                MethodDefinition m = metadata.GetMethodDefinition(mh);
                if (m.RelativeVirtualAddress == 0 || (m.ImplAttributes & MethodImplAttributes.CodeTypeMask) != MethodImplAttributes.IL) continue;
                MethodBodyBlock mBody = pe.GetMethodBody(m.RelativeVirtualAddress);
                int ilLength = mBody.GetILReader().Length;
                if (ilLength > 64 * 1024 || auditedBytes + ilLength > MaximumKeyAuditIlBytes)
                { _staticKeys.Clear(); _staticKeyInitializers.Clear(); return; }
                auditedBytes += ilLength;
                bool allowedReader = mh == entryHandle ||
                    (m.GetDeclaringType() == declaringType && m.Attributes.HasFlag(MethodAttributes.Static));
                foreach (Instruction op in DecodeMethod(mBody))
                {
                    short c = op.Op.Value;
                    if (c != OpCodes.Stsfld.Value && c != OpCodes.Ldsflda.Value && c != OpCodes.Ldsfld.Value) continue;
                    EntityHandle fh = MetadataTokens.EntityHandle(op.Operand);
                    if (fh.Kind != HandleKind.FieldDefinition) continue;
                    FieldDefinitionHandle keyField = (FieldDefinitionHandle)fh;
                    if (!_staticKeys.ContainsKey(keyField)) continue;
                    if (c == OpCodes.Stsfld.Value)
                    {
                        if (!_staticKeyInitializers.TryGetValue(keyField, out MethodDefinitionHandle initMethod) || mh != initMethod)
                        {
                            _staticKeys.Remove(keyField);
                            _staticKeyInitializers.Remove(keyField);
                        }
                        continue;
                    }

                    if (c == OpCodes.Ldsflda.Value || !allowedReader)
                    {
                        _staticKeys.Remove(keyField);
                        _staticKeyInitializers.Remove(keyField);
                    }
                }
            }
        }

        private bool IsInitializeArrayCall(int operand)
        {
            EntityHandle handle = MetadataTokens.EntityHandle(operand);
            if (handle.Kind != HandleKind.MemberReference) return false;
            MemberReference member = metadata.GetMemberReference((MemberReferenceHandle)handle);
            MethodSignature<string> sig = member.DecodeMethodSignature(_types, (object?)null);
            return _types.Name(member.Parent) == "System.Runtime.CompilerServices.RuntimeHelpers" &&
                metadata.StringComparer.Equals(member.Name, "InitializeArray") &&
                !sig.Header.IsInstance && sig.ReturnType == "System.Void" &&
                sig.ParameterTypes.SequenceEqual(["System.Array", "System.RuntimeFieldHandle"]);
        }

        private static bool TryReadInt32Constant(Instruction instruction, out int value)
        {
            short code = instruction.Op.Value;
            if (code is >= 0x15 and <= 0x1e) { value = code - 0x16; return true; }
            if (code == OpCodes.Ldc_I4.Value || code == OpCodes.Ldc_I4_S.Value) { value = instruction.Operand; return true; }
            value = 0;
            return false;
        }

        private static bool TryGetLoadLocal(Instruction instruction, out int slot)
        {
            short code = instruction.Op.Value;
            int? local = code switch { >= 0x06 and <= 0x09 => code - 0x06, 0x11 or unchecked((short)0xfe0c) => instruction.Operand, _ => null };
            if (local is int value) { slot = value; return true; }
            slot = -1;
            return false;
        }

        private static bool TryGetStoreLocal(Instruction instruction, out int slot)
        {
            short code = instruction.Op.Value;
            int? local = code switch { >= 0x0a and <= 0x0d => code - 0x0a, 0x13 or unchecked((short)0xfe0e) => instruction.Operand, _ => null };
            if (local is int value) { slot = value; return true; }
            slot = -1;
            return false;
        }

        private static bool NextNonNop(Dictionary<int, Instruction> instructions, int offset, out Instruction instruction)
        {
            int guard = 0;
            while (guard++ < 16 && instructions.TryGetValue(offset, out instruction))
            {
                if (instruction.Op.Value != OpCodes.Nop.Value) return true;
                offset = instruction.Next;
            }
            instruction = default;
            return false;
        }

        private static bool SameExceptionRegionScope(MethodBodyBlock methodBody, int startOffset, int endOffset)
        {
            foreach (ExceptionRegion region in methodBody.ExceptionRegions)
                if (In(startOffset, region.TryOffset, region.TryLength) != In(endOffset, region.TryOffset, region.TryLength) ||
                    In(startOffset, region.HandlerOffset, region.HandlerLength) != In(endOffset, region.HandlerOffset, region.HandlerLength))
                    return false;
            return true;
        }

        /// <summary>识别标准原位循环 XOR 基本块：for (int i = 0; i &lt; buf.Length; i++) buf[i] = (byte)(buf[i] ^ key[i % key.Length])。</summary>
        private bool TryMatchInPlaceXorLoop(Dictionary<int, Instruction> instructions, MethodBodyBlock methodBody, State state, int idxSlot, out int bufSlot, out FieldDefinitionHandle keyField,
            out int afterLoop, out int? tempSlot)
        {
            bufSlot = -1; keyField = default; afterLoop = 0; tempSlot = null;
            if (!NextNonNop(instructions, state.Offset, out Instruction entryJump)) return false;
            if (entryJump.Op.Value != OpCodes.Br.Value && entryJump.Op.Value != OpCodes.Br_S.Value) return false;
            int condOffset = entryJump.Next + entryJump.Operand;
            if (!NextNonNop(instructions, entryJump.Next, out Instruction firstBody) || condOffset <= firstBody.Offset) return false;
            int bodyStart = firstBody.Offset;
            if (!SameExceptionRegionScope(methodBody, entryJump.Offset, condOffset)) return false;

            int cursor = bodyStart;
            bool Read(out Instruction op)
            {
                if (!NextNonNop(instructions, cursor, out op)) return false;
                cursor = op.Next;
                return true;
            }

            // 解析循环体：buf[i] = (byte)(buf[i] ^ key[i % key.Length]); i++;
            if (!Read(out Instruction op0) || !TryGetLoadLocal(op0, out bufSlot)) return false;
            if (state.Locals.GetValueOrDefault(bufSlot).Kind != ValueKind.RawBytes) return false;
            if (!Read(out Instruction op1) || !TryGetLoadLocal(op1, out int i1) || i1 != idxSlot) return false;
            if (!Read(out Instruction op2) || !TryGetLoadLocal(op2, out int b2) || b2 != bufSlot) return false;
            if (!Read(out Instruction op3) || !TryGetLoadLocal(op3, out int i2) || i2 != idxSlot) return false;
            if (!Read(out Instruction op4) || op4.Op.Value != OpCodes.Ldelem_U1.Value) return false;
            if (!Read(out Instruction op5) || op5.Op.Value != OpCodes.Ldsfld.Value) return false;
            EntityHandle kfHandle = MetadataTokens.EntityHandle(op5.Operand);
            if (kfHandle.Kind != HandleKind.FieldDefinition) return false;
            keyField = (FieldDefinitionHandle)kfHandle;
            if (!_staticKeys.TryGetValue(keyField, out byte[]? keyBytes)) return false;
            if (!Read(out Instruction op6) || !TryGetLoadLocal(op6, out int i3) || i3 != idxSlot) return false;

            // 支持 key.Length / 常量模数 / 2 的幂位与掩码三种取模形式。
            if (!Read(out Instruction modOp)) return false;
            if (modOp.Op.Value == OpCodes.Ldsfld.Value)
            {
                EntityHandle kf2 = MetadataTokens.EntityHandle(modOp.Operand);
                if (kf2 != kfHandle) return false;
                if (!Read(out Instruction lenOp) || lenOp.Op.Value != OpCodes.Ldlen.Value) return false;
                if (!Read(out Instruction remOrConv)) return false;
                if (remOrConv.Op.Value == OpCodes.Conv_I4.Value)
                {
                    if (!Read(out remOrConv)) return false;
                }
                if (remOrConv.Op.Value != OpCodes.Rem.Value && remOrConv.Op.Value != OpCodes.Rem_Un.Value) return false;
            }
            else if (TryReadInt32Constant(modOp, out int modConst))
            {
                if (!Read(out Instruction arithOp)) return false;
                bool validMod = (arithOp.Op.Value == OpCodes.Rem.Value || arithOp.Op.Value == OpCodes.Rem_Un.Value) && modConst == keyBytes.Length;
                bool validMask = arithOp.Op.Value == OpCodes.And.Value && (keyBytes.Length & (keyBytes.Length - 1)) == 0 && modConst == keyBytes.Length - 1;
                if (!validMod && !validMask) return false;
            }
            else return false;

            if (!Read(out Instruction keyLoad) || keyLoad.Op.Value != OpCodes.Ldelem_U1.Value) return false;
            if (!Read(out Instruction xorOp) || xorOp.Op.Value != OpCodes.Xor.Value) return false;
            if (!Read(out Instruction storeOrConv)) return false;
            if (storeOrConv.Op.Value == OpCodes.Conv_U1.Value)
            {
                if (!Read(out storeOrConv)) return false;
            }
            if (storeOrConv.Op.Value != OpCodes.Stelem_I1.Value) return false;

            // 解析自增：i = i + 1;
            if (!Read(out Instruction incLoad) || !TryGetLoadLocal(incLoad, out int i4) || i4 != idxSlot) return false;
            if (!Read(out Instruction incOne) || !TryReadInt32Constant(incOne, out int step) || step != 1) return false;
            if (!Read(out Instruction incAdd) || incAdd.Op.Value != OpCodes.Add.Value) return false;
            if (!Read(out Instruction incStore) || !TryGetStoreLocal(incStore, out int i5) || i5 != idxSlot) return false;

            // 确认循环体末尾精确汇入条件块 condOffset。
            if (!NextNonNop(instructions, cursor, out Instruction condCheck) || condCheck.Offset != condOffset) return false;
            cursor = condCheck.Offset;

            // 解析条件块：i < buf.Length
            if (!Read(out Instruction condI) || !TryGetLoadLocal(condI, out int ci) || ci != idxSlot) return false;
            if (!Read(out Instruction condB) || !TryGetLoadLocal(condB, out int cb) || cb != bufSlot) return false;
            if (!Read(out Instruction condLen) || condLen.Op.Value != OpCodes.Ldlen.Value) return false;
            if (!Read(out Instruction cmpOp)) return false;
            if (cmpOp.Op.Value == OpCodes.Conv_I4.Value)
            {
                if (!Read(out cmpOp)) return false;
            }
            if (cmpOp.Op.Value == OpCodes.Blt.Value || cmpOp.Op.Value == OpCodes.Blt_S.Value)
            {
                int backTarget = cmpOp.Next + cmpOp.Operand;
                if (!NextNonNop(instructions, backTarget, out Instruction backInstr) || backInstr.Offset != bodyStart) return false;
                afterLoop = cmpOp.Next;
            }
            else if (cmpOp.Op.Value == OpCodes.Clt.Value)
            {
                if (!Read(out Instruction brOp)) return false;
                if (TryGetStoreLocal(brOp, out int tmp))
                {
                    if (state.Locals.GetValueOrDefault(tmp).Tracked) return false;
                    tempSlot = tmp;
                    if (!Read(out Instruction reloadTmp) || !TryGetLoadLocal(reloadTmp, out int tmp2) || tmp2 != tmp) return false;
                    if (!Read(out brOp)) return false;
                }
                if (brOp.Op.Value != OpCodes.Brtrue.Value && brOp.Op.Value != OpCodes.Brtrue_S.Value) return false;
                int backTarget = brOp.Next + brOp.Operand;
                if (!NextNonNop(instructions, backTarget, out Instruction backInstr) || backInstr.Offset != bodyStart) return false;
                afterLoop = brOp.Next;
            }
            else return false;

            return SameExceptionRegionScope(methodBody, entryJump.Offset, afterLoop - 1);
        }

        private bool ApplyInPlaceXorLoop(State state, int bufSlot, int idxSlot, FieldDefinitionHandle keyField, int afterLoop, int? tempSlot)
        {
            Value rawValue = state.Locals.GetValueOrDefault(bufSlot);
            if (rawValue is not { Kind: ValueKind.RawBytes, Text: { } resourceName }) return false;
            int srcSnapId = rawValue.Number > 0 ? rawValue.Number : _rawResourceSnapshots.GetValueOrDefault(resourceName);
            if (srcSnapId <= 0 || srcSnapId >= _snapshots.Count) return false;
            PayloadSnapshot srcSnap = _snapshots[srcSnapId];
            if (srcSnap.Depth >= BoundedPayloadUnpacker.MaximumNestingDepth || srcSnap.Bytes.Length > MaximumResourceBytes) return false;
            if (!_staticKeys.TryGetValue(keyField, out byte[]? key) || key.Length == 0) return false;
            byte[] decrypted = new byte[srcSnap.Bytes.Length];
            for (int i = 0; i < srcSnap.Bytes.Length; i++)
                decrypted[i] = (byte)(srcSnap.Bytes[i] ^ key[i % key.Length]);
            string? verifiedHash = VerifyCoreBytes(decrypted);
            int newSnapId = AddSnapshot(resourceName, decrypted, srcSnap.Depth + 1, verifiedHash);
            if (newSnapId <= 0) return false;
            if (verifiedHash is not null)
            {
                _verifiedPayloads[resourceName] = verifiedHash;
                state.Locals[bufSlot] = new(ValueKind.Bytes, resourceName, newSnapId);
            }
            else
            {
                state.Locals[bufSlot] = new(ValueKind.RawBytes, resourceName, newSnapId);
            }
            state.Locals[idxSlot] = default;
            if (tempSlot is int tmp) state.Locals[tmp] = default;
            state.Offset = afterLoop;
            return true;
        }

        private static void DecodeMethodInto(MethodBodyBlock methodBody, Dictionary<int, Instruction> target)
        {
            foreach (Instruction instruction in DecodeMethod(methodBody))
                target.Add(instruction.Offset, instruction);
        }

        private static List<Instruction> DecodeMethod(MethodBodyBlock methodBody)
        {
            List<Instruction> list = [];
            BlobReader reader = methodBody.GetILReader();
            while (reader.RemainingBytes > 0)
            {
                int offset = reader.Offset, code = reader.ReadByte();
                if (code == 0xfe) code = 0xfe00 | reader.ReadByte();
                if (!Opcodes.TryGetValue(unchecked((short)code), out OpCode op)) throw new BadImageFormatException();
                int operand = op.OperandType switch
                {
                    OperandType.InlineNone => 0,
                    OperandType.ShortInlineBrTarget or OperandType.ShortInlineI => reader.ReadSByte(),
                    OperandType.ShortInlineVar => reader.ReadByte(),
                    OperandType.InlineVar => reader.ReadUInt16(),
                    OperandType.InlineI8 or OperandType.InlineR => Skip64(ref reader),
                    OperandType.InlineSwitch => throw new BadImageFormatException(),
                    _ => reader.ReadInt32()
                };
                list.Add(new(offset, reader.Offset, op, operand));
            }
            return list;
        }
        private static int Skip64(ref BlobReader reader) { reader.ReadInt64(); return 0; }
        private static bool Branch(Dictionary<int, Instruction> instructions, MethodBodyBlock methodBody, State state, Instruction instruction, int target)
        {
            if (!instructions.ContainsKey(target)) return false;
            foreach (ExceptionRegion region in methodBody.ExceptionRegions)
                if (In(instruction.Offset, region.TryOffset, region.TryLength) != In(target, region.TryOffset, region.TryLength) ||
                    In(instruction.Offset, region.HandlerOffset, region.HandlerLength) != In(target, region.HandlerOffset, region.HandlerLength)) return false;
            state.Offset = target; return true;
        }
        private static bool In(int offset, int start, int length) => offset >= start && offset < start + length;
        private string? UserString(int operand)
        {
            if ((uint)operand >> 24 != 0x70) throw new BadImageFormatException();
            int offset = operand & 0xffffff, size = metadata.GetHeapSize(HeapIndex.UserString);
            if (offset >= size) throw new BadImageFormatException();
            BlobReader blob = pe.GetMetadata().GetReader(metadata.GetHeapMetadataOffset(HeapIndex.UserString) + offset, size - offset);
            int length = blob.ReadCompressedInteger();
            if (length <= 0 || length > blob.RemainingBytes) throw new BadImageFormatException();
            return length <= 1025 ? blob.ReadUTF16(length - 1) : null;
        }
        private static bool FixedStack(State state, OpCode op)
        {
            int pop = op.StackBehaviourPop switch
            {
                StackBehaviour.Pop0 => 0,
                StackBehaviour.Pop1 or StackBehaviour.Popi or StackBehaviour.Popref => 1,
                StackBehaviour.Pop1_pop1 or StackBehaviour.Popi_pop1 or StackBehaviour.Popi_popi or StackBehaviour.Popi_popi8 or
                    StackBehaviour.Popi_popr4 or StackBehaviour.Popi_popr8 or StackBehaviour.Popref_pop1 or StackBehaviour.Popref_popi => 2,
                _ => -1
            };
            int push = op.StackBehaviourPush switch
            {
                StackBehaviour.Push0 => 0,
                StackBehaviour.Push1 or StackBehaviour.Pushi or StackBehaviour.Pushi8 or StackBehaviour.Pushr4 or StackBehaviour.Pushr8 or StackBehaviour.Pushref => 1,
                _ => -1
            };
            if (pop < 0 || push < 0) return false;
            while (pop-- > 0) state.Pop();
            while (push-- > 0) state.Stack.Add(default);
            return true;
        }
    }

    private static string? VerifyCoreBytes(ReadOnlySpan<byte> data, RuleSet rules, CancellationToken token, out int runMethodToken)
    {
        runMethodToken = 0;
        if (data.Length < 128 || data.Length > MaximumResourceBytes) return null;
        if (data[0] != (byte)'M' || data[1] != (byte)'Z') return null;
        string hash = Convert.ToHexString(SHA256.HashData(data));
        bool exactCoreMatch = rules.KnownHashes.Any(rule =>
            rule.Id is "STEAMALERT-CORE" or "STEAMALERT-CORE-20261117" or "STEAMALERT-CORE-20261201" or "STEAMALERT-CORE-20261203" or "STEAMALERT-CORE-20261213" &&
            rule.Malware && rule.Sha256.Equals(hash, StringComparison.OrdinalIgnoreCase));
        try
        {
            using PEReader core = new(ImmutableArray.Create(data));
            if (!core.HasMetadata || core.PEHeaders.CorHeader is not { MetadataDirectory.Size: > 0 and <= 2 * 1024 * 1024 }) return null;
            MetadataReader payload = core.GetMetadataReader(MetadataReaderOptions.None);
            if (payload.TypeDefinitions.Count > 4096 || payload.MethodDefinitions.Count > 8192) return null;
            Types types = new(payload);
            int methods = 0;
            int foundToken = 0;
            foreach (TypeDefinitionHandle typeHandle in payload.TypeDefinitions)
            {
                TypeDefinition type = payload.GetTypeDefinition(typeHandle);
                if (!payload.StringComparer.Equals(type.Namespace, "SteamAlertCore") || !payload.StringComparer.Equals(type.Name, "Core")) continue;
                foreach (MethodDefinitionHandle methodHandle in type.GetMethods())
                {
                    MethodDefinition method = payload.GetMethodDefinition(methodHandle);
                    if (!payload.StringComparer.Equals(method.Name, "Run") || !method.Attributes.HasFlag(MethodAttributes.Public)) continue;
                    MethodSignature<string> signature = method.DecodeSignature(types, (object?)null);
                    // GetMethod(string) 必须解析到唯一公开静态的 Run(string)。
                    if (!method.Attributes.HasFlag(MethodAttributes.Static) || signature.Header.IsGeneric || signature.Header.IsInstance ||
                        signature.ReturnType != "System.Void" || !signature.ParameterTypes.SequenceEqual(["System.String"]) || method.RelativeVirtualAddress == 0) return null;
                    foundToken = MetadataTokens.GetToken(methodHandle);
                    methods++;
                }
            }
            if (methods != 1) return null;
            if (!exactCoreMatch && !HasConfirmedEmbeddedFamilyResources(core, payload, rules, token)) return null;
            runMethodToken = foundToken;
            return hash;
        }
        catch (Exception error) when (error is BadImageFormatException or ArgumentException or InvalidOperationException or OverflowException or IndexOutOfRangeException)
        {
            return null;
        }
    }

    /// <summary>
    /// 跨版本内嵌资源双因子静态证明：当 Core 整包哈希因重编译变化而未精确命中时，
    /// 要求除唯一 Run(string) 入口外，还内嵌至少 2 个不同已确认的家族恶意组件资源。
    /// </summary>
    private static bool HasConfirmedEmbeddedFamilyResources(PEReader core, MetadataReader payload, RuleSet rules, CancellationToken token)
    {
        const int maximumSingleResourceBytes = 2 * 1024 * 1024;
        if (payload.ManifestResources.Count is < 2 or > 64) return false;
        DirectoryEntry directory = core.PEHeaders.CorHeader!.ResourcesDirectory;
        if (directory.RelativeVirtualAddress <= 0 || directory.Size < 4 || directory.Size > MaximumBytes) return false;
        PEMemoryBlock block = core.GetSectionData(directory.RelativeVirtualAddress);
        int available = Math.Min(directory.Size, block.Length);
        if (available < 4) return false;
        int totalBytes = 0;
        HashSet<string> matchedComponents = new(StringComparer.OrdinalIgnoreCase);
        foreach (ManifestResourceHandle handle in payload.ManifestResources)
        {
            token.ThrowIfCancellationRequested();
            ManifestResource resource = payload.GetManifestResource(handle);
            if (!resource.Implementation.IsNil || resource.Offset < 0 || resource.Offset > available - 4) continue;
            int offset = (int)resource.Offset;
            int length = block.GetReader(offset, 4).ReadInt32();
            if (length is < 128 or > maximumSingleResourceBytes || length > available - offset - 4 ||
                length > MaximumResourceBytes - totalBytes) continue;
            totalBytes += length;
            ImmutableArray<byte> resourceBytes = block.GetContent(offset + 4, length);
            string resourceHash = Convert.ToHexString(SHA256.HashData(resourceBytes.AsSpan()));
            if (rules.KnownHashes.Any(rule => rule.Malware && IsKnownSteamAlertEmbeddedComponentRule(rule.Id) &&
                rule.Sha256.Equals(resourceHash, StringComparison.OrdinalIgnoreCase)) &&
                matchedComponents.Add(resourceHash) && matchedComponents.Count >= 2)
            {
                return true;
            }
        }
        return false;
    }

    private static bool IsKnownSteamAlertEmbeddedComponentRule(string id) => id is
        "STEAMALERT-STEAMWRAP-20261201" or
        "STEAMALERT-LNKSETUP-20261201" or
        "STEAMALERT-IFEO-SETUP-20261201" or
        "STEAMALERT-IFEO-LOADER-20261201" or
        "STEAMALERT-WATCHDOG-NOBOM" or
        "STEAMALERT-UPDATER-NOBOM" or
        "STEAMALERT-LAUNCHER-NOBOM" or
        "STEAMALERT-WATCHDOG-20261201-NOBOM" or
        "STEAMALERT-WATCHDOG" or
        "STEAMALERT-UPDATER" or
        "STEAMALERT-LAUNCHER" or
        "STEAMALERT-WATCHDOG-20261201";

    // Framework spelling alone is insufficient: local fake Assembly/Stream classes must never grant proof.
    private sealed class Types(MetadataReader metadata) : ISignatureTypeProvider<string, object?>
    {
        internal string Name(EntityHandle handle)
        {
            if (handle.Kind != HandleKind.TypeReference) return "?";
            TypeReference type = metadata.GetTypeReference((TypeReferenceHandle)handle);
            if (type.ResolutionScope.Kind != HandleKind.AssemblyReference) return "?";
            AssemblyReference assembly = metadata.GetAssemblyReference((AssemblyReferenceHandle)type.ResolutionScope);
            string assemblyName = metadata.GetString(assembly.Name);
            byte[] key = metadata.GetBlobBytes(assembly.PublicKeyOrToken);
            if (assembly.Flags.HasFlag(AssemblyFlags.PublicKey))
            {
                // ECMA 标准公钥为 16 字节（00000000000000000400000000000000），RSA 强名称公钥为 64..1024 字节
                bool isEcmaKey = key.Length == 16 &&
                    key.AsSpan().SequenceEqual(new byte[] { 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0 });
                if (!isEcmaKey && key.Length is < 64 or > 1024) return "?";
                // Metadata may carry the full strong-name public key instead of its eight-byte token.
                byte[] digest = SHA1.HashData(key);
                key = digest[^8..]; Array.Reverse(key);
            }
            if (key.Length != 8) return "?";
            string token = Convert.ToHexString(key);
            bool trusted =
                (assemblyName is "mscorlib" or "System" or "System.Core" or "System.IO.Compression" && token == "B77A5C561934E089") ||
                (assemblyName == "System.Private.CoreLib" && token == "7CEC85D7BEA7798E") ||
                (assemblyName is "System.Runtime" or "System.Runtime.Extensions" or "System.Reflection" or
                    "System.Reflection.Primitives" or "System.IO" or "System.IO.FileSystem" or
                    "System.Security.Cryptography" or "System.Security.Cryptography.Algorithms" or
                    "System.Security.Cryptography.Primitives" or "System.Security.Cryptography.Csp" && token == "B03F5F7F11D50A3A") ||
                (assemblyName == "netstandard" && token == "CC7B13FFCD2DDD51");
            return trusted ? metadata.GetString(type.Namespace) + "." + metadata.GetString(type.Name) : "?";
        }
        public string GetArrayType(string elementType, ArrayShape shape) => "?";
        public string GetByReferenceType(string elementType) => elementType + "&";
        public string GetFunctionPointerType(MethodSignature<string> signature) => "?";
        public string GetGenericInstantiation(string genericType, ImmutableArray<string> typeArguments) => "?";
        public string GetGenericMethodParameter(object? genericContext, int index) => "?";
        public string GetGenericTypeParameter(object? genericContext, int index) => "?";
        public string GetModifiedType(string modifier, string unmodifiedType, bool isRequired) => "?";
        public string GetPinnedType(string elementType) => "?";
        public string GetPointerType(string elementType) => "?";
        public string GetPrimitiveType(PrimitiveTypeCode typeCode) => "System." + typeCode;
        public string GetSZArrayType(string elementType) => elementType + "[]";
        public string GetTypeFromDefinition(MetadataReader reader, TypeDefinitionHandle handle, byte rawTypeKind) => "?";
        public string GetTypeFromReference(MetadataReader reader, TypeReferenceHandle handle, byte rawTypeKind) => Name(handle);
        public string GetTypeFromSpecification(MetadataReader reader, object? genericContext, TypeSpecificationHandle handle, byte rawTypeKind) => "?";
    }
}
