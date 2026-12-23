using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Globalization;
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace SteamSentinel.Core.Inspection;

public sealed record ManagedCodeFingerprintResult(string CodeSha256, int TypeCount, int MethodCount, int UserStringCount);

/// <summary>
/// Canonical ECMA-335 code identity. Reads metadata and IL only, without loading or resolving assemblies.
/// 注意：安全复审结论为 SIGN-OFF: NO（未覆盖 FieldRVA 初始数据、资源内容、属性默认值、事件/访问器关联、自定义特性、
/// 封送与引用程序集版本，亦缺签名递归/耗时上限），仅限离线分析与辅助聚类，严禁接入自动放行或独立处置证据边界。
/// </summary>
public static class ManagedCodeFingerprint
{
    public const long MaximumBytes = 8L * 1024 * 1024;

    private static readonly Dictionary<short, OperandType> Operands = typeof(OpCodes)
        .GetFields(BindingFlags.Public | BindingFlags.Static).Where(f => f.FieldType == typeof(OpCode))
        .Select(f => (OpCode)f.GetValue(null)!).ToDictionary(op => op.Value, op => op.OperandType);

    public static bool TryCompute(ReadOnlySpan<byte> peBytes, out ManagedCodeFingerprintResult? result)
    {
        result = null;
        if (peBytes.Length < 128 || peBytes.Length > MaximumBytes || peBytes[0] != 'M' || peBytes[1] != 'Z') return false;
        using MemoryStream input = new(peBytes.ToArray(), writable: false);
        return TryCompute(input, out result);
    }

    public static bool TryCompute(Stream stream, out ManagedCodeFingerprintResult? result)
    {
        result = null;
        if (stream is null || !stream.CanRead || !stream.CanSeek) return false;
        try
        {
            if (stream.Length is < 128 or > MaximumBytes) return false;
            long position = stream.Position;
            try
            {
                stream.Position = 0;
                using PEReader pe = new(stream, PEStreamOptions.LeaveOpen);
                if (!pe.HasMetadata || pe.PEHeaders.CorHeader is null) return false;
                MetadataReader reader = pe.GetMetadataReader(MetadataReaderOptions.None);
                if (reader.TypeDefinitions.Count is 0 or > 65536 || reader.MethodDefinitions.Count > 131072) return false;
                using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                result = new Image(pe, reader, hash).Compute();
                return true;
            }
            finally { stream.Position = position; }
        }
        catch (Exception error) when (error is BadImageFormatException or ArgumentException or InvalidOperationException or
            OverflowException or IndexOutOfRangeException or IOException or NotSupportedException or UnauthorizedAccessException)
        {
            result = null;
            return false;
        }
    }

    // Length-frame the canonical stream, including raw UTF-16 code units (even embedded NULs).
    // No RVAs, heap offsets, table row numbers, MVIDs, version resources or timestamps enter it.
    private sealed class Image(PEReader pe, MetadataReader reader, IncrementalHash hash)
    {
        private readonly Symbols _symbols = new(reader);
        private readonly HashSet<string> _literals = new(StringComparer.Ordinal);
        private long _remaining = 128L * 1024 * 1024;

        private void Number(int value)
        {
            Span<byte> buffer = stackalloc byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(buffer, value);
            hash.AppendData(buffer);
            if ((_remaining -= 4) < 0) throw new BadImageFormatException();
        }

        private void Text(string text)
        {
            Number(text.Length);
            if ((_remaining -= text.Length * 2L) < 0) throw new BadImageFormatException();
            hash.AppendData(MemoryMarshal.AsBytes(text.AsSpan()));
        }

        public ManagedCodeFingerprintResult Compute()
        {
            Text("SteamSentinel.ManagedCode.1");
            CorHeader cor = pe.PEHeaders.CorHeader!;
            if ((cor.Flags & CorFlags.NativeEntryPoint) != 0) throw new BadImageFormatException();
            Text(cor.EntryPointTokenOrRelativeVirtualAddress == 0 ? "" :
                _symbols.Resolve(MetadataTokens.EntityHandle(cor.EntryPointTokenOrRelativeVirtualAddress)));
            Number(reader.TypeDefinitions.Count);
            foreach (var handle in reader.TypeDefinitions.OrderBy(h => _symbols.Resolve(h), StringComparer.Ordinal))
            {
                TypeDefinition type = reader.GetTypeDefinition(handle);
                Text(_symbols.Resolve(handle));
                Number((int)type.Attributes);
                Text(_symbols.Resolve(type.BaseType));
                var layout = type.GetLayout();
                Number(layout.PackingSize);
                Number(layout.Size);
                Generics(type.GetGenericParameters());
                Number(type.GetInterfaceImplementations().Count);
                foreach (string symbol in type.GetInterfaceImplementations()
                    .Select(i => _symbols.Resolve(reader.GetInterfaceImplementation(i).Interface)).Order(StringComparer.Ordinal))
                    Text(symbol);
                Number(type.GetFields().Count);
                foreach (var fieldHandle in type.GetFields().OrderBy(h => _symbols.Resolve(h), StringComparer.Ordinal))
                {
                    FieldDefinition field = reader.GetFieldDefinition(fieldHandle);
                    Text(_symbols.Resolve(fieldHandle));
                    Number((int)field.Attributes);
                    Number(field.GetOffset());
                    Constant(field.GetDefaultValue());
                }
                Number(type.GetMethods().Count);
                foreach (var methodHandle in type.GetMethods().OrderBy(h => _symbols.Resolve(h), StringComparer.Ordinal))
                    Method(methodHandle);
                Number(type.GetMethodImplementations().Count);
                foreach (var impl in type.GetMethodImplementations().Select(reader.GetMethodImplementation)
                    .OrderBy(i => _symbols.Resolve(i.MethodDeclaration), StringComparer.Ordinal))
                {
                    Text(_symbols.Resolve(impl.MethodDeclaration));
                    Text(_symbols.Resolve(impl.MethodBody));
                }
            }
            return new(Convert.ToHexString(hash.GetHashAndReset()), reader.TypeDefinitions.Count,
                reader.MethodDefinitions.Count, _literals.Count);
        }

        private void Generics(GenericParameterHandleCollection parameters)
        {
            Number(parameters.Count);
            foreach (var handle in parameters)
            {
                var parameter = reader.GetGenericParameter(handle);
                Number(parameter.Index);
                Number((int)parameter.Attributes);
                Number(parameter.GetConstraints().Count);
                foreach (string constraint in parameter.GetConstraints()
                    .Select(c => _symbols.Resolve(reader.GetGenericParameterConstraint(c).Type)).Order(StringComparer.Ordinal))
                    Text(constraint);
            }
        }

        private void Constant(ConstantHandle handle)
        {
            if (handle.IsNil) { Number(-1); return; }
            var value = reader.GetConstant(handle);
            Number((int)value.TypeCode);
            byte[] data = reader.GetBlobBytes(value.Value);
            Number(data.Length);
            if ((_remaining -= data.Length) < 0) throw new BadImageFormatException();
            hash.AppendData(data);
        }

        private void Method(MethodDefinitionHandle handle)
        {
            var method = reader.GetMethodDefinition(handle);
            Text(_symbols.Resolve(handle));
            Number((int)method.Attributes);
            Number((int)method.ImplAttributes);
            Generics(method.GetGenericParameters());
            Number(method.GetParameters().Count);
            foreach (var parameterHandle in method.GetParameters())
            {
                var parameter = reader.GetParameter(parameterHandle);
                Number(parameter.SequenceNumber);
                Number((int)parameter.Attributes);
                Constant(parameter.GetDefaultValue());
            }
            if ((method.Attributes & MethodAttributes.PinvokeImpl) != 0)
            {
                MethodImport import = method.GetImport();
                Number((int)import.Attributes);
                Text(_symbols.Resolve(import.Module));
                Text(reader.GetString(import.Name));
            }
            if (method.RelativeVirtualAddress == 0) { Number(0); return; }
            if ((method.ImplAttributes & MethodImplAttributes.CodeTypeMask) != MethodImplAttributes.IL)
                throw new BadImageFormatException();
            Number(1);
            var body = pe.GetMethodBody(method.RelativeVirtualAddress);
            Number(body.LocalVariablesInitialized ? 1 : 0);
            Text(_symbols.Resolve(body.LocalSignature));
            Number(body.ExceptionRegions.Length);
            foreach (var region in body.ExceptionRegions)
            {
                Number((int)region.Kind);
                Number(region.TryOffset);
                Number(region.TryLength);
                Number(region.HandlerOffset);
                Number(region.HandlerLength);
                Number(region.FilterOffset);
                Text(_symbols.Resolve(region.CatchType));
            }

            BlobReader il = body.GetILReader();
            while (il.RemainingBytes != 0)
            {
                short op = il.ReadByte();
                if (op == 0xFE) op = unchecked((short)(0xFE00 | il.ReadByte()));
                if (!Operands.TryGetValue(op, out OperandType operand)) throw new BadImageFormatException();
                Number(op);
                switch (operand)
                {
                    case OperandType.InlineNone: break;
                    case OperandType.ShortInlineI:
                    case OperandType.ShortInlineVar:
                    case OperandType.ShortInlineBrTarget: Number(il.ReadByte()); break;
                    case OperandType.InlineVar: Number(il.ReadUInt16()); break;
                    case OperandType.InlineI:
                    case OperandType.InlineBrTarget:
                    case OperandType.ShortInlineR: Number(il.ReadInt32()); break;
                    case OperandType.InlineR:
                    case OperandType.InlineI8: Number(il.ReadInt32()); Number(il.ReadInt32()); break;
                    case OperandType.InlineSwitch:
                        int count = il.ReadInt32();
                        if (count < 0 || count > il.RemainingBytes / 4) throw new BadImageFormatException();
                        Number(count);
                        for (int i = 0; i < count; i++) Number(il.ReadInt32());
                        break;
                    case OperandType.InlineString:
                        int token = il.ReadInt32();
                        if ((token >> 24) != 0x70) throw new BadImageFormatException();
                        string literal = reader.GetUserString(MetadataTokens.UserStringHandle(token & 0xFFFFFF));
                        _literals.Add(literal);
                        Text(literal);
                        break;
                    case OperandType.InlineField:
                    case OperandType.InlineMethod:
                    case OperandType.InlineSig:
                    case OperandType.InlineTok:
                    case OperandType.InlineType:
                        var target = MetadataTokens.EntityHandle(il.ReadInt32());
                        if (target.IsNil) throw new BadImageFormatException();
                        Text(_symbols.Resolve(target));
                        break;
                    default: throw new BadImageFormatException();
                }
            }
            Number(int.MinValue); // end of method
        }
    }

    // Signature blobs contain TypeDefOrRef coded indices too. Decode them recursively, including
    // nested types, overloads, generic instantiations, custom modifiers and calli/local signatures.
    private sealed class Symbols(MetadataReader reader) : ISignatureTypeProvider<string, object?>
    {
        private readonly Dictionary<EntityHandle, string> _cache = [];
        private readonly HashSet<EntityHandle> _active = [];
        private long _remaining = 32L * 1024 * 1024;

        private static string N(int n) => n.ToString(CultureInfo.InvariantCulture);
        private static string Part(string text) => N(text.Length) + ":" + text;
        private static string List(IEnumerable<string> values) => string.Concat(values.Select(Part));
        private string Name(StringHandle name) => Part(reader.GetString(name));
        private static string Signature(MethodSignature<string> sig) =>
            $"({N(sig.Header.RawValue)},{N(sig.GenericParameterCount)},{N(sig.RequiredParameterCount)})" +
            Part(sig.ReturnType) + List(sig.ParameterTypes);

        private void Check(BlobHandle blob)
        {
            int length = reader.GetBlobReader(blob).Length;
            if (length is < 1 or > 4096 || (_remaining -= length) < 0) throw new BadImageFormatException();
        }

        internal string Resolve(EntityHandle h)
        {
            if (h.IsNil) return "";
            if (_cache.TryGetValue(h, out string? cached)) return cached;
            if (_active.Count >= 64 || !_active.Add(h)) throw new BadImageFormatException();
            string symbol = Decode(h);
            _active.Remove(h);
            if (symbol.Length > 65536 || (_remaining -= symbol.Length) < 0) throw new BadImageFormatException();
            return _cache[h] = symbol;
        }

        private string Decode(EntityHandle h)
        {
            switch (h.Kind)
            {
                case HandleKind.ModuleDefinition: return "self";
                case HandleKind.ModuleReference: return "module" + Name(reader.GetModuleReference((ModuleReferenceHandle)h).Name);
                case HandleKind.AssemblyReference:
                    var assembly = reader.GetAssemblyReference((AssemblyReferenceHandle)h);
                    return "assembly" + Name(assembly.Name) + Name(assembly.Culture) +
                        Convert.ToHexString(reader.GetBlobBytes(assembly.PublicKeyOrToken));
                case HandleKind.TypeDefinition:
                    var type = reader.GetTypeDefinition((TypeDefinitionHandle)h);
                    var parent = type.GetDeclaringType();
                    return "type" + Part(parent.IsNil ? "self" : Resolve(parent)) + Name(type.Namespace) + Name(type.Name);
                case HandleKind.TypeReference:
                    var reference = reader.GetTypeReference((TypeReferenceHandle)h);
                    return "type" + Part(Resolve(reference.ResolutionScope)) + Name(reference.Namespace) + Name(reference.Name);
                case HandleKind.TypeSpecification:
                    var typeSpec = reader.GetTypeSpecification((TypeSpecificationHandle)h);
                    Check(typeSpec.Signature);
                    return typeSpec.DecodeSignature(this, null);
                case HandleKind.MethodDefinition:
                    var method = reader.GetMethodDefinition((MethodDefinitionHandle)h);
                    Check(method.Signature);
                    return "method" + Part(Resolve(method.GetDeclaringType())) + Name(method.Name) +
                        Signature(method.DecodeSignature(this, null));
                case HandleKind.FieldDefinition:
                    var field = reader.GetFieldDefinition((FieldDefinitionHandle)h);
                    Check(field.Signature);
                    return "field" + Part(Resolve(field.GetDeclaringType())) + Name(field.Name) + field.DecodeSignature(this, null);
                case HandleKind.MemberReference:
                    var member = reader.GetMemberReference((MemberReferenceHandle)h);
                    Check(member.Signature);
                    string key = Part(Resolve(member.Parent)) + Name(member.Name);
                    return member.GetKind() == MemberReferenceKind.Field
                        ? "field" + key + member.DecodeFieldSignature(this, null)
                        : "method" + key + Signature(member.DecodeMethodSignature(this, null));
                case HandleKind.MethodSpecification:
                    var methodSpec = reader.GetMethodSpecification((MethodSpecificationHandle)h);
                    Check(methodSpec.Signature);
                    return "instantiate" + Part(Resolve(methodSpec.Method)) + List(methodSpec.DecodeSignature(this, null));
                case HandleKind.StandaloneSignature:
                    var standalone = reader.GetStandaloneSignature((StandaloneSignatureHandle)h);
                    Check(standalone.Signature);
                    return standalone.GetKind() == StandaloneSignatureKind.LocalVariables
                        ? "locals" + List(standalone.DecodeLocalSignature(this, null))
                        : "calli" + Signature(standalone.DecodeMethodSignature(this, null));
                default: throw new BadImageFormatException();
            }
        }

        public string GetArrayType(string elementType, ArrayShape shape) => "array" + Part(elementType) +
            Part(N(shape.Rank)) + Part(List(shape.Sizes.Select(N))) + List(shape.LowerBounds.Select(N));
        public string GetByReferenceType(string elementType) => "&" + elementType;
        public string GetFunctionPointerType(MethodSignature<string> signature) => "fn" + Signature(signature);
        public string GetGenericInstantiation(string genericType, ImmutableArray<string> typeArguments) =>
            "generic" + Part(genericType) + List(typeArguments);
        public string GetGenericMethodParameter(object? genericContext, int index) => "!!" + N(index);
        public string GetGenericTypeParameter(object? genericContext, int index) => "!" + N(index);
        public string GetModifiedType(string modifier, string unmodifiedType, bool isRequired) =>
            (isRequired ? "req" : "opt") + Part(modifier) + unmodifiedType;
        public string GetPinnedType(string elementType) => "pin" + elementType;
        public string GetPointerType(string elementType) => "*" + elementType;
        public string GetPrimitiveType(PrimitiveTypeCode typeCode) => "primitive" + N((int)typeCode);
        public string GetSZArrayType(string elementType) => "[]" + elementType;
        public string GetTypeFromDefinition(MetadataReader metadata, TypeDefinitionHandle handle, byte rawTypeKind) =>
            N(rawTypeKind) + ":" + Resolve(handle);
        public string GetTypeFromReference(MetadataReader metadata, TypeReferenceHandle handle, byte rawTypeKind) =>
            N(rawTypeKind) + ":" + Resolve(handle);
        public string GetTypeFromSpecification(MetadataReader metadata, object? genericContext, TypeSpecificationHandle handle, byte rawTypeKind) =>
            N(rawTypeKind) + ":" + Resolve(handle);
    }
}
