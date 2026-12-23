using System.Runtime.InteropServices;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Text;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;

namespace SteamSentinel.Core.Inspection;

/// <summary>Bounded diagnostic observations. Never return arbitrary PE names, strings or signatures. Note: LoadsSiblingAssembly is a static member-reference signal only and does not prove runtime invocation.</summary>
internal static class ClosureFileFingerprint
{
    internal static readonly string[] ImportNames =
    [
        "CreateProcessW", "CreateProcessA", "ShellExecuteW", "ShellExecuteA", "WinExec", "LoadLibraryW", "LoadLibraryA",
        "GetProcAddress", "VirtualAlloc", "VirtualProtect", "WriteProcessMemory", "CreateRemoteThread", "OpenProcess",
        "URLDownloadToFileW", "URLDownloadToFileA", "RegSetValueExW", "RegSetValueExA", "GetAsyncKeyState"
    ];

    internal static readonly string[] FamilyTokens =
        ["SteamAlertCore", "SteamAlertDemo", "DeskMate", "WceStudents", "SteamAlertWatch", "LnkSetup", "SA_Setup"];

    internal static ClosureBlockerFingerprint Describe(byte[]? bytes, ClosureBlockReason reason, long length)
    {
        string bucket = SteamAlertClosurePreflight.BucketFileSize(length);
        if (bytes is null)
            return new(false, 0, [], false, [], length > SteamAlertEmbeddedEvidence.MaximumBytes ? "TooLarge" : reason.ToString(), bucket);
        var tokens = FamilyTokens.Where(token => bytes.AsSpan().IndexOf(Encoding.ASCII.GetBytes(token)) >= 0 ||
            bytes.AsSpan().IndexOf(Encoding.Unicode.GetBytes(token)) >= 0).ToArray();
        if (bytes is not [0x4D, 0x5A, ..]) return new(false, 0, [], false, tokens, "NotPE", bucket);
        try
        {
            using PEReader pe = new(ImmutableCollectionsMarshal.AsImmutableArray(bytes));
            if (!pe.HasMetadata) return new(false, 0, [], false, tokens, "NativePE", bucket);
            var reader = pe.GetMetadataReader(MetadataReaderOptions.None);
            if (reader.MethodDefinitions.Count > 32768 || reader.MemberReferences.Count > 65536)
                return new(true, reader.ManifestResources.Count, [], false, tokens, "TooLarge", bucket);

            HashSet<string> imports = new(StringComparer.Ordinal);
            foreach (var handle in reader.MethodDefinitions)
            {
                MethodDefinition method = reader.GetMethodDefinition(handle);
                if ((method.Attributes & MethodAttributes.PinvokeImpl) == 0) continue;
                StringHandle name = method.GetImport().Name;
                foreach (string api in ImportNames)
                    if (reader.StringComparer.Equals(name, api)) imports.Add(api);
            }
            bool loads = false;
            foreach (var handle in reader.MemberReferences)
            {
                var member = reader.GetMemberReference(handle);
                if (member.Parent.Kind != HandleKind.TypeReference ||
                    !(reader.StringComparer.Equals(member.Name, "LoadFrom") || reader.StringComparer.Equals(member.Name, "LoadFile"))) continue;
                TypeReference parent = reader.GetTypeReference((TypeReferenceHandle)member.Parent);
                if (reader.StringComparer.Equals(parent.Namespace, "System.Reflection") && reader.StringComparer.Equals(parent.Name, "Assembly"))
                {
                    loads = true;
                    break;
                }
            }
            return new(true, reader.ManifestResources.Count, imports.Order(StringComparer.Ordinal).ToArray(), loads, tokens, "Complete", bucket);
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException or ArgumentException or
            OverflowException or IndexOutOfRangeException or IOException)
        { return new(false, 0, [], false, tokens, "InvalidPE", bucket); }
    }
}
