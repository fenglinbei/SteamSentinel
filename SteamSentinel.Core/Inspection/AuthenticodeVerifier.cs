using SteamSentinel.Core.Reporting;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;

namespace SteamSentinel.Core.Inspection;

public enum SignatureStatus
{
    Valid,
    Unsigned,
    Invalid,
    Error,
    HashMismatch,
    Untrusted,
    Unavailable
}
[method: System.Text.Json.Serialization.JsonConstructor]
public sealed record SignatureResult(SignatureStatus Status, string Detail)
{
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public SteamSentinel.Core.Models.DisplayMessage? DetailMessage { get => SteamSentinel.Core.Reporting.MessageText.BoundDescriptor(field, Detail); init => field = value; }

    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? SignerSubject { get; init; }

    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? SignerThumbprint { get; init; }

    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingDefault)]
    public bool IsValveSigner { get; init; }

    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingDefault)]
    public bool IsUntrustedRootOnly { get; init; }

    /// <summary>WinVerifyTrust 原始返回码（HRESULT，例如 0x800B0100），仅用于零隐私排障；不参与任何信任判定。</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public int? RawWinTrustStatus { get; init; }

    [System.Text.Json.Serialization.JsonIgnore]
    public SteamSentinel.Core.Reporting.MessageText DetailText
    {
        get => new(Detail ?? string.Empty, DetailMessage);
        init
        {
            Detail = value.OriginalText;
            DetailMessage = value.Message;
        }
    }

    public SignatureResult(SignatureStatus Status, SteamSentinel.Core.Reporting.MessageText Detail) : this(Status, Detail.OriginalText)
    {
        DetailMessage = Detail.Message;
    }
}

public static class AuthenticodeVerifier
{
    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
    // WINTRUST_DATA: CACHE_ONLY is required to prevent code-signature network retrieval.
    // https://learn.microsoft.com/windows/win32/api/wintrust/ns-wintrust-wintrust_data
    internal const uint OfflineProviderFlags = 0x00000010 | 0x00001000;

    /// <summary>
    /// Authenticode using local trust/cache only. The optional read handle binds the
    /// verification to the caller's locked file identity; it remains owned by the caller.
    /// </summary>
    public static SignatureResult VerifyOffline(string filePath, SafeFileHandle? fileHandle = null)
    {
        WinTrustFileInfo? fileInfo = null;
        SafeFileHandle? signatureHandle = null;
        IntPtr pointer = IntPtr.Zero;
        WinTrustData data = default;
        bool handleReferenced = false, verificationRequested = false, structureWritten = false;
        try
        {
            if (!Path.IsPathFullyQualified(filePath) || fileHandle is { IsInvalid: true } or { IsClosed: true })
                return new(SignatureStatus.Error, MessageText.Create("Backend.Core.AuthenticodeVerifier.VerifyOffline.01"));
            fileHandle?.DangerousAddRef(ref handleReferenced);
            if (fileHandle is not null)
            {
                // The Authenticode SIP performs synchronous reads. Supplying the scanner's
                // OVERLAPPED handle can yield TRUST_E_BAD_DIGEST for unchanged signed files.
                // ReOpenFile changes I/O flags on the same locked object without reopening
                // its pathname or altering the caller's stream position/sharing protection.
                signatureHandle = ReOpenFile(fileHandle, 0x80000000, 1, 0x00200000 | 0x08000000);
                if (signatureHandle.IsInvalid && Marshal.GetLastWin32Error() == 32)
                {
                    // 当调用方句柄携带 DELETE 权限（例如 Broker 的 SecureFileLease）时，仅传 FILE_SHARE_READ 会触发 ERROR_SHARING_VIOLATION (32)；
                    // 仅补充 FILE_SHARE_DELETE (4) 且严禁放行 FILE_SHARE_WRITE，保持对同一锁定对象的独占只读约束。
                    signatureHandle.Dispose();
                    signatureHandle = ReOpenFile(fileHandle, 0x80000000, 1u | 4u, 0x00200000 | 0x08000000);
                }
                if (signatureHandle.IsInvalid)
                    throw MessageExceptions.Win32(Marshal.GetLastWin32Error(), MessageText.Create("Backend.Core.AuthenticodeVerifier.VerifyOffline.02"));
            }
            fileInfo = new(filePath) { FileHandle = signatureHandle?.DangerousGetHandle() ?? IntPtr.Zero };
            pointer = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
            Marshal.StructureToPtr(fileInfo, pointer, false);
            structureWritten = true;
            data = new(pointer) { ProviderFlags = OfflineProviderFlags, StateAction = 1 };
            verificationRequested = true;
            int result = WinVerifyTrust(new IntPtr(-1), GenericVerifyV2, ref data);
            SignatureResult interpreted = InterpretOfflineResult(result);
            if (interpreted.Status != SignatureStatus.Valid &&
                result != unchecked((int)0x800B0109))
            {
                return interpreted;
            }

            // 在 WTD_STATEACTION_CLOSE 释放状态句柄前直接从绑定的 StateData 提取签名叶证书，杜绝路径重开引起的 TOCTOU。
            (string? subject, string? thumbprint) = TryGetSignerInfoFromStateData(data.StateData);
            return interpreted with
            {
                SignerSubject = subject,
                SignerThumbprint = thumbprint,
                IsValveSigner = IsTrustedValveSigner(interpreted.Status, subject)
            };
        }
        catch (Exception ex)
        {
            return new(SignatureStatus.Error, MessageText.Create("Backend.Core.AuthenticodeVerifier.VerifyOffline.03") + MessageExceptions.Describe(ex) + MessageText.Create("Backend.Core.AuthenticodeVerifier.VerifyOffline.04"));
        }
        finally
        {
            if (verificationRequested)
            {
                data.StateAction = 2; // Every WTD_STATEACTION_VERIFY is paired with CLOSE.
                try { _ = WinVerifyTrust(new IntPtr(-1), GenericVerifyV2, ref data); }
                catch (Exception) { /* No trust assertion is inferred from cleanup. */ }
            }
            if (pointer != IntPtr.Zero)
            {
                if (structureWritten) Marshal.DestroyStructure<WinTrustFileInfo>(pointer);
                Marshal.FreeHGlobal(pointer);
            }
            fileInfo?.ReleasePathMemory();
            signatureHandle?.Dispose();
            if (handleReferenced) fileHandle!.DangerousRelease();
        }
    }

    // 每个分支都透传 WinVerifyTrust 原始返回码，便于诊断工单区分具体失败原因（状态枚举语义保持不变）。
    internal static SignatureResult InterpretOfflineResult(int result) => result switch
    {
        0 => new(SignatureStatus.Valid, MessageText.Create("Backend.Core.AuthenticodeVerifier.InterpretOfflineResult.01"))
        { RawWinTrustStatus = result },
        unchecked((int)0x800B0100) => new(SignatureStatus.Unsigned, MessageText.Create("Backend.Core.AuthenticodeVerifier.InterpretOfflineResult.02"))
        { RawWinTrustStatus = result },
        unchecked((int)0x80096010) => new(SignatureStatus.HashMismatch, MessageText.Create("Backend.Core.AuthenticodeVerifier.InterpretOfflineResult.03"))
        { RawWinTrustStatus = result },
        unchecked((int)0x800B0109) =>
            new(SignatureStatus.Untrusted, MessageText.Create("Backend.Core.AuthenticodeVerifier.InterpretOfflineResult.04"))
            {
                IsUntrustedRootOnly = true,
                RawWinTrustStatus = result
            },
        unchecked((int)0x800B0111) or unchecked((int)0x800B0004) =>
            new(SignatureStatus.Untrusted, MessageText.Create("Backend.Core.AuthenticodeVerifier.InterpretOfflineResult.04"))
            { RawWinTrustStatus = result },
        unchecked((int)0x800B010A) or unchecked((int)0x80092013) or unchecked((int)0x800B010E) =>
            new(SignatureStatus.Unavailable, MessageText.Create("Backend.Core.AuthenticodeVerifier.InterpretOfflineResult.05"))
            { RawWinTrustStatus = result },
        _ => new(SignatureStatus.Error, MessageText.Create("Backend.Core.AuthenticodeVerifier.InterpretOfflineResult.06", (System.FormattableString.Invariant($"{result:X8}"))))
        { RawWinTrustStatus = result }
    };

    public static SignatureResult Verify(string filePath)
    {
        WinTrustFileInfo fileInfo = new(filePath);
        IntPtr fileInfoPointer = IntPtr.Zero;
        try
        {
            fileInfoPointer = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
            Marshal.StructureToPtr(fileInfo, fileInfoPointer, false);
            WinTrustData data = new(fileInfoPointer);
            int result = WinVerifyTrust(IntPtr.Zero, GenericVerifyV2, ref data);
            switch (result)
            {
                case 0:
                    string? subject = TryGetSignerSubject(filePath);
                    return new SignatureResult(SignatureStatus.Valid, MessageText.Create("Backend.Core.AuthenticodeVerifier.Verify.01"))
                    {
                        SignerSubject = subject,
                        IsValveSigner = IsTrustedValveSigner(SignatureStatus.Valid, subject)
                    };
                case unchecked((int)0x800B0100):
                    return new SignatureResult(SignatureStatus.Unsigned, MessageText.Create("Backend.Core.AuthenticodeVerifier.Verify.02"));
                default:
                    return new SignatureResult(SignatureStatus.Invalid, MessageText.Create("Backend.Core.AuthenticodeVerifier.Verify.03", (System.FormattableString.Invariant($"{result:X8}"))));
            }
        }
        catch (Exception ex)
        {
            return new SignatureResult(SignatureStatus.Error, MessageExceptions.Describe(ex));
        }
        finally
        {
            if (fileInfoPointer != IntPtr.Zero)
            {
                Marshal.DestroyStructure<WinTrustFileInfo>(fileInfoPointer);
                Marshal.FreeHGlobal(fileInfoPointer);
            }
        }
    }

    /// <summary>校验有效 Authenticode 签名的单值 CN/O 字段是否为 Valve Corp.，拒绝子串冒充与无效签名。</summary>
    public static bool IsTrustedValveSigner(SignatureStatus status, string? subject)
    {
        if (status != SignatureStatus.Valid || string.IsNullOrWhiteSpace(subject)) return false;
        try
        {
            X500DistinguishedName name = new(subject);
            bool identityFound = false;
            foreach (X500RelativeDistinguishedName attribute in name.EnumerateRelativeDistinguishedNames())
            {
                if (attribute.HasMultipleElements) return false;
                string? oid = attribute.GetSingleElementType().Value;
                if (oid is not ("2.5.4.3" or "2.5.4.10")) continue;
                string? value = attribute.GetSingleElementValue();
                if (!string.Equals(value, "Valve Corp.", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(value, "Valve Corp", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(value, "Valve Corporation", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
                identityFound = true;
            }
            return identityFound;
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or InvalidOperationException)
        {
            return false;
        }
    }

    private static string? TryGetSignerSubject(string path)
    {
        try
        {
#pragma warning disable SYSLIB0057
            using X509Certificate certificate = X509Certificate.CreateFromSignedFile(path);
            using X509Certificate2 certificate2 = new(certificate);
#pragma warning restore SYSLIB0057
            return certificate2.Subject;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>直接从 WinVerifyTrust 返回的状态数据提取主签名者叶证书主题与 SHA-1 指纹。</summary>
    private static (string? Subject, string? Thumbprint) TryGetSignerInfoFromStateData(IntPtr stateData)
    {
        if (stateData == IntPtr.Zero) return (null, null);
        try
        {
            IntPtr provData = WTHelperProvDataFromStateData(stateData);
            if (provData == IntPtr.Zero) return (null, null);

            IntPtr signerPtr = WTHelperGetProvSignerFromChain(provData, 0, false, 0);
            if (signerPtr == IntPtr.Zero) return (null, null);

            CryptProviderSgnr signer = Marshal.PtrToStructure<CryptProviderSgnr>(signerPtr);
            if (signer.CsCertChain == 0) return (null, null);

            IntPtr certPtr = WTHelperGetProvCertFromChain(signerPtr, 0);
            if (certPtr == IntPtr.Zero) return (null, null);

            CryptProviderCert provCert = Marshal.PtrToStructure<CryptProviderCert>(certPtr);
            if (provCert.PCert == IntPtr.Zero) return (null, null);

            NativeCertContext context = Marshal.PtrToStructure<NativeCertContext>(provCert.PCert);
            if (context.PbCertEncoded == IntPtr.Zero ||
                context.CbCertEncoded == 0 ||
                context.CbCertEncoded > 1024 * 1024)
            {
                return (null, null);
            }

            byte[] encoded = new byte[context.CbCertEncoded];
            Marshal.Copy(context.PbCertEncoded, encoded, 0, encoded.Length);
            using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(encoded);
            return (certificate.Subject, certificate.Thumbprint);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or InvalidOperationException)
        {
            return (null, null);
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid actionId, ref WinTrustData data);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperProvDataFromStateData(IntPtr stateData);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperGetProvSignerFromChain(
        IntPtr provData,
        uint idxSigner,
        [MarshalAs(UnmanagedType.Bool)] bool fCounterSigner,
        uint idxCounterSigner);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr sgnr, uint idxCert);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeFileHandle ReOpenFile(SafeFileHandle original, uint access, uint share, uint flags);

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeFileTime
    {
        public uint DwLowDateTime;
        public uint DwHighDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CryptProviderSgnr
    {
        public uint CbStruct;
        public NativeFileTime SftVerifyAsOf;
        public uint CsCertChain;
        public IntPtr PasCertChain;
        public uint DwSignerType;
        public IntPtr PsSigner;
        public uint DwError;
        public uint CsCounterSigners;
        public IntPtr PasCounterSigners;
        public IntPtr PChainContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CryptProviderCert
    {
        public uint CbStruct;
        public IntPtr PCert;
        [MarshalAs(UnmanagedType.Bool)]
        public bool FCommercial;
        [MarshalAs(UnmanagedType.Bool)]
        public bool FTrustedRoot;
        [MarshalAs(UnmanagedType.Bool)]
        public bool FSelfSigned;
        [MarshalAs(UnmanagedType.Bool)]
        public bool FTestCert;
        public uint DwRevokedReason;
        public uint DwConfidence;
        public uint DwError;
        public IntPtr PTrustListContext;
        [MarshalAs(UnmanagedType.Bool)]
        public bool FTrustListSignerCert;
        public IntPtr PCtlContext;
        public uint DwCtlError;
        [MarshalAs(UnmanagedType.Bool)]
        public bool FIsCyclic;
        public IntPtr PChainElement;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeCertContext
    {
        public uint DwCertEncodingType;
        public IntPtr PbCertEncoded;
        public uint CbCertEncoded;
        public IntPtr PCertInfo;
        public IntPtr HCertStore;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private sealed class WinTrustFileInfo
    {
        public int StructSize = Marshal.SizeOf<WinTrustFileInfo>();
        public IntPtr FilePath;
        public IntPtr FileHandle = IntPtr.Zero;
        public IntPtr KnownSubject = IntPtr.Zero;

        public WinTrustFileInfo(string filePath)
        {
            FilePath = Marshal.StringToCoTaskMemUni(filePath);
        }

        ~WinTrustFileInfo()
        {
            ReleasePathMemory();
        }

        public void ReleasePathMemory()
        {
            if (FilePath != IntPtr.Zero)
            {
                Marshal.FreeCoTaskMem(FilePath);
                FilePath = IntPtr.Zero;
            }
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustData
    {
        public int StructSize;
        public IntPtr PolicyCallbackData;
        public IntPtr SIPClientData;
        public uint UIChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public IntPtr FileInfoPointer;
        public uint StateAction;
        public IntPtr StateData;
        public string? URLReference;
        public uint ProviderFlags;
        public uint UIContext;

        public WinTrustData(IntPtr fileInfoPointer)
        {
            StructSize = Marshal.SizeOf<WinTrustData>();
            PolicyCallbackData = IntPtr.Zero;
            SIPClientData = IntPtr.Zero;
            UIChoice = 2;
            RevocationChecks = 0;
            UnionChoice = 1;
            FileInfoPointer = fileInfoPointer;
            StateAction = 0;
            StateData = IntPtr.Zero;
            URLReference = null;
            ProviderFlags = 0x00000010 | 0x00000100;
            UIContext = 0;
        }
    }
}
