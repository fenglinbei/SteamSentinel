using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using SteamSentinel.Core.Reporting;

namespace SteamSentinel.Core.Telemetry;

/// <summary>SSSMPL1 样本信封。整数使用大端序，指纹为证书 SHA-1 的原始 20 字节。</summary>
public static class SampleEnvelopeCrypto
{
    public const int FormatVersion = 1;
    public const int MaximumEnvelopeBytes = 16 * 1024 * 1024;
    public const int MaximumDecompressedBytes = 32 * 1024 * 1024;
    public static ReadOnlySpan<byte> MagicBytes => "SSSMPL1\0"u8;

    private const int WrappedKeyStart = 32;
    private const int MinimumWrappedKeyBytes = 128;
    private const int MaximumWrappedKeyBytes = 1024;
    private const int NonceBytes = DiagnosticEnvelopeCrypto.AesNonceSizeBytes;
    private const int TagBytes = DiagnosticEnvelopeCrypto.AesTagSizeBytes;
    private const int FixedHeaderBytes = WrappedKeyStart + NonceBytes + TagBytes + sizeof(uint);

    /// <summary>仅核验结构与长度，密钥标识和完整头部的真实性由解密时的认证标签保证。</summary>
    public static bool TryValidateHeader(
        ReadOnlySpan<byte> envelopeBytes,
        out string keyIdHex,
        out int wrappedKeyOffset,
        out int wrappedKeyLength,
        out int nonceOffset,
        out int tagOffset,
        out int ciphertextOffset,
        out int ciphertextLength)
    {
        keyIdHex = string.Empty;
        wrappedKeyOffset = wrappedKeyLength = nonceOffset = tagOffset = ciphertextOffset = ciphertextLength = 0;
        if (envelopeBytes.Length <= FixedHeaderBytes + MinimumWrappedKeyBytes ||
            envelopeBytes.Length > MaximumEnvelopeBytes ||
            !envelopeBytes.StartsWith(MagicBytes) ||
            BinaryPrimitives.ReadUInt16BigEndian(envelopeBytes[8..]) != FormatVersion)
            return false;

        int wrapped = BinaryPrimitives.ReadUInt16BigEndian(envelopeBytes[30..]);
        int header = FixedHeaderBytes + wrapped;
        if (wrapped is < MinimumWrappedKeyBytes or > MaximumWrappedKeyBytes ||
            envelopeBytes.Length <= header ||
            BinaryPrimitives.ReadUInt32BigEndian(envelopeBytes[(header - sizeof(uint))..]) != envelopeBytes.Length - header)
            return false;

        keyIdHex = Convert.ToHexString(envelopeBytes[10..30]);
        wrappedKeyOffset = WrappedKeyStart;
        wrappedKeyLength = wrapped;
        nonceOffset = WrappedKeyStart + wrapped;
        tagOffset = nonceOffset + NonceBytes;
        ciphertextOffset = header;
        ciphertextLength = envelopeBytes.Length - header;
        return true;
    }

    public static byte[] EncryptAndCompress(
        ReadOnlySpan<byte> plainBytes,
        RSA? publicKeyOverride = null,
        string? keyIdOverride = null)
    {
        if (plainBytes.IsEmpty)
            throw MessageExceptions.Create(MessageText.Create("V050.Telemetry.PayloadEmpty"),
                text => new ArgumentException(text, nameof(plainBytes)));

        using RSA? embedded = publicKeyOverride is null ? DiagnosticEnvelopeCrypto.LoadEmbeddedPublicKey() : null;
        RSA key = publicKeyOverride ?? embedded!;
        string keyId = keyIdOverride ?? (publicKeyOverride is null
            ? DiagnosticEnvelopeCrypto.PinnedCertificateThumbprint
            : Convert.ToHexString(SHA1.HashData(key.ExportSubjectPublicKeyInfo())));
        if (!DiagnosticEnvelopeCrypto.IsValidKeyId(keyId) ||
            (publicKeyOverride is null && !keyId.Equals(DiagnosticEnvelopeCrypto.PinnedCertificateThumbprint, StringComparison.OrdinalIgnoreCase)))
            throw InvalidEnvelope();

        Span<byte> dek = stackalloc byte[DiagnosticEnvelopeCrypto.AesKeySizeBytes];
        byte[] compressed = [];
        try
        {
            RandomNumberGenerator.Fill(dek);
            byte[] wrapped = key.Encrypt(dek, RSAEncryptionPadding.OaepSHA256);
            if (wrapped.Length is < MinimumWrappedKeyBytes or > MaximumWrappedKeyBytes)
                throw InvalidEnvelope();

            int header = FixedHeaderBytes + wrapped.Length;
            // 固定容量，避免扩容时遗留未擦除的压缩明文副本。
            int capacity = Math.Min(MaximumEnvelopeBytes - header,
                BrotliEncoder.GetMaxCompressedLength(Math.Min(plainBytes.Length, MaximumEnvelopeBytes)));
            compressed = new byte[capacity];
            int length = Compress(plainBytes, compressed);
            byte[] envelope = new byte[header + length];
            MagicBytes.CopyTo(envelope);
            BinaryPrimitives.WriteUInt16BigEndian(envelope.AsSpan(8), FormatVersion);
            Convert.FromHexString(keyId).CopyTo(envelope, 10);
            BinaryPrimitives.WriteUInt16BigEndian(envelope.AsSpan(30), (ushort)wrapped.Length);
            wrapped.CopyTo(envelope, WrappedKeyStart);
            int nonceOffset = WrappedKeyStart + wrapped.Length;
            int tagOffset = nonceOffset + NonceBytes;
            Span<byte> nonce = envelope.AsSpan(nonceOffset, NonceBytes);
            RandomNumberGenerator.Fill(nonce);
            BinaryPrimitives.WriteUInt32BigEndian(envelope.AsSpan(header - sizeof(uint)), (uint)length);
            using AesGcm aes = new(dek, TagBytes);
            aes.Encrypt(nonce, compressed.AsSpan(0, length), envelope.AsSpan(header),
                envelope.AsSpan(tagOffset, TagBytes), AssociatedData(envelope, tagOffset));
            return envelope;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(compressed);
        }
    }

    public static byte[] DecryptAndDecompress(
        ReadOnlySpan<byte> envelopeBytes,
        RSA privateKey,
        string? expectedKeyId = null,
        int maximumDecompressedBytes = MaximumDecompressedBytes)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumDecompressedBytes);
        if (!TryValidateHeader(envelopeBytes, out string keyId, out int wrappedKeyOffset, out int wrappedKeyLength,
                out int nonceOffset, out int tagOffset, out int ciphertextOffset, out int ciphertextLength) ||
            (expectedKeyId is not null && !keyId.Equals(expectedKeyId, StringComparison.OrdinalIgnoreCase)))
            throw InvalidEnvelope();

        byte[] dek = privateKey.Decrypt(envelopeBytes.Slice(wrappedKeyOffset, wrappedKeyLength), RSAEncryptionPadding.OaepSHA256);
        byte[] compressed = [];
        try
        {
            if (dek.Length != DiagnosticEnvelopeCrypto.AesKeySizeBytes)
                throw InvalidEnvelope();
            compressed = new byte[ciphertextLength];
            using AesGcm aes = new(dek, TagBytes);
            aes.Decrypt(envelopeBytes.Slice(nonceOffset, NonceBytes), envelopeBytes[ciphertextOffset..],
                envelopeBytes.Slice(tagOffset, TagBytes), compressed, AssociatedData(envelopeBytes, tagOffset));
            return Decompress(compressed, Math.Min(maximumDecompressedBytes, MaximumDecompressedBytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(compressed);
        }
    }

    // AAD 拼接 [0, 44 + W) 和 [60 + W, 64 + W)，只跳过标签本身。
    private static byte[] AssociatedData(ReadOnlySpan<byte> envelope, int tagOffset)
    {
        byte[] aad = new byte[tagOffset + sizeof(uint)];
        envelope[..tagOffset].CopyTo(aad);
        envelope.Slice(tagOffset + TagBytes, sizeof(uint)).CopyTo(aad.AsSpan(tagOffset));
        return aad;
    }

    private static int Compress(ReadOnlySpan<byte> plainBytes, byte[] destination)
    {
        using MemoryStream output = new(destination);
        try
        {
            using (BrotliStream brotli = new(output, CompressionLevel.Optimal, leaveOpen: true))
                brotli.Write(plainBytes);
            return checked((int)output.Position);
        }
        catch (NotSupportedException)
        {
            // 固定缓冲区无法再容纳数据，拒绝生成超出线上预算的信封。
            throw MessageExceptions.Create(MessageText.Create("V050.Ticket.EnvelopeTooLarge", MaximumEnvelopeBytes / 1024),
                text => new InvalidDataException(text));
        }
    }

    private static byte[] Decompress(ReadOnlySpan<byte> compressed, int limit)
    {
        byte[] temporary = new byte[limit];
        try
        {
            using BrotliDecoder decoder = new();
            OperationStatus status = decoder.Decompress(compressed, temporary, out int consumed, out int written);
            if (status == OperationStatus.DestinationTooSmall)
                throw MessageExceptions.Create(MessageText.Create("V050.Telemetry.DecompressedLimitExceeded", limit),
                    text => new InvalidDataException(text));
            if (status != OperationStatus.Done || consumed != compressed.Length || written == 0)
                throw MessageExceptions.Create(MessageText.Create("V050.Telemetry.EnvelopeInvalid"),
                    text => new InvalidDataException(text));
            return temporary.AsSpan(0, written).ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(temporary);
        }
    }

    private static CryptographicException InvalidEnvelope() =>
        MessageExceptions.Create(MessageText.Create("V050.Telemetry.EnvelopeInvalid"), text => new CryptographicException(text));
}
