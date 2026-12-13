using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using SteamSentinel.Core.Reporting;

namespace SteamSentinel.Core.Telemetry;

/// <summary>
/// 诊断上报混合加密信封契约（SSDIAG1）。
/// 与 CloudHub 服务端及离线解密脚本共享精确的 camelCase 字段名。
/// </summary>
public sealed record DiagnosticEnvelope(
    [property: JsonPropertyName("magic")] string Magic,
    [property: JsonPropertyName("keyId")] string KeyId,
    [property: JsonPropertyName("wrappedKeyBase64")] string WrappedKeyBase64,
    [property: JsonPropertyName("nonceBase64")] string NonceBase64,
    [property: JsonPropertyName("tagBase64")] string TagBase64,
    [property: JsonPropertyName("ciphertextBase64")] string CiphertextBase64);

/// <summary>
/// 诊断遥测载荷压缩与混合加密工具。
/// 采用 Brotli 最佳压缩 + AES-256-GCM 随机对称密钥加密 + RSA-OAEP-SHA256 密钥封装，
/// 仅在本地持有内置公钥证书（通过固定 40 位 SHA-1 指纹防篡改校验），绝不写入或打包任何私钥。
/// </summary>
public static class DiagnosticEnvelopeCrypto
{
    /// <summary>SSDIAG1 协议魔数标识。</summary>
    public const string Magic = "SSDIAG1";

    /// <summary>内置诊断接收公钥证书在程序集内的清单资源名。</summary>
    public const string EmbeddedCertificateResourceName = "SteamSentinel.Core.Telemetry.diagnostic-upload.cer";

    /// <summary>内置诊断接收公钥证书的固定 40 位大写 HEX 指纹（Thumbprint）。</summary>
    public const string PinnedCertificateThumbprint = "EE3E1622F3DF3F21BC6CF55327545276A617E0CB";

    /// <summary>内置生产证书要求的最小 RSA 密钥长度（4096 位）。</summary>
    public const int EmbeddedRsaKeySizeBits = 4096;

    /// <summary>测试或自定义密钥允许的最小 RSA 密钥长度（2048 位）。</summary>
    public const int MinimumRsaKeySizeBits = 2048;

    /// <summary>AES-256-GCM 对称密钥字节长度。</summary>
    public const int AesKeySizeBytes = 32;

    /// <summary>AES-256-GCM Nonce 字节长度。</summary>
    public const int AesNonceSizeBytes = 12;

    /// <summary>AES-256-GCM 认证标签字节长度。</summary>
    public const int AesTagSizeBytes = 16;

    /// <summary>解密解压时允许的最大明文 JSON 字节上限（16 MiB），用于防范压缩炸弹。</summary>
    public const int MaximumDecompressedBytes = 16 * 1024 * 1024;

    private static readonly JsonSerializerOptions EnvelopeJsonOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        WriteIndented = false,
        MaxDepth = 16,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    /// <summary>
    /// 加载内置诊断接收 X.509 公钥证书，并强制核验其指纹与 4096 位 RSA 公钥强度。
    /// </summary>
    public static X509Certificate2 LoadEmbeddedCertificate()
    {
        using Stream source = typeof(DiagnosticEnvelopeCrypto).Assembly
            .GetManifestResourceStream(EmbeddedCertificateResourceName)
            ?? throw MessageExceptions.Create(
                MessageText.Create("V050.Telemetry.CertNotFound"),
                msg => new CryptographicException(msg));

        using MemoryStream buffer = new();
        source.CopyTo(buffer);
        X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(buffer.ToArray());
        try
        {
            if (!string.Equals(certificate.Thumbprint, PinnedCertificateThumbprint, StringComparison.Ordinal))
            {
                throw MessageExceptions.Create(
                    MessageText.Create("V050.Telemetry.CertThumbprintMismatch"),
                    msg => new CryptographicException(msg));
            }

            using RSA? rsa = certificate.GetRSAPublicKey();
            if (rsa is null || rsa.KeySize < EmbeddedRsaKeySizeBits)
            {
                throw MessageExceptions.Create(
                    MessageText.Create("V050.Telemetry.CertPublicKeyInvalid", EmbeddedRsaKeySizeBits),
                    msg => new CryptographicException(msg));
            }

            return certificate;
        }
        catch
        {
            certificate.Dispose();
            throw;
        }
    }

    /// <summary>加载内置诊断接收 RSA-4096 公钥实例（调用方负责释放）。</summary>
    public static RSA LoadEmbeddedPublicKey()
    {
        using X509Certificate2 certificate = LoadEmbeddedCertificate();
        return certificate.GetRSAPublicKey()
            ?? throw MessageExceptions.Create(
                MessageText.Create("V050.Telemetry.CertPublicKeyInvalid", EmbeddedRsaKeySizeBits),
                msg => new CryptographicException(msg));
    }

    /// <summary>使用 Brotli Optimal 级别压缩 UTF-8 JSON 明文载荷。</summary>
    public static byte[] CompressBrotli(ReadOnlySpan<byte> utf8Json)
    {
        if (utf8Json.IsEmpty)
        {
            throw MessageExceptions.Create(
                MessageText.Create("V050.Telemetry.PayloadEmpty"),
                msg => new ArgumentException(msg, nameof(utf8Json)));
        }

        using MemoryStream output = new();
        using (BrotliStream brotli = new(output, CompressionLevel.Optimal, leaveOpen: true))
        {
            brotli.Write(utf8Json);
        }

        return output.ToArray();
    }

    /// <summary>使用受限内存缓冲区解压 Brotli 数据流，防止恶意压缩炸弹导致内存耗尽。</summary>
    public static byte[] DecompressBrotli(
        ReadOnlySpan<byte> compressedBytes,
        int maximumDecompressedBytes = MaximumDecompressedBytes)
    {
        if (compressedBytes.IsEmpty)
        {
            throw MessageExceptions.Create(
                MessageText.Create("V050.Telemetry.EnvelopeInvalid"),
                msg => new InvalidDataException(msg));
        }

        if (maximumDecompressedBytes <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumDecompressedBytes));
        }

        using MemoryStream input = new(compressedBytes.ToArray());
        using BrotliStream brotli = new(input, CompressionMode.Decompress);
        using MemoryStream output = new();
        byte[] chunk = new byte[16 * 1024];
        long total = 0;

        while (true)
        {
            int read = brotli.Read(chunk, 0, chunk.Length);
            if (read == 0)
            {
                break;
            }

            total += read;
            if (total > maximumDecompressedBytes)
            {
                throw MessageExceptions.Create(
                    MessageText.Create("V050.Telemetry.DecompressedLimitExceeded", maximumDecompressedBytes),
                    msg => new InvalidDataException(msg));
            }

            output.Write(chunk, 0, read);
        }

        return output.ToArray();
    }

    /// <summary>
    /// 将脱敏后的 UTF-8 JSON 载荷执行 Brotli 压缩并封装为 SSDIAG1 混合加密信封。
    /// 默认使用内置公钥证书及固定指纹；测试场景可传入临时 RSA 公钥与自定义 KeyId。
    /// </summary>
    public static DiagnosticEnvelope EncryptAndCompress(
        ReadOnlySpan<byte> utf8Json,
        RSA? publicKeyOverride = null,
        string? keyIdOverride = null)
    {
        if (utf8Json.IsEmpty)
        {
            throw MessageExceptions.Create(
                MessageText.Create("V050.Telemetry.PayloadEmpty"),
                msg => new ArgumentException(msg, nameof(utf8Json)));
        }

        RSA? ownedPublicKey = null;
        RSA encryptionKey;
        string keyId;

        if (publicKeyOverride is null)
        {
            if (!string.IsNullOrWhiteSpace(keyIdOverride) &&
                !string.Equals(keyIdOverride.Trim(), PinnedCertificateThumbprint, StringComparison.OrdinalIgnoreCase))
            {
                throw MessageExceptions.Create(
                    MessageText.Create("V050.Telemetry.CertThumbprintMismatch"),
                    msg => new CryptographicException(msg));
            }

            ownedPublicKey = LoadEmbeddedPublicKey();
            encryptionKey = ownedPublicKey;
            keyId = PinnedCertificateThumbprint;
        }
        else
        {
            if (publicKeyOverride.KeySize < MinimumRsaKeySizeBits)
            {
                throw MessageExceptions.Create(
                    MessageText.Create("V050.Telemetry.CertPublicKeyInvalid", MinimumRsaKeySizeBits),
                    msg => new CryptographicException(msg));
            }

            encryptionKey = publicKeyOverride;
            keyId = string.IsNullOrWhiteSpace(keyIdOverride)
                ? ComputeRsaKeyId(publicKeyOverride)
                : NormalizeAndValidateKeyId(keyIdOverride);
        }

        try
        {
            byte[] compressed = CompressBrotli(utf8Json);
            byte[] dek = new byte[AesKeySizeBytes];
            byte[] nonce = new byte[AesNonceSizeBytes];
            byte[] tag = new byte[AesTagSizeBytes];
            byte[] ciphertext = new byte[compressed.Length];

            try
            {
                RandomNumberGenerator.Fill(dek);
                RandomNumberGenerator.Fill(nonce);

                using (AesGcm aes = new(dek, AesTagSizeBytes))
                {
                    aes.Encrypt(nonce, compressed, ciphertext, tag);
                }

                byte[] wrappedKey = encryptionKey.Encrypt(dek, RSAEncryptionPadding.OaepSHA256);

                return new DiagnosticEnvelope(
                    Magic: Magic,
                    KeyId: keyId,
                    WrappedKeyBase64: Convert.ToBase64String(wrappedKey),
                    NonceBase64: Convert.ToBase64String(nonce),
                    TagBase64: Convert.ToBase64String(tag),
                    CiphertextBase64: Convert.ToBase64String(ciphertext));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(dek);
                CryptographicOperations.ZeroMemory(compressed);
            }
        }
        finally
        {
            ownedPublicKey?.Dispose();
        }
    }

    /// <summary>使用指定的 RSA 私钥解封 SSDIAG1 加密信封并解压还原 UTF-8 JSON 明文。</summary>
    public static byte[] DecryptAndDecompress(DiagnosticEnvelope envelope, RSA privateKey) =>
        DecryptAndDecompress(envelope, privateKey, expectedKeyId: null, maximumDecompressedBytes: MaximumDecompressedBytes);

    /// <summary>
    /// 使用指定的 RSA 私钥解封 SSDIAG1 加密信封并解压还原 UTF-8 JSON 明文，
    /// 可选强制校验预期 KeyId 与解压后最大字节数限制。
    /// </summary>
    public static byte[] DecryptAndDecompress(
        DiagnosticEnvelope envelope,
        RSA privateKey,
        string? expectedKeyId,
        int maximumDecompressedBytes = MaximumDecompressedBytes)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ArgumentNullException.ThrowIfNull(privateKey);

        if (!string.Equals(envelope.Magic, Magic, StringComparison.Ordinal) ||
            !IsValidKeyId(envelope.KeyId))
        {
            throw MessageExceptions.Create(
                MessageText.Create("V050.Telemetry.EnvelopeInvalid"),
                msg => new CryptographicException(msg));
        }

        if (!string.IsNullOrWhiteSpace(expectedKeyId) &&
            !string.Equals(envelope.KeyId, expectedKeyId.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            throw MessageExceptions.Create(
                MessageText.Create("V050.Telemetry.CertThumbprintMismatch"),
                msg => new CryptographicException(msg));
        }

        if (!TryDecodeBase64(envelope.WrappedKeyBase64, out byte[] wrappedKey) ||
            !TryDecodeBase64(envelope.NonceBase64, out byte[] nonce) ||
            !TryDecodeBase64(envelope.TagBase64, out byte[] tag) ||
            !TryDecodeBase64(envelope.CiphertextBase64, out byte[] ciphertext) ||
            wrappedKey.Length == 0 ||
            nonce.Length != AesNonceSizeBytes ||
            tag.Length != AesTagSizeBytes ||
            ciphertext.Length == 0)
        {
            throw MessageExceptions.Create(
                MessageText.Create("V050.Telemetry.EnvelopeInvalid"),
                msg => new CryptographicException(msg));
        }

        byte[]? dek = null;
        byte[] compressed = new byte[ciphertext.Length];
        try
        {
            dek = privateKey.Decrypt(wrappedKey, RSAEncryptionPadding.OaepSHA256);
            if (dek.Length != AesKeySizeBytes)
            {
                throw MessageExceptions.Create(
                    MessageText.Create("V050.Telemetry.EnvelopeInvalid"),
                    msg => new CryptographicException(msg));
            }

            using (AesGcm aes = new(dek, AesTagSizeBytes))
            {
                aes.Decrypt(nonce, ciphertext, tag, compressed);
            }

            return DecompressBrotli(compressed, maximumDecompressedBytes);
        }
        finally
        {
            if (dek is not null)
            {
                CryptographicOperations.ZeroMemory(dek);
            }

            CryptographicOperations.ZeroMemory(compressed);
        }
    }

    /// <summary>将加密信封序列化为与 CloudHub 完全一致的 camelCase JSON。</summary>
    public static string SerializeEnvelope(DiagnosticEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        return JsonSerializer.Serialize(envelope, EnvelopeJsonOptions);
    }

    /// <summary>反序列化并结构校验 SSDIAG1 JSON 字符串。</summary>
    public static DiagnosticEnvelope DeserializeEnvelope(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            throw MessageExceptions.Create(
                MessageText.Create("V050.Telemetry.EnvelopeInvalid"),
                msg => new InvalidDataException(msg));
        }

        DiagnosticEnvelope? envelope = JsonSerializer.Deserialize<DiagnosticEnvelope>(json, EnvelopeJsonOptions);
        if (envelope is null ||
            !string.Equals(envelope.Magic, Magic, StringComparison.Ordinal) ||
            !IsValidKeyId(envelope.KeyId))
        {
            throw MessageExceptions.Create(
                MessageText.Create("V050.Telemetry.EnvelopeInvalid"),
                msg => new CryptographicException(msg));
        }

        return envelope;
    }

    /// <summary>判断字符串是否为有效的 40 位大写 HEX KeyId（证书 SHA-1 指纹）。</summary>
    public static bool IsValidKeyId(string? keyId) =>
        keyId is { Length: 40 } && keyId.All(Uri.IsHexDigit);

    private static string ComputeRsaKeyId(RSA rsa)
    {
        byte[] spki = rsa.ExportSubjectPublicKeyInfo();
        byte[] sha1 = SHA1.HashData(spki);
        return Convert.ToHexString(sha1);
    }

    private static string NormalizeAndValidateKeyId(string keyId)
    {
        string normalized = keyId.Trim().ToUpperInvariant();
        if (!IsValidKeyId(normalized))
        {
            throw MessageExceptions.Create(
                MessageText.Create("V050.Telemetry.EnvelopeInvalid"),
                msg => new ArgumentException(msg, nameof(keyId)));
        }

        return normalized;
    }

    private static bool TryDecodeBase64(string? text, out byte[] bytes)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            bytes = [];
            return false;
        }

        try
        {
            bytes = Convert.FromBase64String(text);
            return true;
        }
        catch (FormatException)
        {
            bytes = [];
            return false;
        }
    }
}
