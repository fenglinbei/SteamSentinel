using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.Core.Inspection;

/// <summary>有界静态载荷还原的单个内存输出条目（严禁加载或执行任何载荷）。</summary>
/// <param name="Bytes">还原后的内存字节内容。</param>
/// <param name="Depth">还原经历的嵌套转换层数（0 表示原始明文）。</param>
/// <param name="TransformChain">经历的静态转换链标识（例如 GZip、Costura、AES-CBC）。</param>
public sealed record UnpackedPayload(byte[] Bytes, int Depth, string TransformChain);

/// <summary>PowerShell/脚本文本有界静态解码展开结果。</summary>
/// <param name="ExpandedText">包含原文及各层静态解码展开片段的归一化文本。</param>
/// <param name="DecodedSegments">逐层提取到的静态解码文本列表。</param>
/// <param name="MaxDepthReached">实际触发的最大嵌套解码深度。</param>
/// <param name="TruncatedByLimit">是否触发 16 MiB 输出或深度上限截断。</param>
public sealed record ScriptExpansionResult(
    string ExpandedText,
    IReadOnlyList<string> DecodedSegments,
    int MaxDepthReached,
    bool TruncatedByLimit);

/// <summary>
/// 纯内存有界静态载荷还原器：
/// 单次输出硬上限 16 MiB、最大递归嵌套深度 3，全程不使用临时文件、不调用 Assembly.Load、不执行任何脚本或程序。
/// </summary>
public static partial class BoundedPayloadUnpacker
{
    /// <summary>单次静态解压/解密/解码输出硬上限（16 MiB）。</summary>
    public const int MaximumOutputBytes = 16 * 1024 * 1024;

    /// <summary>最大允许递归嵌套展开深度（3 层）。</summary>
    public const int MaximumNestingDepth = 3;

    private const int ChunkBytes = 64 * 1024;
    private const int MaximumCandidatesPerLayer = 64;
    private const int MaximumAesKeys = 8;
    private const int MaximumAesIvs = 8;

    [GeneratedRegex(
        @"(?<![A-Za-z0-9_\-])[-/](?:encodedcommand|encodedcomman|encodedcomma|encodedcomm|encodedcom|encodedco|encodedc|encoded|encode|encod|enco|enc|ec)(?:\s*[:=]\s*|\s+)(?:(?<q>['""])(?<data>[A-Za-z0-9+/=\s]{8,2097152})\k<q>|(?<data>[A-Za-z0-9+/]{8,2097152}={0,2}))",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 250)]
    private static partial Regex EncodedCommandRegex();

    [GeneratedRegex(
        @"FromBase64String\s*\(\s*(?<q>['""])(?<data>[A-Za-z0-9+/=\s]{4,2097152})\k<q>\s*\)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 250)]
    private static partial Regex FromBase64StringRegex();

    /// <summary>判断缓冲区头部是否匹配标准 GZip 魔数（1F 8B 08）。</summary>
    public static bool IsGZip(ReadOnlySpan<byte> data) =>
        data.Length >= 10 && data[0] == 0x1F && data[1] == 0x8B && data[2] == 0x08;

    /// <summary>判断资源名是否符合 Costura.Fody 压缩内嵌程序集命名规范。</summary>
    public static bool IsCosturaResourceName(string? resourceName) =>
        !string.IsNullOrWhiteSpace(resourceName) &&
        resourceName.StartsWith("costura.", StringComparison.OrdinalIgnoreCase) &&
        resourceName.EndsWith(".compressed", StringComparison.OrdinalIgnoreCase);

    /// <summary>判断内存字节是否为结构完整的 PE 头部（含 MZ 与 PE\0\0 签名校验）。</summary>
    public static bool IsPortableExecutable(ReadOnlySpan<byte> data)
    {
        if (data.Length < 128 || data[0] != (byte)'M' || data[1] != (byte)'Z')
        {
            return false;
        }

        int peOffset = BinaryPrimitives.ReadInt32LittleEndian(data.Slice(0x3C, sizeof(int)));
        return peOffset >= 0x40 &&
               peOffset <= data.Length - 4 &&
               data[peOffset] == (byte)'P' &&
               data[peOffset + 1] == (byte)'E' &&
               data[peOffset + 2] == 0 &&
               data[peOffset + 3] == 0;
    }

    /// <summary>在纯内存有界流中解压 GZip 数据（输出硬上限 16 MiB）。</summary>
    public static bool TryDecompressGZip(
        ReadOnlySpan<byte> compressed,
        [NotNullWhen(true)] out byte[]? output,
        int maxOutputBytes = MaximumOutputBytes,
        CancellationToken cancellationToken = default)
    {
        output = null;
        if (!IsGZip(compressed) || maxOutputBytes is <= 0 or > MaximumOutputBytes)
        {
            return false;
        }

        try
        {
            using MemoryStream source = new(compressed.ToArray(), writable: false);
            using GZipStream gzip = new(source, CompressionMode.Decompress, leaveOpen: false);
            return TryReadBoundedStream(gzip, maxOutputBytes, out output, cancellationToken);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or NotSupportedException or OverflowException)
        {
            output = null;
            return false;
        }
    }

    /// <summary>在纯内存有界流中解压原始 Deflate 数据（输出硬上限 16 MiB）。</summary>
    public static bool TryDecompressDeflate(
        ReadOnlySpan<byte> compressed,
        [NotNullWhen(true)] out byte[]? output,
        int maxOutputBytes = MaximumOutputBytes,
        CancellationToken cancellationToken = default)
    {
        output = null;
        if (compressed.Length < 2 || maxOutputBytes is <= 0 or > MaximumOutputBytes)
        {
            return false;
        }

        try
        {
            using MemoryStream source = new(compressed.ToArray(), writable: false);
            using DeflateStream deflate = new(source, CompressionMode.Decompress, leaveOpen: false);
            return TryReadBoundedStream(deflate, maxOutputBytes, out output, cancellationToken);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or NotSupportedException or OverflowException)
        {
            output = null;
            return false;
        }
    }

    /// <summary>在纯内存有界流中静态解压 Costura.Fody 压缩资源流（支持 Deflate 与 GZip 容器）。</summary>
    public static bool TryDecompressCostura(
        string? resourceName,
        ReadOnlySpan<byte> compressed,
        [NotNullWhen(true)] out byte[]? output,
        int maxOutputBytes = MaximumOutputBytes,
        CancellationToken cancellationToken = default)
    {
        output = null;
        if (!IsCosturaResourceName(resourceName))
        {
            return false;
        }

        return IsGZip(compressed)
            ? TryDecompressGZip(compressed, out output, maxOutputBytes, cancellationToken)
            : TryDecompressDeflate(compressed, out output, maxOutputBytes, cancellationToken);
    }

    /// <summary>
    /// 在纯内存有界流中执行 AES-CBC / AES-ECB PKCS7 静态解密（输出硬上限 16 MiB）。
    /// 仅接受合法 AES 密钥长度（16/24/32 字节）及 CBC 下的 16 字节 IV。
    /// </summary>
    public static bool TryDecryptAes(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> iv,
        CipherMode mode,
        [NotNullWhen(true)] out byte[]? plaintext,
        PaddingMode padding = PaddingMode.PKCS7,
        int maxOutputBytes = MaximumOutputBytes,
        CancellationToken cancellationToken = default)
    {
        plaintext = null;
        if (maxOutputBytes is <= 0 or > MaximumOutputBytes)
        {
            return false;
        }

        if (key.Length is not (16 or 24 or 32) || mode is not (CipherMode.CBC or CipherMode.ECB))
        {
            return false;
        }

        if (padding is not (PaddingMode.PKCS7 or PaddingMode.None))
        {
            return false;
        }

        if (mode == CipherMode.CBC && iv.Length != 16)
        {
            return false;
        }

        if (ciphertext.Length < 16 || ciphertext.Length % 16 != 0 || ciphertext.Length > maxOutputBytes + 16)
        {
            return false;
        }

        byte[] keyCopy = key.ToArray();
        byte[]? ivCopy = mode == CipherMode.CBC ? iv.ToArray() : null;
        byte[] cipherCopy = ciphertext.ToArray();
        try
        {
            using Aes aes = Aes.Create();
            aes.Mode = mode;
            aes.Padding = padding;
            aes.Key = keyCopy;
            if (ivCopy is not null)
            {
                aes.IV = ivCopy;
            }

            using ICryptoTransform decryptor = aes.CreateDecryptor();
            using MemoryStream input = new(cipherCopy, writable: false);
            using CryptoStream crypto = new(input, decryptor, CryptoStreamMode.Read, leaveOpen: false);
            return TryReadBoundedStream(crypto, maxOutputBytes, out plaintext, cancellationToken);
        }
        catch (Exception ex) when (ex is CryptographicException or InvalidDataException or IOException or NotSupportedException)
        {
            plaintext = null;
            return false;
        }
        finally
        {
            Array.Clear(keyCopy);
            if (ivCopy is not null)
            {
                Array.Clear(ivCopy);
            }

            Array.Clear(cipherCopy);
        }
    }

    /// <summary>
    /// 在最大嵌套深度（3 层）与单次输出上限（16 MiB）约束下，递归静态还原内嵌载荷中的所有候选 PE。
    /// 支持明文 PE、GZip、Deflate、Costura.Fody、静态 XOR 以及静态 Key+IV 的 AES-CBC/AES-ECB。
    /// </summary>
    public static IReadOnlyList<UnpackedPayload> UnpackCandidatePePayloads(
        ReadOnlySpan<byte> input,
        string? resourceName = null,
        bool allowDeflate = false,
        IReadOnlyList<byte[]>? staticByteArrays = null,
        int maxOutputBytes = MaximumOutputBytes,
        int maxDepth = MaximumNestingDepth,
        CancellationToken cancellationToken = default)
    {
        if (input.IsEmpty || maxOutputBytes is <= 0 or > MaximumOutputBytes || maxDepth is <= 0 or > MaximumNestingDepth)
        {
            return [];
        }

        List<UnpackedPayload> results = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        Queue<(byte[] Data, int Depth, string Chain, bool AllowDeflate)> queue = new();

        byte[] initial = input.ToArray();
        if (seen.Add(Hashing.Sha256Bytes(initial)))
        {
            if (IsPortableExecutable(initial))
            {
                results.Add(new(initial, 0, "Plain"));
            }

            queue.Enqueue((initial, 0, string.Empty, allowDeflate || IsCosturaResourceName(resourceName)));
        }

        byte[][] aesKeys = staticByteArrays?
            .Where(arr => arr.Length is 16 or 24 or 32)
            .Take(MaximumAesKeys)
            .ToArray() ?? [];
        byte[][] aesIvs = staticByteArrays?
            .Where(arr => arr.Length == 16)
            .Take(MaximumAesIvs)
            .ToArray() ?? [];
        byte[][] xorKeys = staticByteArrays?
            .Where(arr => arr.Length is >= 2 and <= 256)
            .Take(MaximumCandidatesPerLayer)
            .ToArray() ?? [];

        while (queue.TryDequeue(out var current) && results.Count < MaximumCandidatesPerLayer)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (current.Depth >= maxDepth)
            {
                continue;
            }

            void EnqueueOrCollect(byte[] candidate, string stepLabel, bool nextAllowDeflate)
            {
                string hash = Hashing.Sha256Bytes(candidate);
                if (!seen.Add(hash))
                {
                    return;
                }

                int nextDepth = current.Depth + 1;
                string nextChain = string.IsNullOrEmpty(current.Chain) ? stepLabel : $"{current.Chain}->{stepLabel}";
                if (IsPortableExecutable(candidate))
                {
                    results.Add(new(candidate, nextDepth, nextChain));
                    return;
                }

                if (nextDepth < maxDepth && queue.Count < MaximumCandidatesPerLayer)
                {
                    queue.Enqueue((candidate, nextDepth, nextChain, nextAllowDeflate));
                }
            }

            if (IsGZip(current.Data) &&
                TryDecompressGZip(current.Data, out byte[]? gzOut, maxOutputBytes, cancellationToken))
            {
                EnqueueOrCollect(gzOut, "GZip", nextAllowDeflate: true);
            }
            else if (current.AllowDeflate && !IsPortableExecutable(current.Data) &&
                     TryDecompressDeflate(current.Data, out byte[]? defOut, maxOutputBytes, cancellationToken))
            {
                string label = current.Depth == 0 && IsCosturaResourceName(resourceName) ? "Costura" : "Deflate";
                EnqueueOrCollect(defOut, label, nextAllowDeflate: true);
            }

            if (current.Data.Length <= maxOutputBytes && current.Data.Length >= 2)
            {
                foreach (byte[] key in xorKeys)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    byte b0 = (byte)(current.Data[0] ^ key[0]);
                    byte b1 = (byte)(current.Data[1] ^ key[1]);
                    bool looksLikePe = b0 == (byte)'M' && b1 == (byte)'Z';
                    bool looksLikeGz = b0 == 0x1F && b1 == 0x8B;
                    if (!looksLikePe && !looksLikeGz)
                    {
                        continue;
                    }

                    byte[] xorOut = new byte[current.Data.Length];
                    for (int i = 0; i < current.Data.Length; i++)
                    {
                        xorOut[i] = (byte)(current.Data[i] ^ key[i % key.Length]);
                    }

                    if (IsPortableExecutable(xorOut) || IsGZip(xorOut))
                    {
                        EnqueueOrCollect(xorOut, "XOR", nextAllowDeflate: true);
                    }
                }
            }

            if (current.Data.Length >= 16 && current.Data.Length % 16 == 0 && current.Data.Length <= maxOutputBytes + 16)
            {
                foreach (byte[] key in aesKeys)
                {
                    foreach (byte[] iv in aesIvs)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        if (TryDecryptAes(current.Data, key, iv, CipherMode.CBC, out byte[]? cbcPlain, PaddingMode.PKCS7, maxOutputBytes, cancellationToken) &&
                            (IsPortableExecutable(cbcPlain) || IsGZip(cbcPlain) ||
                             (current.AllowDeflate && TryDecompressDeflate(cbcPlain, out _, maxOutputBytes, cancellationToken))))
                        {
                            EnqueueOrCollect(cbcPlain, "AES-CBC", nextAllowDeflate: true);
                        }
                    }

                    cancellationToken.ThrowIfCancellationRequested();
                    if (TryDecryptAes(current.Data, key, ReadOnlySpan<byte>.Empty, CipherMode.ECB, out byte[]? ecbPlain, PaddingMode.PKCS7, maxOutputBytes, cancellationToken) &&
                        (IsPortableExecutable(ecbPlain) || IsGZip(ecbPlain) ||
                         (current.AllowDeflate && TryDecompressDeflate(ecbPlain, out _, maxOutputBytes, cancellationToken))))
                    {
                        EnqueueOrCollect(ecbPlain, "AES-ECB", nextAllowDeflate: true);
                    }
                }
            }
        }

        return results;
    }

    /// <summary>
    /// 静态有界展开脚本文本或命令行中的 PowerShell `-EncodedCommand`/`-enc`（UTF-16LE Base64）
    /// 与 `FromBase64String("...")` 嵌套编码载荷（最大递归深度 3、单次总输出上限 16 MiB）。
    /// </summary>
    public static ScriptExpansionResult ExpandEncodedScriptText(
        string? text,
        int maxOutputBytes = MaximumOutputBytes,
        int maxDepth = MaximumNestingDepth,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(text))
        {
            return new(string.Empty, [], 0, false);
        }

        int effectiveMaxBytes = Math.Clamp(maxOutputBytes, 1, MaximumOutputBytes);
        int effectiveMaxDepth = Math.Clamp(maxDepth, 1, MaximumNestingDepth);
        string boundedInput = text.Length > effectiveMaxBytes ? text[..effectiveMaxBytes] : text;
        bool truncated = text.Length > effectiveMaxBytes;

        bool mightContainEncoded =
            boundedInput.Contains("FromBase64String", StringComparison.OrdinalIgnoreCase) ||
            boundedInput.Contains("-e", StringComparison.OrdinalIgnoreCase) ||
            boundedInput.Contains("/e", StringComparison.OrdinalIgnoreCase);
        if (!mightContainEncoded)
        {
            return new(boundedInput, [], 0, truncated);
        }

        List<string> decodedSegments = [];
        HashSet<string> seenBase64 = new(StringComparer.Ordinal);
        Queue<(string Source, int Depth)> queue = new();
        queue.Enqueue((boundedInput, 0));

        long totalOutputBytes = Encoding.UTF8.GetByteCount(boundedInput);
        StringBuilder combined = new(boundedInput);
        int maxDepthReached = 0;

        while (queue.TryDequeue(out var current))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (current.Depth >= effectiveMaxDepth)
            {
                continue;
            }

            try
            {
                int matchesAtLayer = 0;
                foreach (Match match in EncodedCommandRegex().Matches(current.Source))
                {
                    if (++matchesAtLayer > MaximumCandidatesPerLayer)
                    {
                        break;
                    }

                    if (TryDecodeMatchedBase64(match.Groups["data"].Value, preferUtf16Le: true, effectiveMaxBytes, cancellationToken, out string? decoded) &&
                        seenBase64.Add(decoded))
                    {
                        if (!TryAppendDecoded(decoded, current.Depth + 1))
                        {
                            truncated = true;
                            break;
                        }
                    }
                }

                if (truncated)
                {
                    break;
                }

                matchesAtLayer = 0;
                foreach (Match match in FromBase64StringRegex().Matches(current.Source))
                {
                    if (++matchesAtLayer > MaximumCandidatesPerLayer)
                    {
                        break;
                    }

                    if (TryDecodeMatchedBase64(match.Groups["data"].Value, preferUtf16Le: false, effectiveMaxBytes, cancellationToken, out string? decoded) &&
                        seenBase64.Add(decoded))
                    {
                        if (!TryAppendDecoded(decoded, current.Depth + 1))
                        {
                            truncated = true;
                            break;
                        }
                    }
                }

                if (truncated)
                {
                    break;
                }
            }
            catch (RegexMatchTimeoutException)
            {
                break;
            }

            bool TryAppendDecoded(string decoded, int nextDepth)
            {
                int addedBytes = Encoding.UTF8.GetByteCount(decoded) + 1;
                if (totalOutputBytes + addedBytes > effectiveMaxBytes)
                {
                    return false;
                }

                totalOutputBytes += addedBytes;
                maxDepthReached = Math.Max(maxDepthReached, nextDepth);
                decodedSegments.Add(decoded);
                combined.Append('\n').Append(decoded);

                if (nextDepth < effectiveMaxDepth &&
                    (decoded.Contains("FromBase64String", StringComparison.OrdinalIgnoreCase) ||
                     decoded.Contains("-e", StringComparison.OrdinalIgnoreCase) ||
                     decoded.Contains("/e", StringComparison.OrdinalIgnoreCase)))
                {
                    queue.Enqueue((decoded, nextDepth));
                }
                else if (nextDepth == effectiveMaxDepth &&
                         (EncodedCommandRegex().IsMatch(decoded) || FromBase64StringRegex().IsMatch(decoded)))
                {
                    truncated = true;
                }

                return true;
            }
        }

        return new(combined.ToString(), decodedSegments, maxDepthReached, truncated);
    }

    private static bool TryDecodeMatchedBase64(
        string rawBase64,
        bool preferUtf16Le,
        int maxOutputBytes,
        CancellationToken cancellationToken,
        [NotNullWhen(true)] out string? decoded)
    {
        decoded = null;
        string cleaned = StripWhitespace(rawBase64);
        if (cleaned.Length < 4 || cleaned.Length % 4 != 0)
        {
            return false;
        }

        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(cleaned);
        }
        catch (FormatException)
        {
            return false;
        }

        try
        {
            if (bytes.Length == 0 || bytes.Length > maxOutputBytes)
            {
                return false;
            }

            if (IsGZip(bytes))
            {
                if (!TryDecompressGZip(bytes, out byte[]? decompressed, maxOutputBytes, cancellationToken))
                {
                    return false;
                }

                try
                {
                    decoded = DecodeScriptBytes(decompressed, preferUtf16Le: false);
                    return !string.IsNullOrWhiteSpace(decoded);
                }
                finally
                {
                    Array.Clear(decompressed);
                }
            }

            decoded = DecodeScriptBytes(bytes, preferUtf16Le);
            return !string.IsNullOrWhiteSpace(decoded);
        }
        finally
        {
            Array.Clear(bytes);
        }
    }

    private static string? DecodeScriptBytes(ReadOnlySpan<byte> bytes, bool preferUtf16Le)
    {
        if (bytes.IsEmpty)
        {
            return null;
        }

        if (preferUtf16Le)
        {
            if ((bytes.Length & 1) == 0)
            {
                string candidate = Encoding.Unicode.GetString(bytes);
                if (LooksLikeReadableText(candidate))
                {
                    return candidate;
                }
            }

            return null;
        }

        if ((bytes.Length & 1) == 0 && bytes.Length >= 2 && (bytes[1] == 0 || HasZeroAtOddIndex(bytes)))
        {
            string utf16 = Encoding.Unicode.GetString(bytes);
            if (LooksLikeReadableText(utf16))
            {
                return utf16;
            }
        }

        try
        {
            string utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(bytes);
            if (LooksLikeReadableText(utf8))
            {
                return utf8;
            }
        }
        catch (DecoderFallbackException)
        {
            // 若非有效 UTF-8，回退尝试 UTF-16LE（如未含 ASCII 高位零字节的中文 Unicode 文本）。
        }

        if ((bytes.Length & 1) == 0)
        {
            string fallbackUtf16 = Encoding.Unicode.GetString(bytes);
            if (LooksLikeReadableText(fallbackUtf16))
            {
                return fallbackUtf16;
            }
        }

        return null;
    }

    private static bool HasZeroAtOddIndex(ReadOnlySpan<byte> bytes)
    {
        int zeroCount = 0;
        int pairs = Math.Min(bytes.Length / 2, 64);
        for (int i = 0; i < pairs; i++)
        {
            if (bytes[i * 2 + 1] == 0)
            {
                zeroCount++;
            }
        }

        return zeroCount > 0 && zeroCount * 2 >= pairs;
    }

    private static bool LooksLikeReadableText(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        int total = 0;
        int controlCount = 0;
        foreach (char ch in text)
        {
            total++;
            if (ch == '\0' || (char.IsControl(ch) && ch is not ('\r' or '\n' or '\t')))
            {
                controlCount++;
            }
        }

        return total > 0 && controlCount == 0;
    }

    private static readonly System.Buffers.SearchValues<char> WhitespaceSearch =
        System.Buffers.SearchValues.Create(" \t\r\n");

    private static string StripWhitespace(string value)
    {
        if (!value.AsSpan().ContainsAny(WhitespaceSearch))
        {
            return value;
        }

        StringBuilder sb = new(value.Length);
        foreach (char ch in value)
        {
            if (!char.IsWhiteSpace(ch))
            {
                sb.Append(ch);
            }
        }

        return sb.ToString();
    }

    private static bool TryReadBoundedStream(
        Stream stream,
        int maxOutputBytes,
        [NotNullWhen(true)] out byte[]? output,
        CancellationToken cancellationToken)
    {
        output = null;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(ChunkBytes);
        using MemoryStream memory = new();
        long total = 0;
        try
        {
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int toRead = (int)Math.Min(buffer.Length, maxOutputBytes - total + 1);
                int read = stream.Read(buffer, 0, toRead);
                if (read == 0)
                {
                    break;
                }

                total += read;
                if (total > maxOutputBytes)
                {
                    return false;
                }

                memory.Write(buffer, 0, read);
            }

            output = memory.ToArray();
            return output.Length > 0;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }
}
