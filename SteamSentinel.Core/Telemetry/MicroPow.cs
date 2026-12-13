using System.Buffers.Text;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using SteamSentinel.Core.Reporting;

namespace SteamSentinel.Core.Telemetry;

/// <summary>
/// 轻量级工作量证明（MicroPow）求解与核验工具。
/// 规则：求无符号十进制或十六进制 nonce 字符串，使 SHA256(UTF8($"{challenge}:{nonce}"))
/// 从第 0 字节最高位起连续至少包含 difficultyBits 个零比特。
/// </summary>
public static class MicroPow
{
    /// <summary>默认 PoW 难度位数（18 bits，约 26 万次 SHA-256，耗时约数十毫秒）。</summary>
    public const int DefaultDifficultyBits = 18;

    /// <summary>允许求解的最大难度位数，防止误传超大值导致长期阻塞。</summary>
    public const int MaximumSolveDifficultyBits = 32;

    /// <summary>SHA-256 摘要长度对应的最大难度位数。</summary>
    public const int MaximumVerifyDifficultyBits = 256;

    private const int MaximumChallengeLength = 256;
    private const int MaximumNonceLength = 64;

    /// <summary>
    /// 在客户端求解满足指定难度位数的无符号十进制 nonce 字符串。
    /// </summary>
    public static string Solve(
        string challenge,
        int difficultyBits = DefaultDifficultyBits,
        CancellationToken ct = default)
    {
        ValidateChallenge(challenge);
        if (difficultyBits < 1 || difficultyBits > MaximumSolveDifficultyBits)
        {
            throw MessageExceptions.Create(
                MessageText.Create("V050.Telemetry.PowDifficultyOutOfRange", difficultyBits, 1, MaximumSolveDifficultyBits),
                msg => new ArgumentOutOfRangeException(nameof(difficultyBits), difficultyBits, msg));
        }

        byte[] challengeUtf8 = Encoding.UTF8.GetBytes(challenge);
        int prefixLength = challengeUtf8.Length + 1;
        // ulong 最大十进制为 20 字符，预分配单块缓冲区避免循环中反复分配内存。
        byte[] buffer = new byte[prefixLength + 24];
        challengeUtf8.CopyTo(buffer, 0);
        buffer[challengeUtf8.Length] = (byte)':';

        Span<byte> hash = stackalloc byte[32];
        ulong counter = 0;

        while (true)
        {
            if ((counter & 0xFFFUL) == 0)
            {
                ct.ThrowIfCancellationRequested();
            }

            if (!Utf8Formatter.TryFormat(counter, buffer.AsSpan(prefixLength), out int written))
            {
                throw new InvalidOperationException("Failed to format MicroPow nonce.");
            }

            SHA256.HashData(buffer.AsSpan(0, prefixLength + written), hash);
            if (HasLeadingZeroBits(hash, difficultyBits))
            {
                return Encoding.ASCII.GetString(buffer, prefixLength, written);
            }

            counter++;
        }
    }

    /// <summary>
    /// 核验给定的 challenge 与 nonce 是否满足至少 difficultyBits 个连续前导零比特要求。
    /// </summary>
    public static bool Verify(string challenge, string nonce, int difficultyBits = DefaultDifficultyBits)
    {
        if (!IsValidChallenge(challenge) || !IsValidNonce(nonce))
        {
            return false;
        }

        if (difficultyBits < 1 || difficultyBits > MaximumVerifyDifficultyBits)
        {
            return false;
        }

        int inputLength = challenge.Length + 1 + nonce.Length;
        Span<byte> input = inputLength <= 512
            ? stackalloc byte[inputLength]
            : new byte[inputLength];

        Encoding.ASCII.GetBytes(challenge, input);
        input[challenge.Length] = (byte)':';
        Encoding.ASCII.GetBytes(nonce, input[(challenge.Length + 1)..]);

        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(input, hash);
        return HasLeadingZeroBits(hash, difficultyBits);
    }

    /// <summary>统计 SHA-256 摘要从字节 0 最高位算起的连续零比特数。</summary>
    public static int CountLeadingZeroBits(ReadOnlySpan<byte> hash)
    {
        int totalZeroBits = 0;
        for (int i = 0; i < hash.Length; i++)
        {
            byte value = hash[i];
            if (value == 0)
            {
                totalZeroBits += 8;
                continue;
            }

            totalZeroBits += BitOperations.LeadingZeroCount((uint)value) - 24;
            break;
        }

        return totalZeroBits;
    }

    private static bool HasLeadingZeroBits(ReadOnlySpan<byte> hash, int difficultyBits) =>
        CountLeadingZeroBits(hash) >= difficultyBits;

    private static void ValidateChallenge(string challenge)
    {
        if (!IsValidChallenge(challenge))
        {
            throw MessageExceptions.Create(
                MessageText.Create("V050.Telemetry.PowChallengeInvalid"),
                msg => new ArgumentException(msg, nameof(challenge)));
        }
    }

    private static bool IsValidChallenge(string? challenge)
    {
        if (string.IsNullOrEmpty(challenge) || challenge.Length > MaximumChallengeLength)
        {
            return false;
        }

        foreach (char c in challenge)
        {
            // challenge 要求为不含冒号与控制/空白字符的可见 ASCII 令牌。
            if (c < 0x21 || c > 0x7E || c == ':')
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsValidNonce(string? nonce)
    {
        if (string.IsNullOrEmpty(nonce) || nonce.Length > MaximumNonceLength)
        {
            return false;
        }

        foreach (char c in nonce)
        {
            if (!char.IsAsciiHexDigit(c))
            {
                return false;
            }
        }

        return true;
    }
}
