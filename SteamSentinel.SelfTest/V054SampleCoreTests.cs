using System.Buffers.Binary;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Telemetry;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    private const string V054CoreTicket = "SS-2345-ABCD";
    private const string V054CoreKeyId = "0123456789ABCDEF0123456789ABCDEF01234567";

    private static async Task TestV054SampleCoreAsync(string root)
    {
        using RSA rsa = RSA.Create(2048);
        TestV054SampleEnvelope(rsa);
        string work = Path.Combine(root, "v054-samples-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(work);
        try
        {
            TestV054CandidateFilter(work);
            await TestV054SamplePackageAsync(work, rsa);
            await TestV054SampleReparsePointsAsync(work, rsa);
            await TestV054SampleBudgetsAsync(work, rsa);
        }
        finally
        {
            Directory.Delete(work, recursive: true);
        }
    }

    private static void TestV054SampleEnvelope(RSA rsa)
    {
        byte[] plain = "v054 样本信封往返测试"u8.ToArray();
        byte[] production = SampleEnvelopeCrypto.EncryptAndCompress(plain);
        Check("V054 内置证书固定指纹与 RSA-4096 封装长度",
            SampleEnvelopeCrypto.TryValidateHeader(production, out string pinned, out _, out int wrapped, out _, out _, out _, out _) &&
            pinned == "EE3E1622F3DF3F21BC6CF55327545276A617E0CB" &&
            pinned == DiagnosticEnvelopeCrypto.PinnedCertificateThumbprint && wrapped == 512 &&
            V020Throws<CryptographicException>(() => SampleEnvelopeCrypto.EncryptAndCompress(plain, keyIdOverride: V054CoreKeyId)));

        byte[] envelope = SampleEnvelopeCrypto.EncryptAndCompress(plain, rsa, V054CoreKeyId);
        bool valid = SampleEnvelopeCrypto.TryValidateHeader(envelope, out string keyId, out int keyOffset, out int keyLength,
            out int nonceOffset, out int tagOffset, out int cipherOffset, out int cipherLength);
        Check("V054 SSSMPL1 魔数、大端版本、原始指纹、头部边界和密文长度",
            valid && envelope.AsSpan(0, 8).SequenceEqual("SSSMPL1\0"u8) &&
            BinaryPrimitives.ReadUInt16BigEndian(envelope.AsSpan(8)) == 1 &&
            envelope.AsSpan(10, 20).SequenceEqual(Convert.FromHexString(V054CoreKeyId)) && keyId == V054CoreKeyId &&
            BinaryPrimitives.ReadUInt16BigEndian(envelope.AsSpan(30)) == 256 &&
            keyOffset == 32 && keyLength == 256 && nonceOffset == 288 && tagOffset == 300 && cipherOffset == 320 &&
            cipherLength > 0 && cipherLength == envelope.Length - cipherOffset &&
            BinaryPrimitives.ReadUInt32BigEndian(envelope.AsSpan(316)) == cipherLength);
        Check("V054 SSSMPL1 往返、精确解压上限和随机化",
            SampleEnvelopeCrypto.DecryptAndDecompress(envelope, rsa, keyId, plain.Length).SequenceEqual(plain) &&
            !SampleEnvelopeCrypto.EncryptAndCompress(plain, rsa, keyId).SequenceEqual(envelope));

        // 独立拼接协议指定的 AAD，避免加解密实现同时漏掉某段而往返测试仍通过。
        byte[] aad = [.. envelope.AsSpan(0, 44 + keyLength), .. envelope.AsSpan(60 + keyLength, 4)];
        byte[] dek = rsa.Decrypt(envelope.AsSpan(32, keyLength), RSAEncryptionPadding.OaepSHA256);
        byte[] brotli = new byte[cipherLength];
        try
        {
            using AesGcm aes = new(dek, 16);
            aes.Decrypt(envelope.AsSpan(32 + keyLength, 12), envelope.AsSpan(64 + keyLength),
                envelope.AsSpan(44 + keyLength, 16), brotli, aad);
            byte[] restored = new byte[plain.Length];
            Check("V054 独立核验 RSA-OAEP-SHA256、AES-256-GCM、AAD 与 Brotli 数据",
                dek.Length == 32 && aad.Length == 48 + keyLength &&
                BrotliDecoder.TryDecompress(brotli, restored, out int size) && size == plain.Length && restored.SequenceEqual(plain));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(brotli);
        }

        foreach ((string field, int offset) in new (string, int)[]
        {
            ("Magic", 0), ("Version", 9), ("KeyId", 10), ("WrappedKeyLength", 31), ("WrappedKey", keyOffset),
            ("Nonce", nonceOffset), ("Tag", tagOffset), ("CiphertextLength", cipherOffset - 1), ("Ciphertext", cipherOffset)
        })
        {
            byte[] damaged = (byte[])envelope.Clone();
            damaged[offset] ^= 1;
            Check($"V054 SSSMPL1 拒绝篡改 {field}",
                V020Throws<CryptographicException>(() => SampleEnvelopeCrypto.DecryptAndDecompress(damaged, rsa)));
        }
        Check("V054 SSSMPL1 拒绝多余尾字节、截断、错误的预期指纹及非法覆盖指纹",
            V020Throws<CryptographicException>(() => SampleEnvelopeCrypto.DecryptAndDecompress([.. envelope, 0], rsa)) &&
            V020Throws<CryptographicException>(() => SampleEnvelopeCrypto.DecryptAndDecompress(envelope.AsSpan(0, envelope.Length - 1), rsa)) &&
            V020Throws<CryptographicException>(() => SampleEnvelopeCrypto.DecryptAndDecompress(envelope, rsa, pinned)) &&
            V020Throws<CryptographicException>(() => SampleEnvelopeCrypto.EncryptAndCompress(plain, rsa, "bad-id")));

        static bool HeaderAccepted(int w, uint c, int length)
        {
            byte[] data = new byte[length];
            "SSSMPL1\0"u8.CopyTo(data);
            BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(8), 1);
            BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(30), (ushort)w);
            BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(60 + w), c);
            return SampleEnvelopeCrypto.TryValidateHeader(data, out _, out _, out _, out _, out _, out _, out _);
        }

        Check("V054 SSSMPL1 封装长度 128 至 1024，拒绝空密文与长度溢出",
            HeaderAccepted(128, 1, 193) && HeaderAccepted(1024, 1, 1089) && !HeaderAccepted(127, 2, 193) &&
            !HeaderAccepted(1025, 1, 1090) && !HeaderAccepted(256, 0, 320) && !HeaderAccepted(256, uint.MaxValue, 321) &&
            !SampleEnvelopeCrypto.TryValidateHeader([], out _, out _, out _, out _, out _, out _, out _));
        const int max = 16 * 1024 * 1024;
        Check("V054 SSSMPL1 头部严格限制信封总长 16 MiB",
            HeaderAccepted(256, max - 320, max) && !HeaderAccepted(256, max + 1 - 320, max + 1));
        byte[] random = RandomNumberGenerator.GetBytes(max);
        Check("V054 加密拒绝压缩后仍超出 16 MiB 的信封",
            V020Throws<InvalidDataException>(() => SampleEnvelopeCrypto.EncryptAndCompress(random, rsa)));

        byte[] bomb = SampleEnvelopeCrypto.EncryptAndCompress(new byte[32 * 1024 * 1024 + 1], rsa);
        Check("V054 拒绝 Brotli 解压炸弹，调用方只能收紧 32 MiB 上限",
            V020Throws<InvalidDataException>(() => SampleEnvelopeCrypto.DecryptAndDecompress(envelope, rsa, maximumDecompressedBytes: plain.Length - 1)) &&
            V020Throws<InvalidDataException>(() => SampleEnvelopeCrypto.DecryptAndDecompress(bomb, rsa)) &&
            V020Throws<InvalidDataException>(() => SampleEnvelopeCrypto.DecryptAndDecompress(bomb, rsa, maximumDecompressedBytes: int.MaxValue)));
    }

    private static ClosureBlockerItem V054SampleBlocker(string path, long size, string? sha256 = null) =>
        new("不可信的显示路径", path, "不可信的文件名", ClosureBlockReason.UnknownPayload,
            "closure.resident_unknown_payload", false, false, false, size, sha256,
            new(false, 0, [], false, [], "NotPE", "<16KB"));

    private static ClosurePreflightSnapshot V054SampleSnapshot(params ClosureBlockerItem[] items) =>
        new(true, "closure.resident_unknown_payload", items, [], [], DateTimeOffset.UtcNow);

    private static void TestV054CandidateFilter(string work)
    {
        string cache = Path.Combine(work, "CS_PrivateUser_1234.dat");
        string known = Path.Combine(work, "DeskMateResident.exe");
        var snapshot = V054SampleSnapshot(
            V054SampleBlocker("", 1), V054SampleBlocker("relative.exe", 1),
            V054SampleBlocker(@"\\server\share\payload.exe", 1), V054SampleBlocker("//server/share/payload.exe", 1),
            V054SampleBlocker(@"\\?\C:\payload.exe", 1), V054SampleBlocker(@"\\.\PhysicalDrive0", 1),
            V054SampleBlocker(Path.Combine(work, "NUL.txt"), 1), V054SampleBlocker(cache + ":stream", 1),
            V054SampleBlocker(Path.Combine(work, "zero"), 0), V054SampleBlocker(Path.Combine(work, "negative"), -1),
            V054SampleBlocker(Path.Combine(work, "oversize"), 16L * 1024 * 1024 + 1),
            V054SampleBlocker(Path.Combine(work, "denied"), 1) with { Reason = ClosureBlockReason.AccessDenied },
            V054SampleBlocker(cache, 1), V054SampleBlocker(cache.ToLowerInvariant(), 2),
            V054SampleBlocker(known, 16L * 1024 * 1024), V054SampleBlocker(Path.Combine(work, "SteamAlertCore.dll"), 9),
            V054SampleBlocker(Path.Combine(work, "private@example.invalid"), 1),
            V054SampleBlocker(Path.Combine(work, "fifth"), 1), V054SampleBlocker(Path.Combine(work, "sixth"), 1));
        var candidates = ClosureSampleCollector.ExtractEligibleCandidates(snapshot);
        Check("V054 候选仅限本地安全的未知载荷、长度 1 至 16 MiB、规范化去重且最多五项",
            ClosureSampleCollector.ExtractEligibleCandidates(null).Count == 0 &&
            candidates.Select(item => item.LocalPath).SequenceEqual(
                [cache, known, Path.Combine(work, "SteamAlertCore.dll"), Path.Combine(work, "private@example.invalid"),
                    Path.Combine(work, "fifth")], StringComparer.OrdinalIgnoreCase) &&
            candidates[0].FileSizeBytes == 1 && candidates[1].FileSizeBytes == ClosureSampleCollector.MaxSingleSampleBytes);
        Check("V054 候选屏蔽未知缓存和个人文件名，保留已登记的恶意文件名",
            candidates.Select(item => item.SanitizedFileName).SequenceEqual(
                ["cs_[REDACTED]", "DeskMateResident.exe", "SteamAlertCore.dll", "[UNKNOWN_FILE]", "[UNKNOWN_FILE]"]) &&
            candidates.All(item => !item.MaskedPath.Contains("Private", StringComparison.OrdinalIgnoreCase) &&
                !item.MaskedPath.Contains(work, StringComparison.OrdinalIgnoreCase)));
    }

    private static Task<SampleCollectionResult> V054Collect(
        ClosurePreflightSnapshot snapshot, RSA rsa, params string[] paths) =>
        ClosureSampleCollector.CollectAndEncryptAsync(snapshot, paths, V054CoreTicket, "0.5.4", rsa, V054CoreKeyId);

    private static async Task<bool> V054AllSkippedAsync(
        ClosurePreflightSnapshot snapshot, RSA rsa, string path, SampleCandidateSkipReason reason)
    {
        try
        {
            await V054Collect(snapshot, rsa, path);
            return false;
        }
        catch (InvalidOperationException ex)
        {
            return ex.Message.Contains(reason.ToString(), StringComparison.Ordinal) &&
                !ex.Message.Contains(path, StringComparison.OrdinalIgnoreCase);
        }
    }

    private static async Task TestV054SamplePackageAsync(string work, RSA rsa)
    {
        const string user = "V054UserCanary";
        const string host = "V054MachineCanary";
        const string steamId = "76561198887766554";
        const string email = "v054.canary@example.invalid";
        string directory = Path.Combine(work, "Users", user, "AppData", "Local", host, "DeskMate");
        Directory.CreateDirectory(directory);
        string managed = Path.Combine(directory, "SteamAlertCore.dll");
        string cache = Path.Combine(directory, $"cs_{user} {steamId}.dat");
        string changed = Path.Combine(directory, "private.exe");
        string outside = Path.Combine(work, "not-selected.txt");
        byte[] pe = V053BuildFingerprintFixturePe("V054Sample", "v054.dll", "inert-v054", 54, useSub: false);
        byte[] data = "inert sample"u8.ToArray();
        File.WriteAllBytes(managed, pe);
        File.WriteAllBytes(cache, data);
        File.WriteAllBytes(changed, data);
        File.WriteAllText(outside, "must never be collected");
        string hash = Hashing.Sha256Bytes(data);
        var snapshot = V054SampleSnapshot(
            V054SampleBlocker(managed, pe.Length, Hashing.Sha256Bytes(pe).ToLowerInvariant()),
            V054SampleBlocker(cache, data.Length) with { DisplayPath = cache, FileName = email, ErrorCode = email },
            V054SampleBlocker(changed, data.Length, hash));
        File.WriteAllBytes(changed, new byte[data.Length]);
        Check("V054 预检后同长度替换触发 HashChanged，全跳过异常含原因码且不含原始路径",
            await V054AllSkippedAsync(snapshot, rsa, changed, SampleCandidateSkipReason.HashChanged));
        Check("V054 拒绝读取快照以外的真实文件和伪造的相对跳转路径",
            await V054AllSkippedAsync(snapshot, rsa, outside, SampleCandidateSkipReason.UnsafePath) &&
            await V054AllSkippedAsync(snapshot, rsa, Path.Combine(work, "Users", "..", Path.GetFileName(outside)),
                SampleCandidateSkipReason.UnsafePath));
        Check("V054 非法工单短码（含尾部换行、易混字符、小写或前后空格）全部拒绝",
            new[] { "", "SS-2345-ABCD\n", "SS-0123-ABCD", "SS-2345-IOAB", "ss-2345-abcd", " SS-2345-ABCD", "SS-2345-ABCD " }
                .All(code => V020Throws<ArgumentException>(() =>
                    ClosureSampleCollector.CollectAndEncryptAsync(snapshot, [managed], code, "0.5.4", rsa))));
        Check("V054 已取消的采集不生成样本包",
            await V020ThrowsAsync<OperationCanceledException>(() => ClosureSampleCollector.CollectAndEncryptAsync(
                snapshot, [managed], V054CoreTicket, "0.5.4", rsa, cancellationToken: new CancellationToken(true))));

        // 写句柄迫使采集器走宽共享回退；缓存候选没有预检哈希，必须在同一句柄上复读。
        using FileStream writer = new(cache, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
        SampleCollectionResult result = await V054Collect(snapshot, rsa, outside, managed, changed, cache, managed);
        Check("V054 已选路径去重、跳过越界和已篡改样本、宽共享复读保留合格样本",
            result.TotalRawBytes == pe.Length + data.Length && result.Manifest.Samples.Count == 2 &&
            result.SkippedItems.Select(item => item.Reason).SequenceEqual(
                [SampleCandidateSkipReason.UnsafePath, SampleCandidateSkipReason.HashChanged]));
        Check("V054 托管样本提取离线代码指纹，普通样本解析失败不影响入包",
            ManagedCodeFingerprint.TryCompute(pe, out var fingerprint) && fingerprint is not null &&
            result.Manifest.Samples[0].ManagedCodeFingerprint == fingerprint.CodeSha256 &&
            result.Manifest.Samples[1].ManagedCodeFingerprint is null);

        byte[] zipBytes = SampleEnvelopeCrypto.DecryptAndDecompress(result.EnvelopeBytes, rsa, V054CoreKeyId);
        try
        {
            using MemoryStream input = new(zipBytes, writable: false);
            using ZipArchive archive = new(input, ZipArchiveMode.Read);
            Check("V054 无压缩 ZIP 仅含清单与编号条目，条目名不含路径、原名或用户名",
                archive.Entries.Select(entry => entry.FullName).Order(StringComparer.Ordinal)
                    .SequenceEqual(["files/00.bin", "files/01.bin", "manifest.json"]) &&
                archive.Entries.All(entry => entry.CompressedLength == entry.Length));
            using Stream json = archive.GetEntry("manifest.json")!.Open();
            using JsonDocument document = JsonDocument.Parse(json);
            JsonElement root = document.RootElement;
            JsonElement samples = root.GetProperty("samples");
            JsonElement first = samples[0], second = samples[1];
            Check("V054 清单使用 camelCase，工单、版本、时间、摘要、大小与闭合原因一致",
                root.GetProperty("schemaVersion").GetInt32() == 1 && root.GetProperty("ticketCode").GetString() == V054CoreTicket &&
                root.GetProperty("appVersion").GetString() == "0.5.4" &&
                root.GetProperty("createdAtUtc").GetDateTimeOffset() == result.Manifest.CreatedAtUtc &&
                samples.GetArrayLength() == 2 && first.GetProperty("entryName").GetString() == "files/00.bin" &&
                first.GetProperty("sanitizedFileName").GetString() == "SteamAlertCore.dll" &&
                first.GetProperty("managedCodeFingerprint").GetString() == fingerprint?.CodeSha256 &&
                first.GetProperty("closureReason").GetString() == "UnknownPayload" &&
                first.GetProperty("closureErrorCode").GetString() == "closure.resident_unknown_payload" &&
                second.GetProperty("entryName").GetString() == "files/01.bin" &&
                second.GetProperty("sha256").GetString() == hash && second.GetProperty("sizeBytes").GetInt64() == data.Length &&
                second.GetProperty("managedCodeFingerprint").ValueKind == JsonValueKind.Null);
            string manifestText = root.GetRawText();
            Check("V054 清单中未知 cs_* 与自定义目录、用户名、主机名、SteamID 及邮箱零泄露",
                second.GetProperty("sanitizedFileName").GetString() == "cs_[REDACTED]" &&
                second.GetProperty("maskedPath").GetString()!.EndsWith(@"DeskMate\cs_[REDACTED]", StringComparison.Ordinal) &&
                second.GetProperty("closureErrorCode").GetString() == "closure.other" &&
                !new[] { user, host, steamId, email, Path.GetFileName(work), "localPath", "expectedSha256" }
                    .Any(value => manifestText.Contains(value, StringComparison.OrdinalIgnoreCase)) &&
                result.Manifest.Samples.All(sample => !Path.IsPathFullyQualified(sample.MaskedPath)));
            foreach (CollectedSampleEntry sample in result.Manifest.Samples)
            {
                using Stream entry = archive.GetEntry(sample.EntryName)!.Open();
                Check($"V054 {sample.EntryName} 归档字节与已验证的 SHA-256 一致",
                    Convert.ToHexString(SHA256.HashData(entry)) == sample.Sha256);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(zipBytes);
        }
    }

    private static async Task TestV054SampleReparsePointsAsync(string work, RSA rsa)
    {
        string real = Directory.CreateDirectory(Path.Combine(work, "target")).FullName;
        string target = Path.Combine(real, "sample.bin");
        File.WriteAllBytes(target, [54]);
        string junction = Directory.CreateDirectory(Path.Combine(work, "junction")).FullName;
        string child = Path.Combine(junction, "sample.bin");
        var snapshot = V054SampleSnapshot(V054SampleBlocker(child, 1));
        V020RecoverySetJunction(junction, real);
        try
        {
            Check("V054 拒绝祖先目录交接点，即使目标是可读的普通文件",
                ClosureSampleCollector.ExtractEligibleCandidates(snapshot).Count == 0 &&
                await V054AllSkippedAsync(snapshot, rsa, child, SampleCandidateSkipReason.ReparsePointRejected));
        }
        finally
        {
            Directory.Delete(junction, recursive: false);
        }

        string link = Path.Combine(work, "symlink.bin");
        snapshot = V054SampleSnapshot(V054SampleBlocker(link, 1));
        try
        {
            File.CreateSymbolicLink(link, target);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException || (ex is IOException && (ex.HResult & 0xffff) == 1314))
        {
            Skip("V054 当前账户没有创建文件符号链接的权限，目录交接点检查已执行");
            return;
        }
        try
        {
            Check("V054 采集拒绝文件符号链接",
                ClosureSampleCollector.ExtractEligibleCandidates(snapshot).Count == 0 &&
                await V054AllSkippedAsync(snapshot, rsa, link, SampleCandidateSkipReason.ReparsePointRejected));
        }
        finally
        {
            File.Delete(link);
        }
    }

    private static async Task TestV054SampleBudgetsAsync(string work, RSA rsa)
    {
        const int mib = 1024 * 1024;
        string first = Path.Combine(work, "first.bin");
        string second = Path.Combine(work, "second.bin");
        string extra = Path.Combine(work, "extra.bin");
        using (FileStream stream = File.Create(first)) stream.SetLength(16 * mib);
        using (FileStream stream = File.Create(second)) stream.SetLength(8 * mib);
        File.WriteAllBytes(extra, [1]);
        var snapshot = V054SampleSnapshot(V054SampleBlocker(first, 16 * mib), V054SampleBlocker(second, 8 * mib),
            V054SampleBlocker(extra, 1));
        SampleCollectionResult result = await V054Collect(snapshot, rsa, first, second, extra);
        Check("V054 单文件 16 MiB、总计 24 MiB 恰好允许，多一个字节即跳过",
            result.TotalRawBytes == 24 * mib && result.Manifest.Samples.Count == 2 &&
            result.SkippedItems is [{ Reason: SampleCandidateSkipReason.TotalBudgetExceeded }]);

        using (FileStream stream = File.Create(first)) stream.SetLength(16 * mib + 1);
        using (File.Create(second)) { }
        File.Delete(extra);
        Check("V054 打开后重新核验真实大小，拒绝增大到超限、变空或缺失的文件",
            await V054AllSkippedAsync(snapshot, rsa, first, SampleCandidateSkipReason.TooLarge) &&
            await V054AllSkippedAsync(snapshot, rsa, second, SampleCandidateSkipReason.EmptyOrMissing) &&
            await V054AllSkippedAsync(snapshot, rsa, extra, SampleCandidateSkipReason.EmptyOrMissing));
    }
}
