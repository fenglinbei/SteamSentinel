using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Rules;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.Core.Telemetry;

/// <summary>仅打包用户选中的未知闭合载荷，明文样本和 ZIP 始终保留在内存中。</summary>
public static partial class ClosureSampleCollector
{
    public const int MaxSampleCount = 5;
    public const long MaxSingleSampleBytes = 16L * 1024 * 1024;
    public const long MaxTotalRawBytes = 24L * 1024 * 1024;

    [GeneratedRegex(@"\ASS-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}\z", RegexOptions.CultureInvariant)]
    private static partial Regex TicketCodePattern();

    [GeneratedRegex(@"\A(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³]) *(?:\.|\z)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DeviceNamePattern();

    // 与诊断遥测一致，只信任编译期名称和内置规则，不接受报告自称的已知名称。
    private static readonly Lazy<HashSet<string>> KnownFiles = new(() =>
    {
        HashSet<string> names = RuleLoader.LoadEmbedded().KnownProcessNames.ToHashSet(StringComparer.OrdinalIgnoreCase);
        names.UnionWith(["systray.exe", "Application Frame Host.exe", "361.exe", "SteamAlertResident.exe",
            "DeskMateResident.exe", "DeskMate.exe", "SteamIfeoLoader.exe", "SA_Setup.exe", "LnkSetup.exe",
            "sa_watch.ps1", "watchdog.ps1", "sa_updater.ps1", "update.ps1", "sa_launch.ps1", "new.exe",
            "SteamAlertCore.dll", "steamwrap.exe", "DuskHaven.dll", "PWLoader.dll"]);
        return names;
    });

    private static readonly HashSet<string> KnownDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        "%LOCALAPPDATA%", "%APPDATA%", "%USERPROFILE%", "SteamAlertDemo", "DeskMateHost",
        "DeskMate", "WceStudents", "SteamAlertUpdater", "Updater", "cache", "Caches"
    };

    public static IReadOnlyList<ClosureSampleCandidate> ExtractEligibleCandidates(ClosurePreflightSnapshot? snapshot) =>
        FilterCandidates(snapshot, null);

    private static List<ClosureSampleCandidate> FilterCandidates(
        ClosurePreflightSnapshot? snapshot, Dictionary<string, SampleCandidateSkipReason>? rejected)
    {
        List<ClosureSampleCandidate> candidates = [];
        if (snapshot is null) return candidates;
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (ClosureBlockerItem item in snapshot.Blockers)
        {
            if (!TryNormalizePath(item.LocalPath, out string path) || seen.Contains(path)) continue;
            SampleCandidateSkipReason reason = item switch
            {
                { Reason: not ClosureBlockReason.UnknownPayload } => SampleCandidateSkipReason.UnsupportedReason,
                { FileSizeBytes: <= 0 } => SampleCandidateSkipReason.EmptyOrMissing,
                { FileSizeBytes: > MaxSingleSampleBytes } => SampleCandidateSkipReason.TooLarge,
                _ => ValidateLocalPath(path)
            };
            if (reason != SampleCandidateSkipReason.None)
            {
                rejected?.TryAdd(path, reason);
                continue;
            }

            seen.Add(path);
            string fileName = SteamAlertClosurePreflight.SanitizeDisplayFileName(Path.GetFileName(path));
            string safeName = KnownFiles.Value.TryGetValue(fileName, out string? known) ? known :
                fileName.StartsWith("cs_", StringComparison.OrdinalIgnoreCase) ? "cs_[REDACTED]" : "[UNKNOWN_FILE]";
            string code = item.ErrorCode is "closure.resident_unknown_payload" or "closure.embedded_proof_failed"
                ? item.ErrorCode : "closure.other";
            candidates.Add(new(path, MaskPath(path, safeName), safeName, item.FileSizeBytes, item.Sha256, code));
            if (candidates.Count == MaxSampleCount) break;
        }
        return candidates;
    }

    private static string MaskPath(string path, string safeName)
    {
        // 预检会屏蔽用户目录，但自定义盘符路径、目录名和缓存文件名仍可能包含个人信息。
        string masked = SteamAlertClosurePreflight.FormatMaskedDisplayPath(path);
        string? parent = Path.GetDirectoryName(masked);
        string? leaf = Path.GetFileName(parent);
        string directory = leaf is not null && KnownDirectories.TryGetValue(leaf, out string? known)
            ? known : "[UNKNOWN_DIR]";
        string root = masked.Split('\\', 2)[0];
        return root is "%LOCALAPPDATA%" or "%APPDATA%" or "%USERPROFILE%" && root != directory
            ? $@"{root}\{directory}\{safeName}" : $@"{directory}\{safeName}";
    }

    private static bool TryNormalizePath(string? path, out string full)
    {
        full = string.Empty;
        try
        {
            // 在规范化前排除 UNC、设备命名空间、盘符相对路径及备用数据流。
            if (string.IsNullOrWhiteSpace(path) || path.Length <= 3 || !char.IsAsciiLetter(path[0]) ||
                path[1] != ':' || path[2] is not ('\\' or '/') || path.IndexOf(':', 2) >= 0 ||
                !FileScopeSafety.IsLocalFilePath(path)) return false;
            full = Path.GetFullPath(path);
            return !Path.EndsInDirectorySeparator(full) && !full[3..].Split('\\').Any(part =>
                part.EndsWith('.') || part.EndsWith(' ') || DeviceNamePattern().IsMatch(part));
        }
        catch (Exception ex) when (SteamAlertClosurePreflight.ReadFailure(ex)) { return false; }
    }

    private static SampleCandidateSkipReason ValidateLocalPath(string path)
    {
        try
        {
            if (new DriveInfo(Path.GetPathRoot(path)!).DriveType == DriveType.Network)
                return SampleCandidateSkipReason.UnsafePath;
            // 自根目录向下检查，避免先探测交接点的目标。
            if (SteamAlertClosurePreflight.Collector.FirstReparsePoint(path) is not null ||
                Validation.ContainsReparsePoint(path)) return SampleCandidateSkipReason.ReparsePointRejected;
            return ContentDiscovery.IsLocalSafePath(path) ? SampleCandidateSkipReason.None : SampleCandidateSkipReason.UnsafePath;
        }
        catch (Exception ex) when (SteamAlertClosurePreflight.ReadFailure(ex)) { return SampleCandidateSkipReason.Unreadable; }
    }

    public static Task<SampleCollectionResult> CollectAndEncryptAsync(
        ClosurePreflightSnapshot snapshot,
        IReadOnlyList<string> selectedLocalPaths,
        string ticketCode,
        string appVersion,
        RSA? publicKeyOverride = null,
        string? keyIdOverride = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(selectedLocalPaths);
        if (ticketCode is null || !TicketCodePattern().IsMatch(ticketCode))
            throw MessageExceptions.Create(MessageText.Create("V050.Ticket.InvalidTicketCode"),
                text => new ArgumentException(text, nameof(ticketCode)));

        // 在后台线程开始前固定预检与选择，避免界面随后更改集合。
        ClosurePreflightSnapshot frozen = snapshot with { Blockers = snapshot.Blockers.ToArray() };
        string[] selection = selectedLocalPaths.ToArray();
        return Task.Run(() => CollectAndEncrypt(frozen, selection, ticketCode, appVersion,
            publicKeyOverride, keyIdOverride, cancellationToken), cancellationToken);
    }

    private static SampleCollectionResult CollectAndEncrypt(
        ClosurePreflightSnapshot snapshot, string[] selection, string ticketCode, string appVersion,
        RSA? publicKeyOverride, string? keyIdOverride, CancellationToken token)
    {
        Dictionary<string, SampleCandidateSkipReason> rejected = new(StringComparer.OrdinalIgnoreCase);
        var eligible = FilterCandidates(snapshot, rejected).ToDictionary(item => item.LocalPath, StringComparer.OrdinalIgnoreCase);
        List<ClosureSampleCandidate> selected = [];
        List<SkippedSampleItem> skipped = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (string requested in selection)
        {
            token.ThrowIfCancellationRequested();
            // 选择列表只作索引，绝不使用调用方传入的路径打开文件。
            if (!TryNormalizePath(requested, out string path))
                skipped.Add(new("[UNKNOWN_FILE]", SampleCandidateSkipReason.UnsafePath));
            else if (seen.Add(path))
            {
                if (eligible.TryGetValue(path, out ClosureSampleCandidate? candidate)) selected.Add(candidate);
                else skipped.Add(new("[UNKNOWN_FILE]", rejected.GetValueOrDefault(path, SampleCandidateSkipReason.UnsafePath)));
            }
        }

        List<CollectedSampleEntry> entries = [];
        int total = 0;
        // 条目名和清单字段均受限，预留 64 KiB 给清单、局部头和中央目录。固定缓冲区不产生扩容副本。
        int capacity = (int)Math.Min(MaxTotalRawBytes, selected.Sum(item => item.FileSizeBytes)) + 64 * 1024;
        byte[] zipBytes = new byte[capacity];
        try
        {
            using MemoryStream zip = new(zipBytes);
            zip.SetLength(0);
            SamplePackageManifest manifest;
            using (ZipArchive archive = new(zip, ZipArchiveMode.Create, leaveOpen: true))
            {
                foreach (ClosureSampleCandidate candidate in selected)
                {
                    token.ThrowIfCancellationRequested();
                    if (candidate.FileSizeBytes > MaxTotalRawBytes - total)
                    {
                        skipped.Add(new(candidate.MaskedPath, SampleCandidateSkipReason.TotalBudgetExceeded));
                        continue;
                    }

                    byte[] content = new byte[checked((int)candidate.FileSizeBytes)];
                    try
                    {
                        SampleCandidateSkipReason reason = ReadVerified(candidate, content, token, out string sha256);
                        if (reason != SampleCandidateSkipReason.None)
                        {
                            skipped.Add(new(candidate.MaskedPath, reason));
                            continue;
                        }

                        string name = $"files/{entries.Count:D2}.bin";
                        string? fingerprint = TryFingerprint(content);
                        using Stream entry = archive.CreateEntry(name, CompressionLevel.NoCompression).Open();
                        entry.Write(content);
                        entries.Add(new(name, sha256, content.Length, candidate.MaskedPath, candidate.SanitizedFileName,
                            nameof(ClosureBlockReason.UnknownPayload), candidate.ClosureErrorCode, fingerprint));
                        total += content.Length;
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(content);
                    }
                }

                if (entries.Count == 0)
                {
                    var reasons = skipped.Select(item => item.Reason).Distinct().DefaultIfEmpty(SampleCandidateSkipReason.EmptyOrMissing);
                    throw MessageExceptions.Create(
                        MessageText.Create("V054.Sample.AllSkipped", string.Join(", ", reasons)),
                        text => new InvalidOperationException(text));
                }

                string version = Version.TryParse(appVersion, out Version? parsed) ? parsed.ToString() : ProductInfo.Version;
                manifest = new(1, ticketCode, version, DateTimeOffset.UtcNow, entries.ToArray());
                using Stream json = archive.CreateEntry("manifest.json", CompressionLevel.NoCompression).Open();
                JsonSerializer.Serialize(json, manifest, JsonSerializerOptions.Web);
            }

            token.ThrowIfCancellationRequested();
            byte[] envelope = SampleEnvelopeCrypto.EncryptAndCompress(zipBytes.AsSpan(0, (int)zip.Length), publicKeyOverride, keyIdOverride);
            token.ThrowIfCancellationRequested();
            return new(envelope, manifest, skipped.ToArray(), total);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(zipBytes);
        }
    }

    private static string? TryFingerprint(byte[] content)
    {
        // 只对已验证的内存副本做离线聚类，不把解析结果用作安全判定。
        try
        {
            using MemoryStream input = new(content, writable: false);
            return ManagedCodeFingerprint.TryCompute(input, out var fingerprint) ? fingerprint?.CodeSha256 : null;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException) { return null; }
    }

    private static SampleCandidateSkipReason ReadVerified(
        ClosureSampleCandidate candidate, byte[] content, CancellationToken token, out string sha256)
    {
        sha256 = string.Empty;
        try
        {
            string path = candidate.LocalPath;
            SampleCandidateSkipReason reason = ValidateLocalPath(path);
            if (reason != SampleCandidateSkipReason.None) return reason;
            using SafeFileHandle handle = OpenSample(LocalNativePath.Encode(path), out bool shared);
            if (handle.IsInvalid)
                return Marshal.GetLastPInvokeError() is 2 or 3
                    ? SampleCandidateSkipReason.EmptyOrMissing : SampleCandidateSkipReason.Unreadable;
            reason = ValidateHandle(handle, path);
            if (reason != SampleCandidateSkipReason.None) return reason;

            using FileStream input = new(handle, FileAccess.Read, bufferSize: 1, isAsync: false);
            long length = input.Length;
            if (length == 0) return SampleCandidateSkipReason.EmptyOrMissing;
            if (length > MaxSingleSampleBytes) return SampleCandidateSkipReason.TooLarge;
            if (length != content.Length) return SampleCandidateSkipReason.HashChanged;

            sha256 = ReadAndHash(input, content, token);
            if (!string.IsNullOrEmpty(candidate.ExpectedSha256))
            {
                if (!sha256.Equals(candidate.ExpectedSha256, StringComparison.OrdinalIgnoreCase))
                    return SampleCandidateSkipReason.HashChanged;
            }
            else if (shared)
            {
                // 宽共享允许并发写入。没有预检哈希时，在同一句柄上重读并确认两次内容一致。
                input.Seek(0, SeekOrigin.Begin);
                if (!sha256.Equals(ReadAndHash(input, content, token), StringComparison.Ordinal))
                    return SampleCandidateSkipReason.HashChanged;
            }

            if (input.Length != length) return SampleCandidateSkipReason.HashChanged;
            return ValidateHandle(handle, path);
        }
        catch (EndOfStreamException) { return SampleCandidateSkipReason.HashChanged; }
        catch (Exception ex) when (SteamAlertClosurePreflight.ReadFailure(ex)) { return SampleCandidateSkipReason.Unreadable; }
    }

    private static string ReadAndHash(FileStream input, byte[] content, CancellationToken token)
    {
        const int chunkSize = 64 * 1024;
        for (int offset = 0; offset < content.Length; offset += chunkSize)
        {
            token.ThrowIfCancellationRequested();
            input.ReadExactly(content.AsSpan(offset, Math.Min(chunkSize, content.Length - offset)));
        }
        return Hashing.Sha256Bytes(content);
    }

    private static SafeFileHandle OpenSample(string nativePath, out bool shared)
    {
        const uint genericRead = 0x80000000, openExisting = 3, openReparsePoint = 0x00200000;
        const int sharingViolation = 32;
        SafeFileHandle Open(FileShare share) =>
            CreateFileW(nativePath, genericRead, share, IntPtr.Zero, openExisting, openReparsePoint, IntPtr.Zero);

        SafeFileHandle handle = Open(FileShare.Read);
        shared = handle.IsInvalid && Marshal.GetLastPInvokeError() == sharingViolation;
        if (!shared) return handle;
        handle.Dispose();
        return Open(FileShare.ReadWrite | FileShare.Delete);
    }

    private static SampleCandidateSkipReason ValidateHandle(SafeFileHandle handle, string path)
    {
        const uint fileTypeDisk = 1;
        const int fileAttributeTagInfo = 9;
        if (GetFileType(handle) != fileTypeDisk) return SampleCandidateSkipReason.NotDiskFile;
        if (!GetFileInformationByHandleEx(handle, fileAttributeTagInfo, out AttributeTag info, (uint)Marshal.SizeOf<AttributeTag>()))
            return SampleCandidateSkipReason.Unreadable;
        if ((info.Attributes & FileAttributes.ReparsePoint) != 0) return SampleCandidateSkipReason.ReparsePointRejected;
        if ((info.Attributes & FileAttributes.Directory) != 0) return SampleCandidateSkipReason.NotDiskFile;

        char[] buffer = new char[32768];
        uint count = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Length, 0);
        if (count == 0 || count >= buffer.Length) return SampleCandidateSkipReason.UnsafePath;
        string final = new(buffer, 0, (int)count);
        if (final.StartsWith(@"\\?\", StringComparison.Ordinal)) final = final[4..];
        if (!path.Equals(final, StringComparison.OrdinalIgnoreCase)) return SampleCandidateSkipReason.UnsafePath;
        return ValidateLocalPath(final);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AttributeTag
    {
        public FileAttributes Attributes;
        public uint ReparseTag;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share, IntPtr security,
        uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetFileType(SafeFileHandle handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int infoClass, out AttributeTag info, uint size);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, [Out] char[] path, uint capacity, uint flags);
}
