using System.Security;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;
using CoreValidation = SteamSentinel.Core.Utilities.Validation;

namespace SteamSentinel.App.Services;

/// <summary>
/// 跨重启闭合等待状态的本地原子持久化存储。
/// 默认落盘至 %LOCALAPPDATA%\SteamSentinel\pending-closure-wait.json，
/// 读取阶段对缺失、损坏、超限或字段非法容错返回 null，写入阶段严格 fail-closed 并采用临时文件覆盖改名。
/// </summary>
public sealed partial class PendingClosureWaitStore
{
    /// <summary>落盘 JSON 文件允许的最大字节上限（128 KiB，预留长路径与确诊子集双存空间）。</summary>
    internal const int MaximumFileBytes = 128 * 1024;

    private const int CurrentSchemaVersion = 1;
    private const int MaximumBlockerPaths = 256;
    private const int MaximumIntendedTargetKeys = 2048;
    private const int MaximumPathLength = 2048;
    private const int MaximumRuleVersionLength = 64;

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true,
        AllowTrailingCommas = false,
        ReadCommentHandling = JsonCommentHandling.Disallow,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 8,
        Converters = { new JsonStringEnumConverter() }
    };

    [GeneratedRegex(@"^SS-[A-Z0-9]{4}-[A-Z0-9]{4}$", RegexOptions.CultureInvariant)]
    private static partial Regex TicketCodeRegex();

    /// <summary>默认持久化文件路径（%LOCALAPPDATA%\SteamSentinel\pending-closure-wait.json）。</summary>
    internal static string DefaultPath => Path.Combine(AppPaths.UserStateRoot, "pending-closure-wait.json");

    /// <summary>初始化跨重启等待状态存储（支持传入测试隔离文件路径）。</summary>
    public PendingClosureWaitStore(string? filePath = null)
    {
        FilePath = string.IsNullOrWhiteSpace(filePath)
            ? DefaultPath
            : Path.GetFullPath(filePath);
    }

    /// <summary>当前存储实例绑定的目标 JSON 文件路径。</summary>
    public string FilePath { get; }

    /// <summary>
    /// 读取并严格校验等待记录；文件缺失、超限、JSON 损坏或任一字段非法时一律返回 null 且不抛出异常。
    /// </summary>
    public PendingClosureWaitRecord? Load()
    {
        try
        {
            if (!IsSafeLocalFilePath(FilePath))
            {
                return null;
            }

            using FileStream stream = new(FilePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            SteamSentinel.Core.Remediation.FileScopeSafety.ValidateHandlePath(stream.SafeFileHandle, Path.GetFullPath(FilePath));
            byte[] buffer = new byte[MaximumFileBytes + 1];
            int count = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            if (count <= 0 || count > MaximumFileBytes)
            {
                return null;
            }

            ReadOnlySpan<byte> payloadSpan = StripUtf8Bom(buffer.AsSpan(0, count));
            if (!HasNoDuplicateJsonProperties(payloadSpan))
            {
                return null;
            }

            PersistedPendingClosureWaitRecord? dto =
                JsonSerializer.Deserialize<PersistedPendingClosureWaitRecord>(payloadSpan, JsonOptions);
            if (dto is null || dto.SchemaVersion != CurrentSchemaVersion)
            {
                return null;
            }

            PendingClosureWaitRecord candidate = new(
                TicketCode: dto.TicketCode ?? string.Empty,
                BlockerLocalPaths: dto.BlockerLocalPaths is null ? [] : dto.BlockerLocalPaths.ToArray(),
                BlockerDisplayPaths: dto.BlockerDisplayPaths is null ? [] : dto.BlockerDisplayPaths.ToArray(),
                IntendedTargetKeys: dto.IntendedTargetKeys is null ? [] : dto.IntendedTargetKeys.ToArray(),
                BaseRuleVersion: dto.BaseRuleVersion ?? string.Empty,
                StartedAtUtc: dto.StartedAtUtc,
                PollAttemptCount: dto.PollAttemptCount,
                NextPollAtUtc: dto.NextPollAtUtc,
                Resolution: dto.Resolution,
                ResolvedRuleVersion: dto.ResolvedRuleVersion,
                ConfirmedMalwarePaths: dto.ConfirmedMalwarePaths is null ? null : dto.ConfirmedMalwarePaths.ToArray(),
                PreserveEmptySelection: dto.PreserveEmptySelection);

            return TryValidateRecord(candidate, out _) ? candidate : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException
            or JsonException or InvalidDataException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    /// <summary>
    /// 校验并通过同目录临时文件 + 落盘刷写 + 覆盖改名原子写入等待记录；
    /// 字段非法时直接抛出 <see cref="InvalidDataException"/>。
    /// </summary>
    public void Save(PendingClosureWaitRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);

        if (!TryValidateRecord(record, out string? validationError))
        {
            throw new InvalidDataException(validationError ?? DisplayText.Get("V053.ClosureWait.InvalidRecord"));
        }

        string effectivePath = EnsureSafeLocalFilePath(FilePath);

        PersistedPendingClosureWaitRecord dto = new()
        {
            SchemaVersion = CurrentSchemaVersion,
            TicketCode = record.TicketCode,
            BlockerLocalPaths = record.BlockerLocalPaths.ToList(),
            BlockerDisplayPaths = record.BlockerDisplayPaths.ToList(),
            IntendedTargetKeys = record.IntendedTargetKeys.ToList(),
            BaseRuleVersion = record.BaseRuleVersion,
            StartedAtUtc = record.StartedAtUtc,
            PollAttemptCount = record.PollAttemptCount,
            NextPollAtUtc = record.NextPollAtUtc,
            Resolution = record.Resolution,
            ResolvedRuleVersion = record.ResolvedRuleVersion,
            ConfirmedMalwarePaths = record.ConfirmedMalwarePaths?.ToList(),
            PreserveEmptySelection = record.PreserveEmptySelection
        };

        byte[] utf8Bytes = Utf8NoBom.GetBytes(JsonSerializer.Serialize(dto, JsonOptions));
        if (utf8Bytes.Length > MaximumFileBytes)
        {
            throw new InvalidDataException(DisplayText.Get("V053.ClosureWait.InvalidRecord"));
        }

        string directory = Path.GetDirectoryName(effectivePath)
            ?? throw new IOException(DisplayText.Format("V050.Network.UnsafeLocalPath", effectivePath));
        EnsureSafeLocalDirectory(directory);
        string parentIdentity = SteamSentinel.Core.Remediation.FileScopeSafety.CaptureIdentity(directory, directory: true);

        string temporary = effectivePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (FileStream stream = new(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                SteamSentinel.Core.Remediation.FileScopeSafety.ValidateHandlePath(stream.SafeFileHandle, temporary);
                stream.Write(utf8Bytes);
                stream.Flush(flushToDisk: true);
            }

            // 覆盖改名前后复核父目录 FileId 身份与目标非重解析点，防止按名检查与移动之间目录被替换。
            if (!IsSafeLocalFilePath(effectivePath) ||
                !string.Equals(parentIdentity, SteamSentinel.Core.Remediation.FileScopeSafety.CaptureIdentity(directory, directory: true), StringComparison.OrdinalIgnoreCase))
            {
                throw new IOException(DisplayText.Format("V050.Network.UnsafeLocalPath", effectivePath));
            }

            File.Move(temporary, effectivePath, overwrite: true);
            if (!string.Equals(parentIdentity, SteamSentinel.Core.Remediation.FileScopeSafety.CaptureIdentity(directory, directory: true), StringComparison.OrdinalIgnoreCase))
            {
                throw new IOException(DisplayText.Format("V050.Network.UnsafeLocalPath", effectivePath));
            }
        }
        finally
        {
            if (File.Exists(temporary))
            {
                try { File.Delete(temporary); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    /// <summary>幂等删除本地持久化等待状态文件。</summary>
    public void Clear()
    {
        if (!IsSafeLocalFilePath(FilePath))
        {
            return;
        }

        try
        {
            string full = Path.GetFullPath(FilePath);
            string? directory = Path.GetDirectoryName(full);
            if (string.IsNullOrWhiteSpace(directory) || !Directory.Exists(directory))
            {
                return;
            }

            string parentIdentity = SteamSentinel.Core.Remediation.FileScopeSafety.CaptureIdentity(directory, directory: true);
            if (IsSafeLocalFilePath(full) &&
                string.Equals(parentIdentity, SteamSentinel.Core.Remediation.FileScopeSafety.CaptureIdentity(directory, directory: true), StringComparison.OrdinalIgnoreCase) &&
                File.Exists(full))
            {
                File.Delete(full);
            }
        }
        catch (FileNotFoundException) { }
        catch (DirectoryNotFoundException) { }
        catch (UnauthorizedAccessException) { }
        catch (System.ComponentModel.Win32Exception) { }
        catch (IOException) { }
    }

    /// <summary>校验诊断码是否严格匹配 SS-XXXX-XXXX（大写字母与数字）。</summary>
    internal static bool IsValidTicketCode(string? ticketCode) =>
        !string.IsNullOrEmpty(ticketCode) && TicketCodeRegex().IsMatch(ticketCode);

    internal static bool TryValidateRecord(PendingClosureWaitRecord? record, out string? error)
    {
        error = null;
        if (record is null)
        {
            error = "Pending closure wait record cannot be null.";
            return false;
        }

        if (!IsValidTicketCode(record.TicketCode))
        {
            error = "TicketCode must match SS-XXXX-XXXX.";
            return false;
        }

        if (record.BlockerLocalPaths is null ||
            record.BlockerDisplayPaths is null ||
            record.BlockerLocalPaths.Count == 0 ||
            record.BlockerLocalPaths.Count > MaximumBlockerPaths ||
            record.BlockerLocalPaths.Count != record.BlockerDisplayPaths.Count)
        {
            error = "BlockerLocalPaths and BlockerDisplayPaths must be non-empty and have identical counts.";
            return false;
        }

        foreach (string path in record.BlockerLocalPaths)
        {
            if (!IsSafeEntryString(path, MaximumPathLength) || !IsSafeBlockerPathSyntax(path))
            {
                error = "BlockerLocalPaths contains an invalid or unsafe local path entry.";
                return false;
            }
        }

        foreach (string displayPath in record.BlockerDisplayPaths)
        {
            if (!IsSafeEntryString(displayPath, MaximumPathLength))
            {
                error = "BlockerDisplayPaths contains an invalid entry.";
                return false;
            }
        }

        if (record.IntendedTargetKeys is null || record.IntendedTargetKeys.Count > MaximumIntendedTargetKeys)
        {
            error = "IntendedTargetKeys is null or exceeds the maximum entry count.";
            return false;
        }

        foreach (string targetKey in record.IntendedTargetKeys)
        {
            if (!IsSafeEntryString(targetKey, MaximumPathLength))
            {
                error = "IntendedTargetKeys contains an invalid entry.";
                return false;
            }
        }

        if (!IsSafeEntryString(record.BaseRuleVersion, MaximumRuleVersionLength))
        {
            error = "BaseRuleVersion must be a non-empty string.";
            return false;
        }

        if (record.StartedAtUtc == default)
        {
            error = "StartedAtUtc must be specified.";
            return false;
        }

        if (record.PollAttemptCount < 0)
        {
            error = "PollAttemptCount cannot be negative.";
            return false;
        }

        if (!Enum.IsDefined(record.Resolution))
        {
            error = "Resolution is not a valid ClosureWaitResolution value.";
            return false;
        }

        if (record.ResolvedRuleVersion is not null &&
            !IsSafeEntryString(record.ResolvedRuleVersion, MaximumRuleVersionLength))
        {
            error = "ResolvedRuleVersion is invalid.";
            return false;
        }

        if (record.ConfirmedMalwarePaths is { Count: > 0 })
        {
            HashSet<string> allowed = new(record.BlockerLocalPaths, StringComparer.OrdinalIgnoreCase);
            foreach (string malwarePath in record.ConfirmedMalwarePaths)
            {
                if (!IsSafeEntryString(malwarePath, MaximumPathLength) ||
                    !IsSafeBlockerPathSyntax(malwarePath) ||
                    !allowed.Contains(malwarePath))
                {
                    error = "ConfirmedMalwarePaths must be a valid subset of BlockerLocalPaths.";
                    return false;
                }
            }
        }

        return true;
    }

    private static bool IsSafeEntryString(string? value, int maxLength) =>
        !string.IsNullOrWhiteSpace(value) &&
        value.Length <= maxLength &&
        !value.Any(char.IsControl);

    /// <summary>
    /// 纯字符串语法校验：拒绝 UNC、设备路径、相对路径、通配符、. / .. 段及 NTFS 备用数据流 (ADS)。
    /// 注意：严禁在此查询实时文件系统状态，防止等待期间文件变为 junction 或拒访导致保存/恢复丢记录。
    /// </summary>
    internal static bool IsSafeBlockerPathSyntax(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string trimmed = path.Trim();
        if (trimmed.StartsWith(@"\\", StringComparison.Ordinal) ||
            trimmed.StartsWith("//", StringComparison.Ordinal) ||
            trimmed.Any(char.IsControl))
        {
            return false;
        }

        // 仅允许盘符根 X:\ 形式；盘符后出现冒号视为 NTFS 备用数据流 (ADS) 拒绝。
        if (trimmed.Length < 4 || !char.IsAsciiLetter(trimmed[0]) || trimmed[1] != ':' ||
            (trimmed[2] != '\\' && trimmed[2] != '/') || trimmed.IndexOf(':', 2) >= 0 ||
            trimmed.IndexOfAny(['*', '?', '"', '<', '>', '|']) >= 0)
        {
            return false;
        }

        string[] segments = trimmed[3..].Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        return segments.Length > 0 && segments.All(segment => segment is not ("." or ".."));
    }

    private static bool IsSafeLocalDirectoryPath(string directoryPath)
    {
        if (!IsSafeBlockerPathSyntax(directoryPath))
        {
            return false;
        }

        try
        {
            string full = Path.GetFullPath(directoryPath);
            return !CoreValidation.ContainsReparsePoint(full);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    private static bool IsSafeLocalFilePath(string path)
    {
        if (!IsSafeBlockerPathSyntax(path))
        {
            return false;
        }

        try
        {
            string full = Path.GetFullPath(path);
            string? directory = Path.GetDirectoryName(full);
            if (string.IsNullOrWhiteSpace(directory) || !IsSafeLocalDirectoryPath(directory))
            {
                return false;
            }

            return !CoreValidation.ContainsReparsePoint(full);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    private static string EnsureSafeLocalFilePath(string path)
    {
        string full = Path.GetFullPath(path);
        if (!IsSafeLocalFilePath(full))
        {
            throw new IOException(DisplayText.Format("V050.Network.UnsafeLocalPath", full));
        }

        return full;
    }

    private static void EnsureSafeLocalDirectory(string directoryPath)
    {
        string full = Path.GetFullPath(directoryPath);
        if (!IsSafeLocalDirectoryPath(full))
        {
            throw new IOException(DisplayText.Format("V050.Network.UnsafeLocalPath", full));
        }

        Directory.CreateDirectory(full);
        if (!IsSafeLocalDirectoryPath(full))
        {
            throw new IOException(DisplayText.Format("V050.Network.UnsafeLocalPath", full));
        }
    }

    private static bool HasNoDuplicateJsonProperties(ReadOnlySpan<byte> utf8Bytes)
    {
        using JsonDocument doc = JsonDocument.Parse(
            utf8Bytes.ToArray(),
            new JsonDocumentOptions
            {
                MaxDepth = 16,
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow
            });

        return Walk(doc.RootElement);

        static bool Walk(JsonElement element)
        {
            if (element.ValueKind == JsonValueKind.Object)
            {
                HashSet<string> names = new(StringComparer.OrdinalIgnoreCase);
                foreach (JsonProperty property in element.EnumerateObject())
                {
                    if (!names.Add(property.Name) || !Walk(property.Value))
                    {
                        return false;
                    }
                }
            }
            else if (element.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement child in element.EnumerateArray())
                {
                    if (!Walk(child))
                    {
                        return false;
                    }
                }
            }

            return true;
        }
    }

    private static ReadOnlySpan<byte> StripUtf8Bom(ReadOnlySpan<byte> bytes) =>
        bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF
            ? bytes[3..]
            : bytes;

    private sealed class PersistedPendingClosureWaitRecord
    {
        public int SchemaVersion { get; init; } = CurrentSchemaVersion;
        public string? TicketCode { get; init; }
        public List<string>? BlockerLocalPaths { get; init; }
        public List<string>? BlockerDisplayPaths { get; init; }
        public List<string>? IntendedTargetKeys { get; init; }
        public string? BaseRuleVersion { get; init; }
        public DateTimeOffset StartedAtUtc { get; init; }
        public int PollAttemptCount { get; init; }
        public DateTimeOffset? NextPollAtUtc { get; init; }
        public ClosureWaitResolution Resolution { get; init; }
        public string? ResolvedRuleVersion { get; init; }
        public List<string>? ConfirmedMalwarePaths { get; init; }
        public bool PreserveEmptySelection { get; init; }
    }
}
