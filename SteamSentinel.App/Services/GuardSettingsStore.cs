using System.Security;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.App.Services;

/// <summary>读取本地守护配置时可能遇到的错误类型。</summary>
internal enum GuardSettingsError
{
    None = 0,
    Invalid = 1,
    Unreadable = 2
}

/// <summary>客户端主动哨兵与外壳集成持久化配置模型。</summary>
public sealed record GuardSettings
{
    /// <summary>配置架构版本号，当前固定为 1。</summary>
    public int SchemaVersion { get; init; } = 1;

    /// <summary>是否启用主动哨兵守护（默认关闭）。</summary>
    public bool GuardEnabled { get; init; }

    /// <summary>是否开启登录自动以托盘模式启动（默认关闭）。</summary>
    public bool AutoStartTray { get; init; }

    /// <summary>点击关闭主窗口时是否最小化隐藏到系统托盘（默认关闭）。</summary>
    public bool MinimizeToTrayOnClose { get; init; }

    /// <summary>是否在资源管理器注册“用 SteamSentinel 沙箱预检”右键菜单（默认关闭）。</summary>
    public bool ContextMenuEnabled { get; init; }

    /// <summary>是否监听 Steam 客户端关键卡口目录与注册表基线（默认开启）。</summary>
    public bool WatchSteamChokepoints { get; init; } = true;

    /// <summary>是否对新增工坊内容与 Mod 下载执行增量静默预检（默认开启）。</summary>
    public bool WatchWorkshopDownloads { get; init; } = true;

    /// <summary>主动哨兵临时暂停截止的 UTC 时间；为空或早于当前时间表示未暂停。</summary>
    public DateTimeOffset? PausedUntilUtc { get; init; }

    /// <summary>判断在指定 UTC 时刻主动哨兵是否处于有效暂停期。</summary>
    public bool IsPausedAt(DateTimeOffset utcNow) => PausedUntilUtc is { } until && until > utcNow;
}

/// <summary>容错读取本地守护配置的结果快照。</summary>
internal sealed record GuardSettingsRead(
    GuardSettings Settings,
    GuardSettingsError Error,
    string? ErrorMessage = null);

/// <summary>
/// 主动哨兵与托盘设置持久化存储。
/// 严格执行 64 KiB 上限、重复键拦截、原子写入与纯本地安全路径校验。
/// </summary>
internal static class GuardSettingsStore
{
    /// <summary>配置文件允许的最大字节上限（64 KiB）。</summary>
    internal const int MaximumFileBytes = 64 * 1024;

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true,
        AllowTrailingCommas = false,
        ReadCommentHandling = JsonCommentHandling.Disallow,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        MaxDepth = 8
    };

    /// <summary>默认配置文件路径（%LOCALAPPDATA%\SteamSentinel\guard-settings.json）。</summary>
    internal static string DefaultPath => Path.Combine(AppPaths.UserStateRoot, "guard-settings.json");

    /// <summary>从指定路径（或默认用户状态路径）严格加载并校验哨兵配置。</summary>
    internal static GuardSettings Load(string? path = null)
    {
        string effectivePath = ResolveLocalFilePath(path);

        FileStream stream;
        try
        {
            stream = new(effectivePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        }
        catch (FileNotFoundException)
        {
            return new GuardSettings();
        }
        catch (DirectoryNotFoundException)
        {
            return new GuardSettings();
        }

        using (stream)
        {
            byte[] buffer = new byte[MaximumFileBytes + 1];
            int count = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            if (count > MaximumFileBytes)
            {
                throw new InvalidDataException(DisplayText.Format("V050.Guard.SettingsFileTooLarge", MaximumFileBytes / 1024));
            }

            if (count == 0)
            {
                throw new InvalidDataException(DisplayText.Get("V050.Guard.InvalidSettingsFormat"));
            }

            ReadOnlySpan<byte> payloadSpan = StripUtf8Bom(buffer.AsSpan(0, count));
            RejectDuplicateJsonProperties(payloadSpan);

            GuardSettings? loaded = JsonSerializer.Deserialize<GuardSettings>(payloadSpan, JsonOptions);
            if (loaded is null)
            {
                throw new InvalidDataException(DisplayText.Get("V050.Guard.InvalidSettingsFormat"));
            }

            return ValidateAndNormalize(loaded);
        }
    }

    /// <summary>容错读取本地哨兵配置；当文件损坏或不可读时安全回退到全部默认关闭的保守状态。</summary>
    internal static GuardSettingsRead Read(string? path = null)
    {
        try
        {
            return new(Load(path), GuardSettingsError.None);
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException)
        {
            return new(new GuardSettings(), GuardSettingsError.Invalid, ex.Message);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            return new(new GuardSettings(), GuardSettingsError.Unreadable, ex.Message);
        }
    }

    /// <summary>校验并原子保存哨兵配置至默认或自定义路径。</summary>
    internal static void Save(GuardSettings settings, string? path = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        GuardSettings normalized = ValidateAndNormalize(settings);
        string effectivePath = ResolveLocalFilePath(path);

        byte[] utf8Bytes = Utf8NoBom.GetBytes(JsonSerializer.Serialize(normalized, JsonOptions));
        if (utf8Bytes.Length > MaximumFileBytes)
        {
            throw new InvalidDataException(DisplayText.Format("V050.Guard.SettingsFileTooLarge", MaximumFileBytes / 1024));
        }

        string directory = Path.GetDirectoryName(effectivePath)
            ?? throw new IOException(DisplayText.Format("V050.Guard.UnsafeLocalPath", effectivePath));
        EnsureSafeLocalDirectory(directory);

        string temporary = effectivePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (FileStream stream = new(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(utf8Bytes);
                stream.Flush(flushToDisk: true);
            }

            if (Validation.IsRedirectingReparsePoint(effectivePath))
            {
                throw new IOException(DisplayText.Format("V050.Guard.UnsafeLocalPath", effectivePath));
            }

            File.Move(temporary, effectivePath, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }
        }
    }

    /// <summary>校验并原子保存哨兵配置（路径前置便捷重载）。</summary>
    internal static void Save(string path, GuardSettings settings) => Save(settings, path);

    /// <summary>校验配置架构版本号与时间字段合法性。</summary>
    internal static GuardSettings ValidateAndNormalize(GuardSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if (settings.SchemaVersion != 1)
        {
            throw new InvalidDataException(DisplayText.Get("V050.Guard.InvalidSettingsFormat"));
        }

        return settings;
    }

    private static string ResolveLocalFilePath(string? path)
    {
        string raw = string.IsNullOrWhiteSpace(path) ? DefaultPath : path;
        string full = Path.GetFullPath(raw);
        if (!ContentDiscovery.IsLocalSafePath(full) || Validation.ContainsReparsePoint(full))
        {
            throw new IOException(DisplayText.Format("V050.Guard.UnsafeLocalPath", full));
        }

        return full;
    }

    private static void EnsureSafeLocalDirectory(string directoryPath)
    {
        string full = Path.GetFullPath(directoryPath);
        if (!ContentDiscovery.IsLocalSafePath(full) || Validation.ContainsReparsePoint(full))
        {
            throw new IOException(DisplayText.Format("V050.Guard.UnsafeLocalPath", full));
        }

        Directory.CreateDirectory(full);
        if (!ContentDiscovery.IsLocalSafePath(full) || Validation.ContainsReparsePoint(full))
        {
            throw new IOException(DisplayText.Format("V050.Guard.UnsafeLocalPath", full));
        }
    }

    private static void RejectDuplicateJsonProperties(ReadOnlySpan<byte> utf8Bytes)
    {
        using JsonDocument doc = JsonDocument.Parse(
            utf8Bytes.ToArray(),
            new JsonDocumentOptions
            {
                MaxDepth = 16,
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow
            });
        Walk(doc.RootElement);

        static void Walk(JsonElement element)
        {
            if (element.ValueKind == JsonValueKind.Object)
            {
                HashSet<string> names = new(StringComparer.OrdinalIgnoreCase);
                foreach (JsonProperty property in element.EnumerateObject())
                {
                    if (!names.Add(property.Name))
                    {
                        throw new InvalidDataException(DisplayText.Get("V050.Guard.InvalidSettingsFormat"));
                    }

                    Walk(property.Value);
                }
            }
            else if (element.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement child in element.EnumerateArray())
                {
                    Walk(child);
                }
            }
        }
    }

    private static ReadOnlySpan<byte> StripUtf8Bom(ReadOnlySpan<byte> bytes) =>
        bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF
            ? bytes[3..]
            : bytes;
}
