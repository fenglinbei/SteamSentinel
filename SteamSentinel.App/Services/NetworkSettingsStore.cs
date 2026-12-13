using System.Globalization;
using System.Security;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.App.Services;

/// <summary>联网更新与诊断策略模式。</summary>
public enum NetworkUpdateMode
{
    /// <summary>自动静默更新签名规则并提示应用更新（推荐）。</summary>
    AutoRulesAndNotifyApp = 0,

    /// <summary>离线或仅手动触发联网检查。</summary>
    OfflineManualOnly = 1
}

/// <summary>读取本地联网配置时可能遇到的错误类型。</summary>
internal enum NetworkSettingsError
{
    None = 0,
    Invalid = 1,
    Unreadable = 2
}

/// <summary>客户端本地持久化联网配置模型。</summary>
public sealed record NetworkSettings
{
    /// <summary>配置架构版本号，当前固定为 1。</summary>
    public int SchemaVersion { get; init; } = 1;

    /// <summary>是否已完成首次启动引导。</summary>
    public bool OnboardingCompleted { get; init; }

    /// <summary>规则与客户端更新模式，默认为自动更新规则并提示应用更新。</summary>
    public NetworkUpdateMode UpdateMode { get; init; } = NetworkUpdateMode.AutoRulesAndNotifyApp;

    /// <summary>是否自愿开启 L2 匿名故障与工坊高危脉冲（严格默认关闭）。</summary>
    public bool OptInAnonymousPulse { get; init; }

    /// <summary>云端服务中心根地址（仅允许 HTTPS 或测试用本机回环 HTTP）。</summary>
    public string ServiceBaseUrl { get; init; } = NetworkSettingsStore.DefaultServiceBaseUrl;

    /// <summary>最近一次成功同步签名规则库的 UTC 时间。</summary>
    public DateTimeOffset? LastRuleSyncUtc { get; init; }

    /// <summary>最近一次已知的远端应用版本号。</summary>
    public string? LastKnownRemoteAppVersion { get; init; }
}

/// <summary>容错读取本地联网配置的结果快照。</summary>
internal sealed record NetworkSettingsRead(
    NetworkSettings Settings,
    NetworkSettingsError Error,
    string? ErrorMessage = null);

/// <summary>
/// 联网配置持久化存储。
/// 采用 64 KiB 体积上限、严格 JSON 校验、原子写入与纯本地安全路径校验。
/// </summary>
internal static class NetworkSettingsStore
{
    /// <summary>默认官方云端服务根地址。</summary>
    public const string DefaultServiceBaseUrl = "https://sentinel.yoxu.me";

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
        MaxDepth = 8,
        Converters = { new JsonStringEnumConverter() }
    };

    /// <summary>默认配置文件路径（%LOCALAPPDATA%\SteamSentinel\network-settings.json）。</summary>
    internal static string DefaultPath => Path.Combine(AppPaths.UserStateRoot, "network-settings.json");

    /// <summary>获取更新模式的本地化展示文案。</summary>
    internal static string GetModeDisplayName(NetworkUpdateMode mode) => mode switch
    {
        NetworkUpdateMode.AutoRulesAndNotifyApp => DisplayText.Get("V050.Network.Mode.AutoRulesAndNotifyApp"),
        NetworkUpdateMode.OfflineManualOnly => DisplayText.Get("V050.Network.Mode.OfflineManualOnly"),
        _ => throw new ArgumentOutOfRangeException(nameof(mode))
    };

    /// <summary>从指定路径（或默认用户状态路径）严格加载并校验联网配置。</summary>
    internal static NetworkSettings Load(string? path = null)
    {
        string effectivePath = ResolveLocalFilePath(path);

        FileStream stream;
        try
        {
            stream = new(effectivePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        }
        catch (FileNotFoundException)
        {
            return new NetworkSettings();
        }
        catch (DirectoryNotFoundException)
        {
            return new NetworkSettings();
        }

        using (stream)
        {
            byte[] buffer = new byte[MaximumFileBytes + 1];
            int count = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            if (count > MaximumFileBytes)
            {
                throw new InvalidDataException(DisplayText.Format("V050.Network.SettingsFileTooLarge", MaximumFileBytes / 1024));
            }

            if (count == 0)
            {
                throw new InvalidDataException(DisplayText.Get("V050.Network.InvalidSettingsFormat"));
            }

            ReadOnlySpan<byte> payloadSpan = StripUtf8Bom(buffer.AsSpan(0, count));
            RejectDuplicateJsonProperties(payloadSpan);

            NetworkSettings? loaded = JsonSerializer.Deserialize<NetworkSettings>(payloadSpan, JsonOptions);
            if (loaded is null)
            {
                throw new InvalidDataException(DisplayText.Get("V050.Network.InvalidSettingsFormat"));
            }

            return ValidateAndNormalize(loaded);
        }
    }

    /// <summary>容错读取本地联网配置；当文件损坏或不可读时安全回退到默认关闭遥测的配置。</summary>
    internal static NetworkSettingsRead Read(string? path = null)
    {
        try
        {
            return new(Load(path), NetworkSettingsError.None);
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException)
        {
            return new(new NetworkSettings(), NetworkSettingsError.Invalid, ex.Message);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            return new(new NetworkSettings(), NetworkSettingsError.Unreadable, ex.Message);
        }
    }

    /// <summary>校验并原子保存联网配置至默认或自定义路径。</summary>
    internal static void Save(NetworkSettings settings, string? path = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        NetworkSettings normalized = ValidateAndNormalize(settings);
        string effectivePath = ResolveLocalFilePath(path);

        byte[] utf8Bytes = Utf8NoBom.GetBytes(JsonSerializer.Serialize(normalized, JsonOptions));
        if (utf8Bytes.Length > MaximumFileBytes)
        {
            throw new InvalidDataException(DisplayText.Format("V050.Network.SettingsFileTooLarge", MaximumFileBytes / 1024));
        }

        string directory = Path.GetDirectoryName(effectivePath)
            ?? throw new IOException(DisplayText.Format("V050.Network.UnsafeLocalPath", effectivePath));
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
                throw new IOException(DisplayText.Format("V050.Network.UnsafeLocalPath", effectivePath));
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

    /// <summary>校验并原子保存联网配置（路径前置便捷重载）。</summary>
    internal static void Save(string path, NetworkSettings settings) => Save(settings, path);

    /// <summary>校验并规范化联网配置字段，确保服务地址与版本格式安全有效。</summary>
    internal static NetworkSettings ValidateAndNormalize(NetworkSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        if (settings.SchemaVersion != 1 || !Enum.IsDefined(settings.UpdateMode))
        {
            throw new InvalidDataException(DisplayText.Get("V050.Network.InvalidSettingsFormat"));
        }

        if (!TryNormalizeServiceBaseUrl(settings.ServiceBaseUrl, out string normalizedBaseUrl, out _))
        {
            throw new InvalidDataException(DisplayText.Format("V050.Network.InvalidServiceBaseUrl", settings.ServiceBaseUrl ?? string.Empty));
        }

        string? normalizedRemoteVersion = null;
        if (!string.IsNullOrWhiteSpace(settings.LastKnownRemoteAppVersion))
        {
            string trimmedVersion = settings.LastKnownRemoteAppVersion.Trim();
            if (!TryParseAppVersion(trimmedVersion, out _))
            {
                throw new InvalidDataException(DisplayText.Get("V050.Network.InvalidSettingsFormat"));
            }

            normalizedRemoteVersion = trimmedVersion;
        }

        return settings with
        {
            ServiceBaseUrl = normalizedBaseUrl,
            LastKnownRemoteAppVersion = normalizedRemoteVersion
        };
    }

    /// <summary>校验服务根地址是否合法（仅允许 https://，或测试用 http://127.0.0.1 / http://localhost / http://[::1]）。</summary>
    internal static bool TryNormalizeServiceBaseUrl(
        string? rawUrl,
        out string normalizedUrl,
        out bool isLoopbackHttp)
    {
        normalizedUrl = string.Empty;
        isLoopbackHttp = false;

        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            return false;
        }

        string trimmed = rawUrl.Trim();
        if (trimmed.Length > 2048 || trimmed.Any(char.IsControl))
        {
            return false;
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out Uri? uri) ||
            string.IsNullOrWhiteSpace(uri.Host) ||
            !string.IsNullOrEmpty(uri.UserInfo) ||
            !string.IsNullOrEmpty(uri.Fragment) ||
            !string.IsNullOrEmpty(uri.Query))
        {
            return false;
        }

        if (uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            isLoopbackHttp = false;
        }
        else if (uri.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
                 IsLoopbackHost(uri.Host))
        {
            isLoopbackHttp = true;
        }
        else
        {
            return false;
        }

        string leftPart = uri.GetLeftPart(UriPartial.Path).TrimEnd('/');
        if (string.IsNullOrWhiteSpace(leftPart))
        {
            return false;
        }

        normalizedUrl = leftPart;
        return true;
    }

    /// <summary>结合根地址安全解析并校验远程请求地址（仅允许 HTTPS 或显式允许的本机回环 HTTP）。</summary>
    internal static Uri ValidateAndResolveRemoteUri(Uri? baseUri, string? rawUrl, bool allowLoopbackHttp)
    {
        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            throw new SecurityException(DisplayText.Format("V050.Network.UnsafeRemoteUrl", rawUrl ?? string.Empty));
        }

        string trimmed = rawUrl.Trim();
        if (trimmed.Length > 2048 || trimmed.Any(char.IsControl))
        {
            throw new SecurityException(DisplayText.Format("V050.Network.UnsafeRemoteUrl", trimmed));
        }

        if (!Uri.TryCreate(trimmed, UriKind.RelativeOrAbsolute, out Uri? candidate))
        {
            throw new SecurityException(DisplayText.Format("V050.Network.UnsafeRemoteUrl", trimmed));
        }

        Uri resolved;
        if (candidate.IsAbsoluteUri)
        {
            resolved = candidate;
        }
        else
        {
            if (baseUri is null || !Uri.TryCreate(baseUri, candidate, out Uri? combined))
            {
                throw new SecurityException(DisplayText.Format("V050.Network.UnsafeRemoteUrl", trimmed));
            }

            resolved = combined;
        }

        if (!resolved.IsAbsoluteUri ||
            string.IsNullOrWhiteSpace(resolved.Host) ||
            !string.IsNullOrEmpty(resolved.UserInfo) ||
            !string.IsNullOrEmpty(resolved.Fragment))
        {
            throw new SecurityException(DisplayText.Format("V050.Network.UnsafeRemoteUrl", trimmed));
        }

        bool isHttps = resolved.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        bool isLoopback = allowLoopbackHttp &&
                          resolved.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
                          IsLoopbackHost(resolved.Host);

        if (!isHttps && !isLoopback)
        {
            throw new SecurityException(DisplayText.Format("V050.Network.UnsafeRemoteUrl", resolved.AbsoluteUri));
        }

        return resolved;
    }

    /// <summary>判断主机名是否为受限测试使用的本机回环地址。</summary>
    internal static bool IsLoopbackHost(string? host) =>
        string.Equals(host, "127.0.0.1", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(host, "::1", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(host, "[::1]", StringComparison.OrdinalIgnoreCase);

    /// <summary>构造带尾部斜杠的服务根 URI，便于相对端点路径拼接。</summary>
    internal static Uri BuildBaseServiceUri(string normalizedServiceBaseUrl) =>
        new(normalizedServiceBaseUrl.TrimEnd('/') + "/", UriKind.Absolute);

    /// <summary>解析 3 段或 4 段数字版本号，并统一补齐 4 段用于精确大小比较。</summary>
    internal static bool TryParseAppVersion(string? text, out Version normalizedVersion)
    {
        normalizedVersion = new Version(0, 0, 0, 0);
        if (string.IsNullOrWhiteSpace(text) || text.Length > 64)
        {
            return false;
        }

        string corePart = text.Trim().Split('+')[0].Split('-')[0];
        string[] parts = corePart.Split('.');
        if (parts.Length is not (3 or 4))
        {
            return false;
        }

        int[] nums = new int[4];
        for (int i = 0; i < parts.Length; i++)
        {
            if (parts[i].Length == 0 ||
                !parts[i].All(char.IsAsciiDigit) ||
                !int.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out nums[i]))
            {
                return false;
            }
        }

        normalizedVersion = new Version(nums[0], nums[1], nums[2], nums[3]);
        return true;
    }

    /// <summary>校验本地安全目录（拒绝网络路径与重解析点），不存在时安全创建。</summary>
    internal static string EnsureSafeLocalDirectory(string directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            throw new IOException(DisplayText.Format("V050.Network.UnsafeLocalPath", directoryPath ?? string.Empty));
        }

        string full = Path.GetFullPath(directoryPath);
        if (!ContentDiscovery.IsLocalSafePath(full) || Validation.ContainsReparsePoint(full))
        {
            throw new IOException(DisplayText.Format("V050.Network.UnsafeLocalPath", full));
        }

        Directory.CreateDirectory(full);
        if (!ContentDiscovery.IsLocalSafePath(full) || Validation.ContainsReparsePoint(full))
        {
            throw new IOException(DisplayText.Format("V050.Network.UnsafeLocalPath", full));
        }

        return full;
    }

    /// <summary>解析并校验 JSON 中不得出现重复属性键，防止键覆盖攻击。</summary>
    internal static void RejectDuplicateJsonProperties(ReadOnlySpan<byte> utf8Bytes)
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
                HashSet<string> names = new(StringComparer.Ordinal);
                foreach (JsonProperty property in element.EnumerateObject())
                {
                    if (!names.Add(property.Name))
                    {
                        throw new InvalidDataException(DisplayText.Get("V050.Network.InvalidSettingsFormat"));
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

    private static string ResolveLocalFilePath(string? path)
    {
        string raw = string.IsNullOrWhiteSpace(path) ? DefaultPath : path;
        string full = Path.GetFullPath(raw);
        if (!ContentDiscovery.IsLocalSafePath(full))
        {
            throw new IOException(DisplayText.Format("V050.Network.UnsafeLocalPath", full));
        }

        return full;
    }

    private static ReadOnlySpan<byte> StripUtf8Bom(ReadOnlySpan<byte> bytes) =>
        bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF
            ? bytes[3..]
            : bytes;
}
