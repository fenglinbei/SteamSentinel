using SteamSentinel.Core.Reporting;
using System.Buffers.Binary;
using System.Text;
using System.Text.Json.Serialization;
using SteamSentinel.Core.Models;

namespace SteamSentinel.Core.Inspection;

public enum DetectedFileType
{
    Unknown,
    Empty,
    PortableExecutable,
    CompoundDocument,
    Zip,
    Rar,
    SevenZip,
    GZip,
    BZip2,
    Xz,
    Zstandard,
    Tar,
    Mp4,
    Json,
    Xml,
    Html,
    PowerShell,
    Batch,
    JavaScript,
    Shortcut,
    Pdf,
    Png,
    Jpeg,
    Gif,
    Cabinet
}

public sealed record FileTypeResult(
    DetectedFileType Type,
    string Label,
    bool ExtensionMismatch,
    string? ExpectedExtension,
    bool IsArchive,
    bool IsExecutableOrScript)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DisplayMessage? LabelMessage { get => SteamSentinel.Core.Reporting.MessageText.BoundDescriptor(field, Label); init => field = value; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DisplayMessage? ExpectedExtensionMessage { get => SteamSentinel.Core.Reporting.MessageText.BoundDescriptor(field, ExpectedExtension); init => field = value; }
    [JsonIgnore] public MessageText LabelText => new(Label, LabelMessage);
    [JsonIgnore] public MessageText? ExpectedExtensionText => ExpectedExtension is null ? null : new(ExpectedExtension, ExpectedExtensionMessage);
}

public static class FileTypeDetector
{
    public static async Task<FileTypeResult> DetectAsync(string path, CancellationToken cancellationToken = default, string? displayPath = null)
    {
        await using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.Read, 64 * 1024,
            FileOptions.Asynchronous | FileOptions.RandomAccess);
        return await DetectAsync(stream, displayPath ?? path, cancellationToken);
    }

    public static async Task<FileTypeResult> DetectAsync(Stream stream, string displayPath, CancellationToken cancellationToken = default)
    {
        if (!stream.CanRead || !stream.CanSeek) throw MessageExceptions.Create(MessageText.Create("Backend.Core.FileTypeDetector.DetectAsync.01"), sourceText => new ArgumentException(sourceText, nameof(stream)));
        stream.Position = 0;
        byte[] head = new byte[64 * 1024];
        int read;
        {
            read = 0;
            while (read < head.Length)
            {
                int current = await stream.ReadAsync(head.AsMemory(read), cancellationToken);
                if (current == 0) break;
                read += current;
            }

            // A valid PE may have a DOS stub larger than the bounded recognition head.
            // Seek directly to e_lfanew and read only the four-byte signature.
            if (read >= 0x40 && StartsWith(head.AsSpan(0, read), "MZ"u8))
            {
                int peOffset = BinaryPrimitives.ReadInt32LittleEndian(head.AsSpan(0x3C, sizeof(int)));
                if (peOffset >= 0x40 && peOffset > read - 4 && peOffset <= stream.Length - 4)
                {
                    stream.Position = peOffset;
                    byte[] signature = new byte[4];
                    int signatureBytes = 0;
                    while (signatureBytes < signature.Length)
                    {
                        int current = await stream.ReadAsync(signature.AsMemory(signatureBytes), cancellationToken);
                        if (current == 0) break;
                        signatureBytes += current;
                    }
                    if (signatureBytes == 4 && signature.AsSpan().SequenceEqual("PE\0\0"u8))
                        return CreateResult(DetectedFileType.PortableExecutable,
                            Path.GetExtension(displayPath));
                }
            }
        }

        return Detect(head.AsSpan(0, read), Path.GetExtension(displayPath));
    }

    /// <summary>
    /// 常见的合法 PE 辅助模块扩展名（ASI 插件、ActiveX 控件、DirectShow 滤镜、驱动/过滤器、3D 插件）。
    /// 仅用于降低格式不符提示的展示等级，绝不豁免哈希、字符串、AMSI 或签名等实质检测。
    /// </summary>
    public static bool IsCommonAuxiliaryPeExtension(string? extension) =>
        !string.IsNullOrEmpty(extension) &&
        (extension.Equals(".asi", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".ocx", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".ax", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".drv", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".flt", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".m3d", StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// 常见的 PE 备份扩展名（.bak/.old）。调用方必须另行确认有效 Authenticode 签名后才可降级。
    /// </summary>
    public static bool IsBackupPeExtension(string? extension) =>
        !string.IsNullOrEmpty(extension) &&
        (extension.Equals(".bak", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".old", StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// 提取普通路径或归档内路径（含 "!/" 分隔符）的末尾文件名。
    /// </summary>
    internal static string ExtractLeafFileName(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return string.Empty;
        string segment = path;
        int bang = segment.LastIndexOf("!/", StringComparison.Ordinal);
        if (bang >= 0) segment = segment[(bang + 2)..];
        int sep = segment.LastIndexOfAny(['/', '\\']);
        if (sep >= 0) segment = segment[(sep + 1)..];
        return segment;
    }

    /// <summary>
    /// 判断是否为显式保留 PE 扩展名的备份或禁用双后缀文件（如 Mod.dll.old、app.exe.disabled）。
    /// 要求主干名非空，排除 .dll.old 等裸名及 photo.jpg.old 等欺骗性双后缀。
    /// 仅用于降低格式不符提示等级，绝不豁免任何实质检测。
    /// </summary>
    public static bool IsExplicitPeBackupOrDisabledFile(string? path)
    {
        string leaf = ExtractLeafFileName(path);
        if (string.IsNullOrEmpty(leaf)) return false;
        string outerExt = Path.GetExtension(leaf);
        if (!IsBackupOrDisabledSuffix(outerExt)) return false;
        string stem = leaf[..^outerExt.Length];
        string innerExt = Path.GetExtension(stem);
        if (string.IsNullOrEmpty(innerExt)) return false;
        string baseName = stem[..^innerExt.Length];
        return !string.IsNullOrEmpty(baseName) && IsExplicitPeInnerExtension(innerExt);
    }

    /// <summary>
    /// 判断是否为已知游戏引擎惯例数据后缀的 PE 产物（精确匹配 Unity Burst 的 lib_burst_generated.data）。
    /// 仅用于降低格式不符提示等级，绝不放宽为通配 *.data。
    /// </summary>
    public static bool IsKnownGameEnginePeDataFile(string? path) =>
        ExtractLeafFileName(path).Equals("lib_burst_generated.data", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// 判断是否为泛用二进制数据扩展名（.dat/.data/.bin），供单信号格式不符提示降为 Medium 复核。
    /// </summary>
    public static bool IsGenericBinaryDataExtension(string? extension) =>
        !string.IsNullOrEmpty(extension) &&
        (extension.Equals(".dat", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".data", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".bin", StringComparison.OrdinalIgnoreCase));

    private static bool IsBackupOrDisabledSuffix(string? extension) =>
        !string.IsNullOrEmpty(extension) &&
        (extension.Equals(".old", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".bak", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".backup", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".disabled", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".failed", StringComparison.OrdinalIgnoreCase));

    private static bool IsExplicitPeInnerExtension(string? extension) =>
        !string.IsNullOrEmpty(extension) &&
        (extension.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".dll", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".sys", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".scr", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".com", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".cpl", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".pyd", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".node", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".asi", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".ocx", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".ax", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".drv", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".flt", StringComparison.OrdinalIgnoreCase) ||
         extension.Equals(".m3d", StringComparison.OrdinalIgnoreCase));

    public static FileTypeResult Detect(ReadOnlySpan<byte> head, string? extension)
    {
        extension = extension?.ToLowerInvariant() ?? string.Empty;
        DetectedFileType type = DetectCore(head, extension);
        return CreateResult(type, extension);
    }

    private static FileTypeResult CreateResult(DetectedFileType type, string? extension)
    {
        extension = extension?.ToLowerInvariant() ?? string.Empty;
        MessageText? expected = ExpectedExtension(type);
        MessageText label = Label(type);
        bool mismatch = IsMeaningfulMismatch(type, extension);
        bool archive = type is DetectedFileType.Zip or DetectedFileType.Rar or
            DetectedFileType.SevenZip or DetectedFileType.GZip or DetectedFileType.BZip2 or
            DetectedFileType.Xz or DetectedFileType.Zstandard or DetectedFileType.Tar or DetectedFileType.Cabinet;
        bool executable = type is DetectedFileType.PortableExecutable or DetectedFileType.PowerShell or
            DetectedFileType.Batch or DetectedFileType.JavaScript or DetectedFileType.Shortcut;
        return new FileTypeResult(type, label.OriginalText, mismatch, expected?.OriginalText, archive, executable)
        { LabelMessage = label.Message, ExpectedExtensionMessage = expected?.Message };
    }

    private static DetectedFileType DetectCore(ReadOnlySpan<byte> data, string extension)
    {
        if (data.IsEmpty)
        {
            return DetectedFileType.Empty;
        }

        if (IsPortableExecutable(data)) return DetectedFileType.PortableExecutable;
        if (StartsWith(data, "MSCF"u8)) return DetectedFileType.Cabinet;
        if (StartsWith(data, [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])) return DetectedFileType.CompoundDocument;
        if (StartsWith(data, [0x50, 0x4B, 0x03, 0x04]) ||
            StartsWith(data, [0x50, 0x4B, 0x05, 0x06]) ||
            StartsWith(data, [0x50, 0x4B, 0x07, 0x08])) return DetectedFileType.Zip;
        if (StartsWith(data, [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07])) return DetectedFileType.Rar;
        if (StartsWith(data, [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])) return DetectedFileType.SevenZip;
        if (StartsWith(data, [0x1F, 0x8B])) return DetectedFileType.GZip;
        if (StartsWith(data, "BZh"u8)) return DetectedFileType.BZip2;
        if (StartsWith(data, [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00])) return DetectedFileType.Xz;
        if (StartsWith(data, [0x28, 0xB5, 0x2F, 0xFD])) return DetectedFileType.Zstandard;
        if (data.Length > 262 && data.Slice(257, 5).SequenceEqual("ustar"u8)) return DetectedFileType.Tar;
        if (data.Length >= 12 && data.Slice(4, 4).SequenceEqual("ftyp"u8)) return DetectedFileType.Mp4;
        if (StartsWith(data, "%PDF"u8)) return DetectedFileType.Pdf;
        if (StartsWith(data, [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])) return DetectedFileType.Png;
        if (StartsWith(data, [0xFF, 0xD8, 0xFF])) return DetectedFileType.Jpeg;
        if (StartsWith(data, "GIF87a"u8) || StartsWith(data, "GIF89a"u8)) return DetectedFileType.Gif;
        if (StartsWith(data, [0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00])) return DetectedFileType.Shortcut;

        ReadOnlySpan<byte> text = TrimBomAndWhitespace(data);
        if (extension == ".ps1" || StartsWithIgnoreCase(text, "#requires")) return DetectedFileType.PowerShell;
        if (extension is ".bat" or ".cmd" || StartsWithIgnoreCase(text, "@echo off")) return DetectedFileType.Batch;
        if (extension is ".js" or ".jse") return DetectedFileType.JavaScript;
        if (extension is ".html" or ".htm" || StartsWithIgnoreCase(text, "<!doctype html") || StartsWithIgnoreCase(text, "<html")) return DetectedFileType.Html;
        if (extension == ".json" || StartsWith(text, "{"u8) || StartsWith(text, "["u8)) return DetectedFileType.Json;
        if (extension == ".xml" || StartsWith(text, "<?xml"u8)) return DetectedFileType.Xml;
        return DetectedFileType.Unknown;
    }

    private static bool StartsWith(ReadOnlySpan<byte> data, ReadOnlySpan<byte> prefix) =>
        data.Length >= prefix.Length && data[..prefix.Length].SequenceEqual(prefix);

    private static bool IsPortableExecutable(ReadOnlySpan<byte> data)
    {
        if (data.Length < 0x40 || !StartsWith(data, "MZ"u8)) return false;
        int peOffset = BinaryPrimitives.ReadInt32LittleEndian(data.Slice(0x3C, sizeof(int)));
        return peOffset >= 0x40 && peOffset <= data.Length - 4 &&
               data.Slice(peOffset, 4).SequenceEqual("PE\0\0"u8);
    }

    private static bool StartsWithIgnoreCase(ReadOnlySpan<byte> data, string text)
    {
        if (data.Length < text.Length) return false;
        string actual = Encoding.UTF8.GetString(data[..text.Length]);
        return actual.Equals(text, StringComparison.OrdinalIgnoreCase);
    }

    private static ReadOnlySpan<byte> TrimBomAndWhitespace(ReadOnlySpan<byte> data)
    {
        if (data.Length >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF) data = data[3..];
        int index = 0;
        while (index < data.Length && data[index] is (byte)' ' or (byte)'\r' or (byte)'\n' or (byte)'\t') index++;
        return data[index..];
    }

    private static bool IsMeaningfulMismatch(DetectedFileType type, string extension)
    {
        if (string.IsNullOrEmpty(extension)) return false;
        return type switch
        {
            DetectedFileType.PortableExecutable => extension is not (".exe" or ".dll" or ".scr" or ".com" or ".cpl" or ".sys" or ".pyd" or ".node" or ".safe_disabled"),
            DetectedFileType.CompoundDocument => extension is not (".msi" or ".msp" or ".doc" or ".xls" or ".ppt" or ".msg"),
            DetectedFileType.Zip => extension is not (".zip" or ".zipx" or ".jar" or ".docx" or ".docm" or ".dotx" or ".dotm" or
                ".xlsx" or ".xlsm" or ".xltx" or ".xltm" or ".pptx" or ".pptm" or ".potx" or ".potm" or ".ppsx" or ".ppsm" or
                ".nupkg" or ".vsix" or ".apk" or ".aab" or ".epub" or ".odt" or ".ods" or ".odp"),
            DetectedFileType.Rar => extension != ".rar",
            DetectedFileType.Cabinet => extension != ".cab",
            DetectedFileType.SevenZip => extension != ".7z",
            DetectedFileType.GZip => extension is not (".gz" or ".gzip" or ".tgz"),
            DetectedFileType.BZip2 => extension is not (".bz2" or ".tbz" or ".tbz2"),
            DetectedFileType.Xz => extension is not (".xz" or ".txz"),
            DetectedFileType.Zstandard => extension is not (".zst" or ".zstd" or ".tzst"),
            DetectedFileType.Tar => extension is not (".tar" or ".tgz" or ".tbz" or ".tbz2" or ".txz" or ".tzst"),
            DetectedFileType.Mp4 => extension is not (".mp4" or ".m4v" or ".mov"),
            DetectedFileType.Shortcut => extension != ".lnk",
            DetectedFileType.Pdf => extension != ".pdf",
            DetectedFileType.Png => extension != ".png",
            DetectedFileType.Jpeg => extension is not (".jpg" or ".jpeg" or ".jpe"),
            DetectedFileType.Gif => extension != ".gif",
            _ => false
        };
    }

    private static MessageText? ExpectedExtension(DetectedFileType type) => type switch
    {
        DetectedFileType.PortableExecutable => ".exe/.dll",
        DetectedFileType.CompoundDocument => MessageText.Create("Backend.Core.FileTypeDetector.ExpectedExtension.CompoundDocument.01"),
        DetectedFileType.Zip => ".zip",
        DetectedFileType.Rar => ".rar",
        DetectedFileType.Cabinet => ".cab",
        DetectedFileType.SevenZip => ".7z",
        DetectedFileType.GZip => ".gz",
        DetectedFileType.BZip2 => ".bz2",
        DetectedFileType.Xz => ".xz",
        DetectedFileType.Zstandard => ".zst",
        DetectedFileType.Tar => ".tar",
        DetectedFileType.Mp4 => ".mp4",
        DetectedFileType.Shortcut => ".lnk",
        DetectedFileType.Pdf => ".pdf",
        DetectedFileType.Png => ".png",
        DetectedFileType.Jpeg => ".jpg/.jpeg",
        DetectedFileType.Gif => ".gif",
        _ => null
    };

    private static MessageText Label(DetectedFileType type) => type switch
    {
        DetectedFileType.PortableExecutable => MessageText.Create("Backend.Core.FileTypeDetector.Label.PortableExecutable.01"),
        DetectedFileType.CompoundDocument => MessageText.Create("Backend.Core.FileTypeDetector.Label.CompoundDocument.01"),
        DetectedFileType.Zip => MessageText.Create("Backend.Core.FileTypeDetector.Label.Zip.01"),
        DetectedFileType.Rar => MessageText.Create("Backend.Core.FileTypeDetector.Label.Rar.01"),
        DetectedFileType.Cabinet => MessageText.Create("Backend.Core.FileTypeDetector.Label.Cabinet.01"),
        DetectedFileType.SevenZip => MessageText.Create("Backend.Core.FileTypeDetector.Label.SevenZip.01"),
        DetectedFileType.GZip => MessageText.Create("Backend.Core.FileTypeDetector.Label.GZip.01"),
        DetectedFileType.BZip2 => MessageText.Create("Backend.Core.FileTypeDetector.Label.BZip2.01"),
        DetectedFileType.Xz => MessageText.Create("Backend.Core.FileTypeDetector.Label.Xz.01"),
        DetectedFileType.Zstandard => MessageText.Create("Backend.Core.FileTypeDetector.Label.Zstandard.01"),
        DetectedFileType.Tar => MessageText.Create("Backend.Core.FileTypeDetector.Label.Tar.01"),
        DetectedFileType.Mp4 => MessageText.Create("Backend.Core.FileTypeDetector.Label.Mp4.01"),
        DetectedFileType.Shortcut => MessageText.Create("Backend.Core.FileTypeDetector.Label.Shortcut.01"),
        DetectedFileType.PowerShell => MessageText.Create("Backend.Core.FileTypeDetector.Label.PowerShell.01"),
        DetectedFileType.Batch => MessageText.Create("Backend.Core.FileTypeDetector.Label.Batch.01"),
        DetectedFileType.JavaScript => "JavaScript",
        DetectedFileType.Empty => MessageText.Create("Backend.Core.FileTypeDetector.Label.Empty.01"),
        _ => type.ToString()
    };
}
