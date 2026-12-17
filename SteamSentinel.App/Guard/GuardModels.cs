using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.App.Guard;

/// <summary>主动哨兵触发的统一实时告警事件模型。</summary>
/// <param name="AlertId">本次告警唯一标识。</param>
/// <param name="Severity">告警严重程度。</param>
/// <param name="TitleText">可双语渲染的告警标题。</param>
/// <param name="DetailText">可双语渲染的告警详情。</param>
/// <param name="TargetPath">触发告警的文件、目录或注册表目标路径。</param>
/// <param name="Finding">关联的结构化发现记录（若存在）。</param>
/// <param name="PartialReport">关联的局部扫描报告（若存在，如工坊增量预检报告）。</param>
/// <param name="DetectedAtUtc">检测到异常的 UTC 时间戳。</param>
public sealed record GuardAlertEvent(
    Guid AlertId,
    FindingSeverity Severity,
    MessageText TitleText,
    MessageText DetailText,
    string TargetPath,
    Finding? Finding,
    ScanReport? PartialReport,
    DateTimeOffset DetectedAtUtc)
{
    /// <summary>按当前应用显示语言渲染后的标题文本。</summary>
    public string DisplayTitle => TitleText.Display;

    /// <summary>按当前应用显示语言渲染后的详情文本。</summary>
    public string DisplayDetail => DetailText.Display;
}

/// <summary>线程安全的主动哨兵暂停状态控制器（支持无限期暂停与定时自动恢复）。</summary>
public sealed class GuardPauseState
{
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly object _sync = new();
    private DateTimeOffset? _pausedUntilUtc;
    private bool _indefinitelyPaused;

    /// <summary>初始化暂停状态控制器。</summary>
    public GuardPauseState(Func<DateTimeOffset>? utcNow = null) =>
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);

    /// <summary>当前设定的暂停到期 UTC 时间；未设置定时暂停或已过期时返回 null。</summary>
    public DateTimeOffset? PausedUntilUtc
    {
        get
        {
            lock (_sync)
            {
                if (_pausedUntilUtc is { } until && until <= _utcNow())
                {
                    _pausedUntilUtc = null;
                }

                return _pausedUntilUtc;
            }
        }
    }

    /// <summary>当前是否处于静音暂停状态。</summary>
    public bool IsPaused
    {
        get
        {
            lock (_sync)
            {
                if (_indefinitelyPaused)
                {
                    return true;
                }

                if (_pausedUntilUtc is { } until)
                {
                    if (until > _utcNow())
                    {
                        return true;
                    }

                    _pausedUntilUtc = null;
                }

                return false;
            }
        }
    }

    /// <summary>立即进入无限期暂停，直到调用 Resume。</summary>
    public void Pause()
    {
        lock (_sync)
        {
            _indefinitelyPaused = true;
            _pausedUntilUtc = null;
        }
    }

    /// <summary>暂停指定时长，到期后自动恢复监控。</summary>
    public void PauseFor(TimeSpan duration)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(duration, TimeSpan.Zero);
        lock (_sync)
        {
            _indefinitelyPaused = false;
            _pausedUntilUtc = _utcNow().Add(duration);
        }
    }

    /// <summary>按给定的 UTC 截止时间戳同步暂停状态；传入 null 或过去时间表示恢复。</summary>
    public void PauseUntil(DateTimeOffset? pausedUntilUtc)
    {
        lock (_sync)
        {
            _indefinitelyPaused = false;
            _pausedUntilUtc = pausedUntilUtc is { } until && until > _utcNow() ? until : null;
        }
    }

    /// <summary>立即结束暂停并恢复监控。</summary>
    public void Resume()
    {
        lock (_sync)
        {
            _indefinitelyPaused = false;
            _pausedUntilUtc = null;
        }
    }
}

/// <summary>哨兵只读文件校验与增量 IEEE 802.3 CRC32 计算辅助类。</summary>
internal static class GuardSafeFile
{
    private const uint Crc32Polynomial = 0xEDB88320u;
    private static readonly uint[] Crc32Table = BuildCrc32Table();

    /// <summary>以只读、防重定向且校验最终物理路径的方式安全打开本地普通文件。</summary>
    internal static FileStream OpenReadOnly(string path)
    {
        if (!ContentDiscovery.IsLocalSafePath(path) || Validation.ContainsReparsePoint(path))
        {
            throw new UnauthorizedAccessException($"拒绝访问不安全或包含重解析点的本地路径：{path}");
        }

        string requested = Path.GetFullPath(path);
        SafeFileHandle handle = CreateFileW(
            EncodeLocalNativePath(requested),
            0x80000000, // GENERIC_READ
            1,          // FILE_SHARE_READ
            IntPtr.Zero,
            3,          // OPEN_EXISTING
            0x00200000 | 0x08000000 | 0x40000000, // FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OVERLAPPED
            IntPtr.Zero);

        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new Win32Exception(error);
        }

        try
        {
            ValidateOpenHandle(handle, requested);
            return new FileStream(handle, FileAccess.Read, 64 * 1024, isAsync: true);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>校验已打开句柄既非重解析点且最终路径与请求路径一致。</summary>
    internal static void ValidateOpenHandle(SafeFileHandle handle, string requestedFullPath)
    {
        if (!GetFileInformationByHandleEx(handle, 9, out AttributeTag attributes, 8) ||
            (attributes.Attributes & 0x400) != 0)
        {
            throw new UnauthorizedAccessException("拒绝读取带重解析点标记的文件句柄。");
        }

        char[] buffer = new char[Math.Min(32768, Math.Max(512, requestedFullPath.Length + 16))];
        uint length = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Length, 0);
        if (length >= buffer.Length && length < 32768)
        {
            buffer = new char[length + 1];
            length = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Length, 0);
        }

        if (length == 0 || length >= buffer.Length)
        {
            throw new IOException("无法解析文件句柄的最终本地路径。");
        }

        string final = new(buffer, 0, (int)length);
        if (final.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            final = final[4..];
        }

        if (!requestedFullPath.Equals(final, StringComparison.OrdinalIgnoreCase) ||
            !ContentDiscovery.IsLocalSafePath(requestedFullPath))
        {
            throw new UnauthorizedAccessException("文件最终路径校验失败。");
        }
    }

    /// <summary>流式增量更新 IEEE 802.3 CRC32 状态（初始值 0xFFFFFFFF，结束需与 0xFFFFFFFF 异或）。</summary>
    internal static uint UpdateCrc32(uint currentCrc, ReadOnlySpan<byte> data)
    {
        uint crc = currentCrc;
        uint[] table = Crc32Table;
        foreach (byte b in data)
        {
            crc = (crc >> 8) ^ table[(crc ^ b) & 0xFF];
        }

        return crc;
    }

    private static string EncodeLocalNativePath(string fullPath)
    {
        if (!Path.IsPathFullyQualified(fullPath) || fullPath.StartsWith(@"\\", StringComparison.Ordinal))
        {
            throw new ArgumentException("必须提供完全限定的本地驱动器路径。", nameof(fullPath));
        }

        string canonical = Path.GetFullPath(fullPath);
        if (canonical.Length < 3 || canonical[1] != ':' || canonical[2] != Path.DirectorySeparatorChar || canonical.IndexOf(':', 2) >= 0)
        {
            throw new ArgumentException("必须提供本地驱动器路径。", nameof(fullPath));
        }

        return canonical.Length >= 248 ? @"\\?\" + canonical : canonical;
    }

    private static uint[] BuildCrc32Table()
    {
        uint[] table = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            uint crc = i;
            for (int bit = 0; bit < 8; bit++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ Crc32Polynomial : crc >> 1;
            }

            table[i] = crc;
        }

        return table;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AttributeTag
    {
        public uint Attributes;
        public uint Tag;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(
        SafeFileHandle hFile,
        int fileInformationClass,
        out AttributeTag lpFileInformation,
        uint dwBufferSize);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(
        SafeFileHandle hFile,
        [Out] char[] lpszFilePath,
        uint cchFilePath,
        uint dwFlags);
}
