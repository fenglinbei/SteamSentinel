using System.Globalization;
using System.IO;
using System.Reflection;
using System.Resources;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Interop;
using System.Windows.Media;
using SteamSentinel.App.Localization;
using SteamSentinel.Core.Reporting;

namespace SteamSentinel.App.Guard;

/// <summary>
/// 纯 Win32 系统托盘宿主（基于 Shell_NotifyIconW、隐藏 HwndSource 消息窗口与 WPF 原生 ContextMenu）。
/// 严格不依赖 System.Windows.Forms，支持 TaskbarCreated 自动重注册、DestroyIcon 配对释放，
/// 以及 enableSystemTray=false 无副作用测试模式。
/// </summary>
internal sealed class TraySentinelHost : IDisposable
{
    internal const int CallbackMessageId = 0x8101; // WM_APP + 0x101
    internal const uint TrayIconId = 1;

    private const uint NimAdd = 0x00000000;
    private const uint NimModify = 0x00000001;
    private const uint NimDelete = 0x00000002;

    private const uint NifMessage = 0x00000001;
    private const uint NifIcon = 0x00000002;
    private const uint NifTip = 0x00000004;

    private const int WmNull = 0x0000;
    private const int WmContextMenu = 0x007B;
    private const int WmLButtonDblClk = 0x0203;
    private const int WmRButtonUp = 0x0205;
    private const int SmCxSmIcon = 49;
    private const int WsExToolWindow = 0x00000080;

    private readonly bool _enableSystemTray;
    private readonly ContextMenu _contextMenu;
    private readonly MenuItem _openMenuItem;
    private readonly MenuItem _quickScanMenuItem;
    private readonly MenuItem _checkUpdatesMenuItem;
    private readonly MenuItem _pauseToggleMenuItem;
    private readonly MenuItem _autoStartMenuItem;
    private readonly MenuItem _exitMenuItem;

    private HwndSource? _hwndSource;
    private IntPtr _trayIconHandle;
    private int _taskbarCreatedMessage;
    private bool _trayRegistered;
    private bool _disposed;

    /// <summary>当用户双击托盘图标或点击“打开主窗口”时触发。</summary>
    public event EventHandler? OpenMainWindowRequested;

    /// <summary>当用户点击“立即快速体检”时触发。</summary>
    public event EventHandler? QuickScanRequested;

    /// <summary>当用户点击“检查更新规则库”时触发。</summary>
    public event EventHandler? CheckUpdatesRequested;

    /// <summary>当用户点击暂停或恢复守护时触发（参数 true 表示请求暂停 1 小时，false 表示请求立即恢复）。</summary>
    public event EventHandler<bool>? PauseToggledRequested;

    /// <summary>当用户切换“开机自动守护”勾选状态时触发。</summary>
    public event EventHandler<bool>? AutoStartToggledRequested;

    /// <summary>当用户点击“彻底退出”时触发。</summary>
    public event EventHandler? ExitRequested;

    /// <summary>初始化纯 Win32 托盘宿主与原生 WPF 右键菜单。</summary>
    /// <param name="enableSystemTray">是否真实向 Windows 通知区域注册托盘图标（测试可传 false）。</param>
    /// <param name="guardEnabled">初始主动守护是否开启。</param>
    /// <param name="isPaused">初始是否处于暂停静音状态。</param>
    /// <param name="autoStartEnabled">初始是否开启开机自动守护。</param>
    public TraySentinelHost(
        bool enableSystemTray = true,
        bool guardEnabled = false,
        bool isPaused = false,
        bool autoStartEnabled = false)
    {
        _enableSystemTray = enableSystemTray;
        GuardEnabled = guardEnabled;
        IsPaused = isPaused;
        AutoStartEnabled = autoStartEnabled;

        _openMenuItem = new MenuItem { Name = "TrayOpenMenuItem", FontWeight = FontWeights.SemiBold };
        _openMenuItem.Click += (_, _) => OpenMainWindowRequested?.Invoke(this, EventArgs.Empty);

        _quickScanMenuItem = new MenuItem { Name = "TrayQuickScanMenuItem" };
        _quickScanMenuItem.Click += (_, _) => QuickScanRequested?.Invoke(this, EventArgs.Empty);

        _checkUpdatesMenuItem = new MenuItem { Name = "TrayCheckUpdatesMenuItem" };
        _checkUpdatesMenuItem.Click += (_, _) => CheckUpdatesRequested?.Invoke(this, EventArgs.Empty);

        _pauseToggleMenuItem = new MenuItem { Name = "TrayPauseToggleMenuItem" };
        _pauseToggleMenuItem.Click += (_, _) => PauseToggledRequested?.Invoke(this, !IsPaused);

        _autoStartMenuItem = new MenuItem
        {
            Name = "TrayAutoStartMenuItem",
            IsCheckable = true,
            IsChecked = autoStartEnabled
        };
        _autoStartMenuItem.Click += (_, _) =>
        {
            bool requested = _autoStartMenuItem.IsChecked;
            AutoStartEnabled = requested;
            AutoStartToggledRequested?.Invoke(this, requested);
        };

        _exitMenuItem = new MenuItem { Name = "TrayExitMenuItem" };
        _exitMenuItem.Click += (_, _) => ExitRequested?.Invoke(this, EventArgs.Empty);

        _contextMenu = new ContextMenu
        {
            Name = "TrayContextMenu",
            StaysOpen = false
        };
        _contextMenu.Items.Add(_openMenuItem);
        _contextMenu.Items.Add(_quickScanMenuItem);
        _contextMenu.Items.Add(_checkUpdatesMenuItem);
        _contextMenu.Items.Add(new Separator());
        _contextMenu.Items.Add(_pauseToggleMenuItem);
        _contextMenu.Items.Add(_autoStartMenuItem);
        _contextMenu.Items.Add(new Separator());
        _contextMenu.Items.Add(_exitMenuItem);

        WeakEventManager<Localizer, EventArgs>.AddHandler(
            Localizer.Instance,
            nameof(Localizer.LanguageChanged),
            OnLanguageChanged);

        RefreshLocalizedTexts();

        if (_enableSystemTray)
        {
            InitializeWin32TrayHost();
        }
    }

    /// <summary>宿主是否已释放。</summary>
    public bool IsDisposed => _disposed;

    /// <summary>系统托盘图标是否已成功向 Shell 注册。</summary>
    public bool IsSystemTrayActive => _trayRegistered;

    /// <summary>当前主动守护是否处于启用状态。</summary>
    public bool GuardEnabled { get; private set; }

    /// <summary>当前主动守护是否处于暂停状态。</summary>
    public bool IsPaused { get; private set; }

    /// <summary>当前是否已开启开机自动守护。</summary>
    public bool AutoStartEnabled { get; private set; }

    /// <summary>当前托盘悬停提示文本。</summary>
    public string CurrentTooltip { get; private set; } = string.Empty;

    /// <summary>最近一次尝试向系统托盘重注册（含 TaskbarCreated）的计数（用于测试与诊断）。</summary>
    internal int TrayRegistrationCount { get; private set; }

    internal ContextMenu ContextMenu => _contextMenu;
    internal MenuItem OpenMenuItem => _openMenuItem;
    internal MenuItem QuickScanMenuItem => _quickScanMenuItem;
    internal MenuItem CheckUpdatesMenuItem => _checkUpdatesMenuItem;
    internal MenuItem PauseToggleMenuItem => _pauseToggleMenuItem;
    internal MenuItem AutoStartMenuItem => _autoStartMenuItem;
    internal MenuItem ExitMenuItem => _exitMenuItem;
    internal IntPtr TrayIconHandle => _trayIconHandle;
    internal IntPtr MessageWindowHandle => _hwndSource?.Handle ?? IntPtr.Zero;

    /// <summary>同步更新守护开关、暂停状态与开机自启勾选态，并刷新菜单与 Win32 托盘提示。</summary>
    public void UpdateState(bool guardEnabled, bool isPaused, bool autoStartEnabled)
    {
        if (_disposed)
        {
            return;
        }

        GuardEnabled = guardEnabled;
        IsPaused = isPaused;
        AutoStartEnabled = autoStartEnabled;
        _autoStartMenuItem.IsChecked = autoStartEnabled;
        RefreshLocalizedTexts();
    }

    /// <summary>按当前应用语言即时刷新所有托盘菜单项与提示文本。</summary>
    public void RefreshLocalizedTexts()
    {
        if (_disposed)
        {
            return;
        }

        SetMenuText(_openMenuItem, DisplayText.Get("V050.Tray.Menu.OpenWindow"));
        SetMenuText(_quickScanMenuItem, DisplayText.Get("V050.Tray.Menu.QuickScan"));
        SetMenuText(_checkUpdatesMenuItem, DisplayText.Get("V050.Tray.Menu.CheckUpdates"));
        SetMenuText(_pauseToggleMenuItem, IsPaused
            ? DisplayText.Get("V050.Tray.Menu.ResumeGuard")
            : DisplayText.Get("V050.Tray.Menu.PauseOneHour"));
        _pauseToggleMenuItem.IsEnabled = GuardEnabled || IsPaused;
        SetMenuText(_autoStartMenuItem, DisplayText.Get("V050.Tray.Menu.AutoStart"));
        _autoStartMenuItem.IsChecked = AutoStartEnabled;
        SetMenuText(_exitMenuItem, DisplayText.Get("V050.Tray.Menu.Exit"));

        string tooltip = !GuardEnabled
            ? DisplayText.Get("V050.Tray.TooltipStandby")
            : IsPaused
                ? DisplayText.Get("V050.Tray.TooltipPaused")
                : DisplayText.Get("V050.Tray.TooltipActive");
        CurrentTooltip = TruncateTip(tooltip);

        if (_enableSystemTray && _trayRegistered)
        {
            RegisterOrUpdateTrayIcon(isAdd: false);
        }
    }

    /// <summary>从当前应用图标或内嵌 Assets/App.ico 资源提取原生 HICON（调用方必须使用 DestroyIcon 释放）。</summary>
    internal static IntPtr LoadEmbeddedTrayIconHandle(int desiredSizePx = 0, string? processPathOverride = null)
    {
        int targetSize = desiredSizePx > 0 ? desiredSizePx : Math.Clamp(GetSystemMetrics(SmCxSmIcon), 16, 64);
        string? processPath = processPathOverride ?? Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(processPath) &&
            File.Exists(processPath) &&
            Path.GetFileName(processPath).StartsWith("SteamSentinel", StringComparison.OrdinalIgnoreCase) &&
            !Path.GetFileName(processPath).Contains("SelfTest", StringComparison.OrdinalIgnoreCase))
        {
            uint extracted = ExtractIconExW(processPath, 0, out IntPtr largeIcon, out IntPtr smallIcon, 1);
            if (largeIcon != IntPtr.Zero)
            {
                DestroyIcon(largeIcon);
            }

            if (extracted > 0 && smallIcon != IntPtr.Zero)
            {
                return smallIcon;
            }

            if (smallIcon != IntPtr.Zero)
            {
                DestroyIcon(smallIcon);
            }
        }

        byte[]? icoBytes = ReadEmbeddedAppIconBytes();
        if (icoBytes is not null)
        {
            IntPtr fromResource = CreateIconHandleFromIcoBytes(icoBytes, targetSize);
            if (fromResource != IntPtr.Zero)
            {
                return fromResource;
            }
        }

        return IntPtr.Zero;
    }

    /// <summary>释放通过 LoadEmbeddedTrayIconHandle 获取的 HICON 句柄。</summary>
    internal static bool ReleaseIconHandle(IntPtr iconHandle) =>
        iconHandle != IntPtr.Zero && DestroyIcon(iconHandle);

    /// <summary>模拟托盘左键双击事件（供无真托盘自动化测试使用）。</summary>
    internal void SimulateDoubleClickForTesting()
    {
        bool handled = false;
        HandleWindowMessage(MessageWindowHandle, CallbackMessageId, new IntPtr(TrayIconId), new IntPtr(WmLButtonDblClk), ref handled);
    }

    /// <summary>模拟资源管理器重启广播 TaskbarCreated（供测试验证自动重注册逻辑）。</summary>
    internal void SimulateTaskbarCreatedForTesting()
    {
        if (_taskbarCreatedMessage == 0)
        {
            _taskbarCreatedMessage = 0xC001;
        }

        bool handled = false;
        HandleWindowMessage(MessageWindowHandle, _taskbarCreatedMessage, IntPtr.Zero, IntPtr.Zero, ref handled);
    }

    /// <summary>触发指定菜单项的点击行为（供自动化测试使用）。</summary>
    internal void TriggerMenuActionForTesting(MenuItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        if (item.IsCheckable)
        {
            item.IsChecked = !item.IsChecked;
        }

        item.RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
    }

    private void OnLanguageChanged(object? sender, EventArgs e) => RefreshLocalizedTexts();

    private void InitializeWin32TrayHost()
    {
        // 必须创建隐藏顶级工具窗口（不能使用 HWND_MESSAGE 父窗口 -3），否则无法接收 TaskbarCreated 广播。
        HwndSourceParameters parameters = new("SteamSentinelTrayHost")
        {
            Width = 0,
            Height = 0,
            PositionX = 0,
            PositionY = 0,
            WindowStyle = 0,
            ExtendedWindowStyle = WsExToolWindow
        };

        _hwndSource = new HwndSource(parameters);
        _hwndSource.AddHook(HandleWindowMessage);
        _taskbarCreatedMessage = RegisterWindowMessageW("TaskbarCreated");

        _trayIconHandle = LoadEmbeddedTrayIconHandle();
        RegisterOrUpdateTrayIcon(isAdd: true);
    }

    private IntPtr HandleWindowMessage(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (_disposed)
        {
            return IntPtr.Zero;
        }

        if (msg == CallbackMessageId)
        {
            int mouseMessage = unchecked((int)(lParam.ToInt64() & 0xFFFF));
            switch (mouseMessage)
            {
                case WmLButtonDblClk:
                    OpenMainWindowRequested?.Invoke(this, EventArgs.Empty);
                    handled = true;
                    break;
                case WmRButtonUp:
                case WmContextMenu:
                    if (_enableSystemTray)
                    {
                        ShowContextMenuAtCursor();
                    }
                    handled = true;
                    break;
            }
        }
        else if (_taskbarCreatedMessage != 0 && msg == _taskbarCreatedMessage)
        {
            TrayRegistrationCount++;
            if (_enableSystemTray)
            {
                RegisterOrUpdateTrayIcon(isAdd: true);
            }
            handled = true;
        }

        return IntPtr.Zero;
    }

    private void ShowContextMenuAtCursor()
    {
        if (_disposed || _hwndSource is null)
        {
            return;
        }

        RefreshLocalizedTexts();
        if (!GetCursorPos(out NativePoint pt))
        {
            return;
        }

        Point dipPoint = new(pt.X, pt.Y);
        if (_hwndSource.CompositionTarget is not null)
        {
            dipPoint = _hwndSource.CompositionTarget.TransformFromDevice.Transform(dipPoint);
        }

        // Win32 托盘上下文菜单必须在打开前将隐藏消息窗口置于前台，并在随后投递 WM_NULL 以确保失焦自动收起。
        _ = SetForegroundWindow(_hwndSource.Handle);
        _contextMenu.Placement = PlacementMode.AbsolutePoint;
        _contextMenu.HorizontalOffset = dipPoint.X;
        _contextMenu.VerticalOffset = dipPoint.Y;
        _contextMenu.IsOpen = true;
        _ = PostMessageW(_hwndSource.Handle, WmNull, IntPtr.Zero, IntPtr.Zero);
    }

    private void RegisterOrUpdateTrayIcon(bool isAdd)
    {
        if (_hwndSource is null || _hwndSource.IsDisposed)
        {
            return;
        }

        NOTIFYICONDATAW data = CreateNotifyIconData(_hwndSource.Handle);
        data.uFlags = NifMessage | NifTip | (_trayIconHandle != IntPtr.Zero ? NifIcon : 0);
        data.uCallbackMessage = CallbackMessageId;
        data.hIcon = _trayIconHandle;
        data.szTip = CurrentTooltip;

        if (isAdd)
        {
            TrayRegistrationCount++;
            if (Shell_NotifyIconW(NimAdd, ref data))
            {
                _trayRegistered = true;
            }
            else if (Shell_NotifyIconW(NimModify, ref data))
            {
                _trayRegistered = true;
            }
        }
        else if (_trayRegistered)
        {
            _ = Shell_NotifyIconW(NimModify, ref data);
        }
    }

    private void UnregisterTrayIcon()
    {
        if (!_trayRegistered || _hwndSource is null || _hwndSource.IsDisposed)
        {
            _trayRegistered = false;
            return;
        }

        NOTIFYICONDATAW data = CreateNotifyIconData(_hwndSource.Handle);
        _ = Shell_NotifyIconW(NimDelete, ref data);
        _trayRegistered = false;
    }

    private static NOTIFYICONDATAW CreateNotifyIconData(IntPtr hwnd) => new()
    {
        cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATAW>(),
        hWnd = hwnd,
        uID = TrayIconId,
        szTip = string.Empty,
        szInfo = string.Empty,
        szInfoTitle = string.Empty
    };

    private static void SetMenuText(MenuItem item, string text)
    {
        item.Header = text;
        AutomationProperties.SetName(item, text);
    }

    private static string TruncateTip(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return "SteamSentinel";
        }

        return value.Length <= 127 ? value : value[..127];
    }

    private static byte[]? ReadEmbeddedAppIconBytes()
    {
        Assembly assembly = typeof(TraySentinelHost).Assembly;
        try
        {
            ResourceManager rm = new("SteamSentinel.g", assembly);
            using UnmanagedMemoryStream? stream = rm.GetStream("assets/app.ico", CultureInfo.InvariantCulture);
            if (stream is not null)
            {
                using MemoryStream ms = new();
                stream.CopyTo(ms);
                return ms.ToArray();
            }
        }
        catch
        {
            // 若资源流不可用则尝试磁盘路径兜底。
        }

        string diskPath = Path.Combine(AppContext.BaseDirectory, "Assets", "App.ico");
        if (File.Exists(diskPath))
        {
            try
            {
                return File.ReadAllBytes(diskPath);
            }
            catch
            {
            }
        }

        return null;
    }

    private static IntPtr CreateIconHandleFromIcoBytes(ReadOnlySpan<byte> icoBytes, int desiredSize)
    {
        if (icoBytes.Length < 6)
        {
            return IntPtr.Zero;
        }

        ushort reserved = BitConverter.ToUInt16(icoBytes[0..2]);
        ushort type = BitConverter.ToUInt16(icoBytes[2..4]);
        ushort count = BitConverter.ToUInt16(icoBytes[4..6]);
        if (reserved != 0 || type != 1 || count == 0 || 6 + count * 16 > icoBytes.Length)
        {
            return IntPtr.Zero;
        }

        int bestOffset = -1;
        int bestLength = -1;
        int bestScore = int.MaxValue;
        int bestBitCount = -1;

        for (int i = 0; i < count; i++)
        {
            int entryBase = 6 + i * 16;
            int width = icoBytes[entryBase] == 0 ? 256 : icoBytes[entryBase];
            int height = icoBytes[entryBase + 1] == 0 ? 256 : icoBytes[entryBase + 1];
            ushort bitCount = BitConverter.ToUInt16(icoBytes[(entryBase + 6)..(entryBase + 8)]);
            int bytesInRes = BitConverter.ToInt32(icoBytes[(entryBase + 8)..(entryBase + 12)]);
            int imageOffset = BitConverter.ToInt32(icoBytes[(entryBase + 12)..(entryBase + 16)]);

            if (bytesInRes <= 0 || imageOffset < 6 + count * 16 || (long)imageOffset + bytesInRes > icoBytes.Length)
            {
                continue;
            }

            int dim = Math.Max(width, height);
            int delta = dim >= desiredSize ? (dim - desiredSize) : (1000 + (desiredSize - dim));
            if (delta < bestScore || (delta == bestScore && bitCount > bestBitCount))
            {
                bestScore = delta;
                bestBitCount = bitCount;
                bestOffset = imageOffset;
                bestLength = bytesInRes;
            }
        }

        if (bestOffset < 0 || bestLength <= 0)
        {
            return IntPtr.Zero;
        }

        byte[] frame = icoBytes.Slice(bestOffset, bestLength).ToArray();
        return CreateIconFromResourceEx(frame, (uint)frame.Length, isIcon: true, version: 0x00030000, desiredSize, desiredSize, flags: 0);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        WeakEventManager<Localizer, EventArgs>.RemoveHandler(
            Localizer.Instance,
            nameof(Localizer.LanguageChanged),
            OnLanguageChanged);

        if (_contextMenu.IsOpen)
        {
            _contextMenu.IsOpen = false;
        }

        UnregisterTrayIcon();

        if (_trayIconHandle != IntPtr.Zero)
        {
            _ = DestroyIcon(_trayIconHandle);
            _trayIconHandle = IntPtr.Zero;
        }

        if (_hwndSource is not null)
        {
            _hwndSource.RemoveHook(HandleWindowMessage);
            _hwndSource.Dispose();
            _hwndSource = null;
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    internal struct NOTIFYICONDATAW
    {
        public uint cbSize;
        public IntPtr hWnd;
        public uint uID;
        public uint uFlags;
        public uint uCallbackMessage;
        public IntPtr hIcon;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string szTip;

        public uint dwState;
        public uint dwStateMask;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string szInfo;

        public uint uTimeoutOrVersion;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string szInfoTitle;

        public uint dwInfoFlags;
        public Guid guidItem;
        public IntPtr hBalloonIcon;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativePoint
    {
        public int X;
        public int Y;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Shell_NotifyIconW(uint dwMessage, ref NOTIFYICONDATAW lpData);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint ExtractIconExW(
        string lpszFile,
        int nIconIndex,
        out IntPtr phiconLarge,
        out IntPtr phiconSmall,
        uint nIcons);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr CreateIconFromResourceEx(
        byte[] presbits,
        uint dwResSize,
        [MarshalAs(UnmanagedType.Bool)] bool isIcon,
        uint version,
        int cxDesired,
        int cyDesired,
        uint flags);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int RegisterWindowMessageW(string lpString);

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetCursorPos(out NativePoint lpPoint);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PostMessageW(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);
}
