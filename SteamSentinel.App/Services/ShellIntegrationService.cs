using System.Globalization;
using Microsoft.Win32;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.App.Services;

/// <summary>当前用户的 Windows 外壳集成状态（开机自启与右键菜单）。</summary>
public sealed record ShellIntegrationState(
    bool AutoStartEnabled,
    string? AutoStartCommand,
    bool FileContextMenuEnabled,
    bool DirectoryContextMenuEnabled,
    string? FileContextMenuLabel,
    string? DirectoryContextMenuLabel)
{
    /// <summary>文件与文件夹两项右键菜单是否均已就绪。</summary>
    public bool ContextMenuEnabled => FileContextMenuEnabled && DirectoryContextMenuEnabled;
}

/// <summary>
/// 纯 HKCU（当前用户）Windows 外壳集成管理服务。
/// 负责开机自启 Run 项与资源管理器右键预检菜单注册、双语标签刷新及卸载清理；
/// 支持注入自定义测试注册表前缀以完全隔离宿主机真实注册表。
/// </summary>
internal sealed class ShellIntegrationService
{
    /// <summary>开机自启注册表值名称。</summary>
    public const string AutoStartValueName = "SteamSentinelTray";

    /// <summary>托盘启动命令行参数。</summary>
    public const string TrayArgument = "--tray";

    /// <summary>右键菜单子键名称。</summary>
    public const string ContextMenuKeyName = "SteamSentinelInspect";

    /// <summary>右键沙箱预检命令行参数。</summary>
    public const string InspectArgument = "--inspect";

    internal const string DefaultRunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    internal const string DefaultFileContextMenuKeyPath = @"Software\Classes\*\shell\" + ContextMenuKeyName;
    internal const string DefaultDirectoryContextMenuKeyPath = @"Software\Classes\Directory\shell\" + ContextMenuKeyName;

    private readonly string? _registryRootPrefix;
    private readonly Func<string?> _defaultLauncherPathResolver;

    /// <summary>初始化纯 HKCU 外壳集成管理服务。</summary>
    /// <param name="registryRootPrefix">可选 HKCU 子键前缀（如 Software\SteamSentinelTests\&lt;guid&gt;），用于测试隔离。</param>
    /// <param name="defaultLauncherPathResolver">可选默认启动器路径解析器。</param>
    public ShellIntegrationService(
        string? registryRootPrefix = null,
        Func<string?>? defaultLauncherPathResolver = null)
    {
        _registryRootPrefix = NormalizeRegistryPrefix(registryRootPrefix);
        _defaultLauncherPathResolver = defaultLauncherPathResolver ?? ResolveDefaultLauncherPath;

        RunKeyPath = CombineRegistryPath(_registryRootPrefix, DefaultRunKeyPath);
        FileContextMenuKeyPath = CombineRegistryPath(_registryRootPrefix, DefaultFileContextMenuKeyPath);
        DirectoryContextMenuKeyPath = CombineRegistryPath(_registryRootPrefix, DefaultDirectoryContextMenuKeyPath);
    }

    /// <summary>当前实例使用的 HKCU Run 注册表路径。</summary>
    public string RunKeyPath { get; }

    /// <summary>当前实例使用的文件（*）右键菜单注册表路径。</summary>
    public string FileContextMenuKeyPath { get; }

    /// <summary>当前实例使用的目录（Directory）右键菜单注册表路径。</summary>
    public string DirectoryContextMenuKeyPath { get; }

    /// <summary>启用或移除当前用户开机托盘自启项。</summary>
    public void ApplyAutoStart(bool enabled, string? launcherPath = null)
    {
        using RegistryKey hkcu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
        if (!enabled)
        {
            using RegistryKey? runKey = hkcu.OpenSubKey(RunKeyPath, writable: true);
            runKey?.DeleteValue(AutoStartValueName, throwOnMissingValue: false);
            return;
        }

        string validated = ValidateLauncherPath(launcherPath ?? _defaultLauncherPathResolver());
        string command = BuildAutoStartCommand(validated);
        using RegistryKey writableRunKey = hkcu.CreateSubKey(RunKeyPath, writable: true)
            ?? throw new InvalidOperationException($"无法打开或创建注册表键：{RunKeyPath}");
        writableRunKey.SetValue(AutoStartValueName, command, RegistryValueKind.String);
    }

    /// <summary>启用或移除资源管理器文件与目录右键“用 SteamSentinel 沙箱预检”菜单。</summary>
    public void ApplyContextMenu(bool enabled, string? launcherPath = null)
    {
        using RegistryKey hkcu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
        if (!enabled)
        {
            hkcu.DeleteSubKeyTree(FileContextMenuKeyPath, throwOnMissingSubKey: false);
            hkcu.DeleteSubKeyTree(DirectoryContextMenuKeyPath, throwOnMissingSubKey: false);
            return;
        }

        string validated = ValidateLauncherPath(launcherPath ?? _defaultLauncherPathResolver());
        string label = DisplayText.Get("V050.Guard.ContextMenu.Inspect");
        string icon = BuildContextMenuIcon(validated);
        string command = BuildContextMenuCommand(validated);

        WriteContextMenuEntry(hkcu, FileContextMenuKeyPath, label, icon, command);
        WriteContextMenuEntry(hkcu, DirectoryContextMenuKeyPath, label, icon, command);
    }

    /// <summary>仅当右键菜单项已注册时，按当前或指定界面语言原地刷新菜单显示文本。</summary>
    public bool RefreshContextMenuLabels(CultureInfo? culture = null)
    {
        using IDisposable? cultureScope = culture is null ? null : DisplayText.UseCulture(culture);
        string label = DisplayText.Get("V050.Guard.ContextMenu.Inspect");

        using RegistryKey hkcu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
        bool updated = false;
        foreach (string keyPath in new[] { FileContextMenuKeyPath, DirectoryContextMenuKeyPath })
        {
            using RegistryKey? shellKey = hkcu.OpenSubKey(keyPath, writable: true);
            if (shellKey is null)
            {
                continue;
            }

            shellKey.SetValue(string.Empty, label, RegistryValueKind.String);
            updated = true;
        }

        return updated;
    }

    /// <summary>读取当前用户注册表中的开机自启与右键菜单状态。</summary>
    public ShellIntegrationState ReadState()
    {
        using RegistryKey hkcu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
        string? autoStartCommand = null;
        using (RegistryKey? runKey = hkcu.OpenSubKey(RunKeyPath, writable: false))
        {
            if (runKey?.GetValue(AutoStartValueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string rawRun &&
                !string.IsNullOrWhiteSpace(rawRun))
            {
                autoStartCommand = rawRun;
            }
        }

        (bool fileEnabled, string? fileLabel) = ReadContextMenuState(hkcu, FileContextMenuKeyPath);
        (bool dirEnabled, string? dirLabel) = ReadContextMenuState(hkcu, DirectoryContextMenuKeyPath);

        return new ShellIntegrationState(
            AutoStartEnabled: !string.IsNullOrWhiteSpace(autoStartCommand),
            AutoStartCommand: autoStartCommand,
            FileContextMenuEnabled: fileEnabled,
            DirectoryContextMenuEnabled: dirEnabled,
            FileContextMenuLabel: fileLabel,
            DirectoryContextMenuLabel: dirLabel);
    }

    /// <summary>移除全部由本服务写入的开机自启与右键菜单项（不删除测试前缀以外的宿主系统键）。</summary>
    public void RemoveAll()
    {
        ApplyAutoStart(enabled: false);
        ApplyContextMenu(enabled: false);
    }

    /// <summary>当存在测试隔离前缀时删除整个测试子键树，用于自检清理。</summary>
    internal void CleanupTestRoot()
    {
        if (string.IsNullOrEmpty(_registryRootPrefix))
        {
            return;
        }

        using RegistryKey hkcu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
        hkcu.DeleteSubKeyTree(_registryRootPrefix, throwOnMissingSubKey: false);
    }

    /// <summary>构造托盘自启命令行。</summary>
    public static string BuildAutoStartCommand(string launcherPath)
    {
        string validated = ValidateLauncherPath(launcherPath);
        return $"\"{validated}\" {TrayArgument}";
    }

    /// <summary>构造右键预检图标字段。</summary>
    public static string BuildContextMenuIcon(string launcherPath)
    {
        string validated = ValidateLauncherPath(launcherPath);
        return $"\"{validated}\",0";
    }

    /// <summary>构造右键预检命令行。</summary>
    public static string BuildContextMenuCommand(string launcherPath)
    {
        string validated = ValidateLauncherPath(launcherPath);
        return $"\"{validated}\" {InspectArgument} \"%1\"";
    }

    /// <summary>校验启动器路径：必须为本机安全非重解析点文件，且文件名为 SteamSentinel.exe。</summary>
    public static string ValidateLauncherPath(string? launcherPath)
    {
        if (!TryValidateLauncherPath(launcherPath, out string fullPath, out string? errorReason))
        {
            throw new InvalidDataException(errorReason ?? DisplayText.Format("V050.Guard.InvalidLauncherPath", launcherPath ?? string.Empty));
        }

        return fullPath;
    }

    /// <summary>尝试校验启动器路径是否指向本机非重解析点的 SteamSentinel.exe。</summary>
    public static bool TryValidateLauncherPath(string? launcherPath, out string fullPath, out string? errorReason)
    {
        fullPath = string.Empty;
        errorReason = null;

        if (string.IsNullOrWhiteSpace(launcherPath) ||
            launcherPath.Length > 2048 ||
            launcherPath.Any(char.IsControl) ||
            launcherPath.Contains('"', StringComparison.Ordinal) ||
            launcherPath.Contains('%', StringComparison.Ordinal))
        {
            errorReason = DisplayText.Format("V050.Guard.InvalidLauncherPath", launcherPath ?? string.Empty);
            return false;
        }

        if (!Path.IsPathFullyQualified(launcherPath) ||
            launcherPath.StartsWith(@"\\", StringComparison.Ordinal))
        {
            errorReason = DisplayText.Format("V050.Guard.InvalidLauncherPath", launcherPath);
            return false;
        }

        string candidate;
        try
        {
            candidate = Path.GetFullPath(launcherPath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            errorReason = DisplayText.Format("V050.Guard.InvalidLauncherPath", launcherPath);
            return false;
        }

        if (!Path.GetFileName(candidate).Equals("SteamSentinel.exe", StringComparison.OrdinalIgnoreCase) ||
            !ContentDiscovery.IsLocalSafePath(candidate) ||
            Validation.ContainsReparsePoint(candidate) ||
            !File.Exists(candidate) ||
            Directory.Exists(candidate))
        {
            errorReason = DisplayText.Format("V050.Guard.InvalidLauncherPath", launcherPath);
            return false;
        }

        fullPath = candidate;
        return true;
    }

    private static string? ResolveDefaultLauncherPath()
    {
        string baseCandidate = Path.Combine(AppContext.BaseDirectory, "SteamSentinel.exe");
        if (File.Exists(baseCandidate))
        {
            return baseCandidate;
        }

        return Environment.ProcessPath;
    }

    private static void WriteContextMenuEntry(
        RegistryKey hkcu,
        string keyPath,
        string label,
        string icon,
        string command)
    {
        using RegistryKey shellKey = hkcu.CreateSubKey(keyPath, writable: true)
            ?? throw new InvalidOperationException($"无法创建右键菜单注册表键：{keyPath}");
        shellKey.SetValue(string.Empty, label, RegistryValueKind.String);
        shellKey.SetValue("Icon", icon, RegistryValueKind.String);

        using RegistryKey commandKey = shellKey.CreateSubKey("command", writable: true)
            ?? throw new InvalidOperationException($"无法创建右键菜单命令子键：{keyPath}\\command");
        commandKey.SetValue(string.Empty, command, RegistryValueKind.String);
    }

    private static (bool Enabled, string? Label) ReadContextMenuState(RegistryKey hkcu, string keyPath)
    {
        using RegistryKey? shellKey = hkcu.OpenSubKey(keyPath, writable: false);
        if (shellKey is null)
        {
            return (false, null);
        }

        string? label = shellKey.GetValue(string.Empty, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
        using RegistryKey? commandKey = shellKey.OpenSubKey("command", writable: false);
        string? command = commandKey?.GetValue(string.Empty, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
        bool enabled = !string.IsNullOrWhiteSpace(command) &&
                       command.Contains(InspectArgument, StringComparison.Ordinal);
        return (enabled, label);
    }

    private static string? NormalizeRegistryPrefix(string? rawPrefix)
    {
        if (string.IsNullOrWhiteSpace(rawPrefix))
        {
            return null;
        }

        string unified = rawPrefix.Trim().Replace('/', '\\').Trim('\\');
        if (unified.Length == 0 ||
            unified.Length > 256 ||
            unified.Any(char.IsControl) ||
            unified.IndexOfAny([':', '*', '?', '"', '<', '>', '|']) >= 0)
        {
            throw new ArgumentException(DisplayText.Format("V050.Guard.InvalidRegistryPrefix", rawPrefix), nameof(rawPrefix));
        }

        string[] parts = unified.Split('\\');
        if (parts.Length == 0 || parts.Any(part => string.IsNullOrWhiteSpace(part) || part is "." or ".."))
        {
            throw new ArgumentException(DisplayText.Format("V050.Guard.InvalidRegistryPrefix", rawPrefix), nameof(rawPrefix));
        }

        return string.Join('\\', parts);
    }

    private static string CombineRegistryPath(string? prefix, string relative) =>
        string.IsNullOrEmpty(prefix) ? relative : $"{prefix}\\{relative}";
}
