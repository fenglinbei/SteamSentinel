using System.Text;
using System.Xml;
using Microsoft.Win32;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Steam;

namespace SteamSentinel.Core.Remediation;

/// <summary>One read-only autostart inventory per evaluation. Never resolve links through the shell.</summary>
internal sealed class ClosureReferenceProbe(ScanReport report, ClosurePreflightEnvironment? environment)
{
    private const long MaximumInventoryBytes = 64L * 1024 * 1024;
    private readonly List<string> _commands = [];
    private bool _loaded;
    private long _bytes;

    internal (bool Running, bool Unreadable, bool Autostart) Inspect(string path, ISet<string> incomplete)
    {
        bool running = false, unreadable = false;
        if (environment?.ProcessOverrides is { } overrides)
            running = overrides.Any(p => p.IsRunning && SamePath(p.Path, path));
        else if (environment?.SkipLiveProcessProbe != true)
        {
            try
            {
                var images = new SteamAlertWatchdogStateProbe.WindowsWatchdogStateSource().ReadImageInstances(path, default);
                unreadable = images.Count > SteamAlertWatchdogStateProbe.MaximumInstances;
                foreach (var image in images.Where(p => !p.Exited))
                {
                    if (!image.Readable) unreadable = true;
                    else if (SamePath(image.ImagePath, path)) running = true;
                }
            }
            catch (Exception ex) when (SteamAlertClosurePreflight.ReadFailure(ex)) { unreadable = true; }
        }
        if (unreadable) incomplete.Add("closure.live_process_unreadable");

        if (!_loaded)
        {
            _loaded = true;
            if (environment is not null)
            {
                foreach (var entry in environment.RunEntries ?? []) AddCommand(entry.Command, incomplete);
            }
            else
            {
                ReadRun(incomplete);
                ReadDirectory(RelatedTaskSnapshotReader.TaskRoot, true, incomplete);
                foreach (string directory in SteamConfigurationRepair.ShortcutDirectories())
                    ReadDirectory(directory, false, incomplete);
            }
            foreach (Finding entry in report.Findings.Where(f => f.Category == FindingCategory.Persistence ||
                f.RegistryKey is not null || f.Target.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) ||
                f.SuggestedActions.Contains(SuggestedActionKind.RemoveScheduledTask)))
            {
                AddCommand(entry.RelatedFilePath, incomplete);
                AddCommand(entry.ConfigurationSnapshot, incomplete);
                AddCommand(entry.Target, incomplete);
            }
        }
        string name = Path.GetFileName(path);
        string fullTarget = Path.GetFullPath(path);
        bool autostart = _commands.Any(command => CommandReferencesPath(command, fullTarget, name));
        return (running, unreadable, autostart);
    }

    private static bool CommandReferencesPath(string command, string fullTarget, string fileName)
    {
        if (command.Contains(fullTarget, StringComparison.OrdinalIgnoreCase)) return true;
        string trimmed = command.Trim().Trim('"');
        if (trimmed.Equals(fileName, StringComparison.OrdinalIgnoreCase)) return true;
        if (fileName.Equals("systray.exe", StringComparison.OrdinalIgnoreCase) &&
            command.Contains(fileName, StringComparison.OrdinalIgnoreCase) &&
            !Path.IsPathFullyQualified(command.TrimStart('"')))
            return true;
        // 提取命令行中的绝对路径片段并通过 GetFullPath 规整，防止 \. 或 \.. 等价写法绕过匹配。
        foreach (string candidate in ExtractPathCandidates(command))
        {
            if (SamePath(candidate, fullTarget)) return true;
        }
        return false;
    }

    private static IEnumerable<string> ExtractPathCandidates(string command)
    {
        int i = 0;
        while (i < command.Length)
        {
            while (i < command.Length && char.IsWhiteSpace(command[i])) i++;
            if (i >= command.Length) yield break;
            if (command[i] == '"')
            {
                int end = command.IndexOf('"', i + 1);
                if (end > i + 1)
                {
                    string quoted = command[(i + 1)..end].Trim();
                    if (Path.IsPathFullyQualified(quoted)) yield return quoted;
                    i = end + 1;
                    continue;
                }
            }
            int tokenEnd = command.IndexOfAny([' ', '\t', ',', ';'], i);
            string token = (tokenEnd < 0 ? command[i..] : command[i..tokenEnd]).Trim().Trim('"');
            if (Path.IsPathFullyQualified(token)) yield return token;
            if (tokenEnd < 0) yield break;
            i = tokenEnd + 1;
        }
    }

    private static bool SamePath(string? candidate, string path) =>
        !string.IsNullOrWhiteSpace(candidate) && Path.IsPathFullyQualified(candidate) &&
        Path.GetFullPath(candidate).Equals(Path.GetFullPath(path), StringComparison.OrdinalIgnoreCase);

    internal bool MatchesSystemTray(string hash)
    {
        try
        {
            string directory = environment?.System32Directory ?? Environment.GetFolderPath(Environment.SpecialFolder.System);
            if (!FileScopeSafety.IsLocalFilePath(directory)) return false;
            string path = Path.Combine(directory, "systray.exe");
            if (new DriveInfo(Path.GetPathRoot(path)!).DriveType == DriveType.Network ||
                SteamAlertClosurePreflight.Collector.FirstReparsePoint(path) is not null) return false;
            using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            FileScopeSafety.ValidateHandlePath(stream.SafeFileHandle, path);
            if (stream.Length is <= 0 or > 16 * 1024 * 1024) return false;
            string systemHash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(stream));
            FileScopeSafety.ValidateHandlePath(stream.SafeFileHandle, path);
            return systemHash.Equals(hash, StringComparison.Ordinal);
        }
        catch (Exception ex) when (SteamAlertClosurePreflight.ReadFailure(ex)) { return false; }
    }

    private void AddCommand(string? value, ISet<string> incomplete)
    {
        if (string.IsNullOrWhiteSpace(value)) return;
        if (value.Length > 32768 || _commands.Count >= 16384 || (_bytes += value.Length * 2L) > MaximumInventoryBytes)
        {
            incomplete.Add("closure.autostart_limit");
            return;
        }
        _commands.Add(Environment.ExpandEnvironmentVariables(value).Replace('/', '\\'));
    }

    private void ReadRun(ISet<string> incomplete)
    {
        foreach (var (hive, view) in new[]
        {
            (RegistryHive.CurrentUser, RegistryView.Default), (RegistryHive.LocalMachine, RegistryView.Registry32),
            (RegistryHive.LocalMachine, RegistryView.Registry64)
        })
            foreach (string name in new[] { "Run", "RunOnce" })
            {
                try
                {
                    using RegistryKey root = RegistryKey.OpenBaseKey(hive, view);
                    using RegistryKey? key = root.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\" + name, writable: false);
                    if (key is null) continue;
                    if (key.ValueCount > 4096) { incomplete.Add("closure.autostart_limit"); continue; }
                    foreach (string value in key.GetValueNames())
                        if (key.GetValue(value, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string command)
                            AddCommand(command, incomplete);
                }
                catch (Exception ex) when (SteamAlertClosurePreflight.ReadFailure(ex)) { incomplete.Add("closure.run_unreadable"); }
            }
    }

    private void ReadDirectory(string root, bool tasks, ISet<string> incomplete)
    {
        string failure = tasks ? "closure.scheduled_tasks_access_denied" : "closure.shortcuts_unreadable";
        try
        {
            if (!ContentDiscovery.IsLocalSafePath(root)) { incomplete.Add(failure); return; }
            try { _ = File.GetAttributes(root); }
            catch (Exception ex) when (!tasks && ex is FileNotFoundException or DirectoryNotFoundException) { return; }
            List<string> notes = [];
            foreach (string path in ContentDiscovery.Files(root, notes, 4096, 12))
            {
                if (_bytes >= MaximumInventoryBytes) { incomplete.Add("closure.autostart_limit"); break; }
                try
                {
                    if (tasks)
                    {
                        string taskName = "\\" + Path.GetRelativePath(root, path);
                        RelatedTaskSnapshot task = RelatedTaskSnapshotReader.ReadUnderRootAsync(taskName, root, default,
                            n => _bytes += n).GetAwaiter().GetResult();
                        foreach (string invocation in task.Invocations) AddCommand(invocation, incomplete);
                    }
                    else if (path.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
                    {
                        using FileStream input = RelatedArtifactReader.Open(path);
                        if (input.Length > SteamConfigurationRepair.MaximumBytes)
                        {
                            incomplete.Add(failure);
                            continue;
                        }
                        _bytes += input.Length;
                        byte[] bytes = new byte[checked((int)input.Length)];
                        input.ReadExactly(bytes);
                        var link = ShortcutInspector.Inspect(bytes);
                        AddCommand(link.Target, incomplete);
                        AddCommand(link.Arguments, incomplete);
                        // 快捷方式解析不完整时必须记录未完成标记（fail-closed），绝不静默跳过潜在自启引用。
                        if (!link.Complete)
                        {
                            incomplete.Add("closure.shortcut_unreadable");
                            if (Encoding.Latin1.GetString(bytes).Contains("systray.exe", StringComparison.OrdinalIgnoreCase) ||
                                Encoding.Unicode.GetString(bytes).Contains("systray.exe", StringComparison.OrdinalIgnoreCase) ||
                                bytes.Length > 1 && Encoding.Unicode.GetString(bytes.AsSpan(1)).Contains("systray.exe", StringComparison.OrdinalIgnoreCase))
                                AddCommand("systray.exe", incomplete);
                        }
                    }
                }
                catch (Exception ex) when (SteamAlertClosurePreflight.ReadFailure(ex) || ex is XmlException) { incomplete.Add(failure); }
            }
            if (notes.Count > 0) incomplete.Add(failure);
        }
        catch (Exception ex) when (SteamAlertClosurePreflight.ReadFailure(ex)) { incomplete.Add(failure); }
    }
}
