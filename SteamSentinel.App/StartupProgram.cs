using System.Globalization;
using System.Runtime.CompilerServices;
using SteamSentinel.App.Localization;
using SteamSentinel.App.Services;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.App;

internal static class StartupProgram
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (StartupCompatibility.TryRunProbe(args, StartupRole.App, out int exitCode)) return exitCode;
        return RunApplication(args);
    }

    // Keep WPF construction/JIT and its settings, views and services out of the probe path.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static int RunApplication(string[] args)
    {
        SingleInstanceIpc? primaryIpc = null;
        try
        {
            LanguageStartupState startup = LanguageSettings.ResolveStartup(
                args,
                LanguageSettings.DefaultPath,
                CultureInfo.CurrentUICulture);

            if (!TryCoordinateSingleInstance(startup, out primaryIpc))
            {
                return 0;
            }

            App application = new();
            application.InitializeComponent();
            application.AttachInteractivePrimaryIpc(primaryIpc);
            return application.Run();
        }
        catch (Exception error)
        {
            string? reportPath = AppErrorLog.Write("ManagedStartup", error);
            App.ShowUnhandledError(error, reportPath);
            return 1;
        }
        finally
        {
            primaryIpc?.Dispose();
        }
    }

    /// <summary>解析单实例命令行转发目标（--tray 重复启动保持静默，--inspect 转发目标路径，其余正常唤醒主窗口）。</summary>
    internal static SingleInstanceCommand? ResolveForwardCommand(LanguageStartupState startup)
    {
        ArgumentNullException.ThrowIfNull(startup);
        if (startup.AdministratorWindowRequested)
        {
            return null;
        }

        if (!string.IsNullOrWhiteSpace(startup.InspectTargetPath))
        {
            return new SingleInstanceCommand(SingleInstanceCommandKind.Inspect, startup.InspectTargetPath);
        }

        if (startup.TrayRequested || startup.InvalidInspectTarget)
        {
            return null;
        }

        return new SingleInstanceCommand(SingleInstanceCommandKind.Show);
    }

    /// <summary>协调单实例互斥体：未存在主实例时持有并返回 true；若已有主实例则转发控制命令后返回 false。</summary>
    internal static bool TryCoordinateSingleInstance(
        LanguageStartupState startup,
        out SingleInstanceIpc? primaryIpc,
        Func<SingleInstanceIpc>? ipcFactory = null,
        TimeSpan? forwardTimeout = null)
    {
        ArgumentNullException.ThrowIfNull(startup);
        if (startup.AdministratorWindowRequested)
        {
            primaryIpc = null;
            return true;
        }

        SingleInstanceIpc ipc = ipcFactory?.Invoke() ?? new SingleInstanceIpc();
        if (ipc.TryAcquirePrimary())
        {
            primaryIpc = ipc;
            return true;
        }

        try
        {
            SingleInstanceCommand? command = ResolveForwardCommand(startup);
            if (command is not null)
            {
                TimeSpan effectiveTimeout = forwardTimeout ?? SingleInstanceIpc.DefaultTimeout;
                bool forwarded = ipc.TryForwardToRunningInstanceAsync(command, effectiveTimeout)
                    .GetAwaiter().GetResult();
                if (!forwarded)
                {
                    // 若主实例刚抢占互斥体仍在启动或刚退出，短等一次后重试抢占或再次转发。
                    Thread.Sleep(150);
                    if (ipc.TryAcquirePrimary())
                    {
                        primaryIpc = ipc;
                        return true;
                    }

                    _ = ipc.TryForwardToRunningInstanceAsync(command, effectiveTimeout)
                        .GetAwaiter().GetResult();
                }
            }

            ipc.Dispose();
            primaryIpc = null;
            return false;
        }
        catch
        {
            ipc.Dispose();
            throw;
        }
    }
}
