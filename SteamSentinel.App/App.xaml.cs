using SteamSentinel.Core.Reporting;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using SteamSentinel.App.Services;
using SteamSentinel.App.Localization;
using System.Globalization;
using System.Diagnostics;
using SteamSentinel.Core.Inspection;

namespace SteamSentinel.App;

public partial class App : Application
{
    internal bool AdministratorWindowRequested { get; private set; }
    internal bool IsInteractiveRuntime { get; private set; }
    internal LanguageStartupState? LanguageStartup { get; private set; }
    internal bool IsTrayStartup => IsInteractiveRuntime && LanguageStartup is { TrayRequested: true, AdministratorWindowRequested: false };
    internal string? InitialInspectTargetPath => IsInteractiveRuntime && LanguageStartup is { AdministratorWindowRequested: false } startup
        ? startup.InspectTargetPath
        : null;
    internal bool IsExplicitExitRequested { get; private set; }

    private SingleInstanceIpc? _primaryIpc;
    private readonly Queue<SingleInstanceCommand> _pendingIpcCommands = new();
    private Action<SingleInstanceCommand>? _liveIpcCommandHandler;
    private bool _handlingUnhandledError;

    internal void AttachInteractivePrimaryIpc(SingleInstanceIpc? ipc) => _primaryIpc = ipc;

    internal void RequestExplicitExit() => IsExplicitExitRequested = true;

    internal void RegisterLiveIpcCommandHandler(Action<SingleInstanceCommand> handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        _liveIpcCommandHandler = handler;
        while (_pendingIpcCommands.Count > 0)
        {
            handler(_pendingIpcCommands.Dequeue());
        }
    }

    internal void UnregisterLiveIpcCommandHandler() => _liveIpcCommandHandler = null;

    internal void InitializeDisplayLanguage(IReadOnlyList<string> arguments, string? settingsPath = null, CultureInfo? windowsUiLanguage = null)
    {
        LanguageStartup = LanguageSettings.ResolveStartup(arguments, settingsPath ?? LanguageSettings.DefaultPath,
            windowsUiLanguage ?? CultureInfo.CurrentUICulture);
        DisplayText.InitializeApplicationCulture(LanguageStartup.Culture);
        AdministratorWindowRequested = LanguageStartup.AdministratorWindowRequested;
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        // UiFixtureApplication 在泵送消息前会显式清空 StartupUri，以此隔离测试夹具与真实交互启动。
        IsInteractiveRuntime = StartupUri is not null;
        DispatcherUnhandledException += (_, args) =>
        {
            args.Handled = true;
            string? path = AppErrorLog.Write("DispatcherUnhandledException", args.Exception);
            if (_handlingUnhandledError) return;
            _handlingUnhandledError = true;
            try
            {
                try { if (MainWindow is MainWindow window) window.EnterRecoveryMode(); }
                catch (Exception recoveryError) { AppErrorLog.Write("UnhandledErrorRecovery", recoveryError); }
                ShowUnhandledError(args.Exception, path);
            }
            finally { _handlingUnhandledError = false; }
        };
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            if (args.ExceptionObject is Exception error) AppErrorLog.Write("FatalUnhandledException", error);
        };
        TaskScheduler.UnobservedTaskException += (_, args) => AppErrorLog.Write("UnobservedTaskException", args.Exception);
        // Resolve language before StartupUri creates views, after error reporting is installed.
        RenderOptions.ProcessRenderMode = RenderMode.SoftwareOnly;
        InitializeDisplayLanguage(e.Args);

        if (IsInteractiveRuntime && !AdministratorWindowRequested)
        {
            // 仅在真实主交互进程切为显式退出模式，支持隐藏主窗口常驻托盘并确保系统注销/关机时直接退出。
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            SessionEnding += (_, _) => RequestExplicitExit();
            if (_primaryIpc is { IsPrimaryOwner: true })
            {
                _primaryIpc.StartServer(command =>
                {
                    if (!Dispatcher.HasShutdownStarted && !Dispatcher.HasShutdownFinished)
                    {
                        Dispatcher.BeginInvoke(() => DispatchIpcCommand(command));
                    }
                });
            }
        }

        base.OnStartup(e);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _primaryIpc?.Dispose();
        _primaryIpc = null;
        base.OnExit(e);
    }

    private void DispatchIpcCommand(SingleInstanceCommand command)
    {
        if (_liveIpcCommandHandler is not null)
        {
            _liveIpcCommandHandler(command);
        }
        else
        {
            _pendingIpcCommands.Enqueue(command);
        }
    }

    internal static void ShowUnhandledError(Exception error, string? reportPath)
    {
        try
        {
            string message = DisplayText.Format("Ui.App.xaml.OnStartup.01", ScriptSignals.Redact(error.Message));
            message += "\n\n" + (reportPath is null ? DisplayText.Get("Ui.App.ErrorReport.Unavailable")
                : DisplayText.Format("Ui.App.ErrorReport.Saved", reportPath));
            MessageBoxResult choice = MessageBox.Show(message, "SteamSentinel",
                reportPath is null ? MessageBoxButton.OK : MessageBoxButton.YesNo, MessageBoxImage.Error);
            if (reportPath is not null && choice == MessageBoxResult.Yes)
                Process.Start(new ProcessStartInfo(reportPath) { UseShellExecute = true });
        }
        catch (Exception dialogError) { AppErrorLog.Write("ErrorReportDialog", dialogError); }
    }
}
