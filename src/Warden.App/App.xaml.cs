using System.Windows;
using System.Windows.Threading;
using Microsoft.Win32;
using Warden.App.Services;
using Warden.Core;

namespace Warden.App;

public partial class App : Application
{
    public static VaultSession Session { get; private set; } = null!;
    private MainWindow? _main;
    private bool _lockingFromCode;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // Allow a custom vault path for testing: Warden.exe --vault C:\path\to\file.wrdn
        var path = VaultFile.DefaultPath;
        for (int i = 0; i < e.Args.Length - 1; i++)
            if (e.Args[i] == "--vault") path = e.Args[i + 1];

        Session = new VaultSession(path);
        DispatcherUnhandledException += OnUnhandledException;
        SystemEvents.SessionSwitch += OnSessionSwitch;

        RunUnlockFlow();
    }

    /// <summary>Shows the unlock dialog; on success opens the main window, otherwise exits.</summary>
    private void RunUnlockFlow()
    {
        var unlock = new UnlockWindow(Session);
        if (unlock.ShowDialog() != true)
        {
            Shutdown();
            return;
        }
        _main = new MainWindow(Session);
        _main.Closed += (_, _) =>
        {
            if (_lockingFromCode) return;   // Lock() is handling the transition
            _main = null;
            Session.Lock();
            Shutdown();
        };
        _main.Show();
    }

    /// <summary>Lock requested from the UI (button, hotkey, auto-lock) or by Windows locking.</summary>
    public void LockFromUi()
    {
        if (!Session.IsUnlocked) return;
        ClipboardService.ClearIfOurs();
        _lockingFromCode = true;
        try
        {
            _main?.Close();
            _main = null;
        }
        finally { _lockingFromCode = false; }
        Session.Lock();
        RunUnlockFlow();
    }

    private void OnSessionSwitch(object sender, SessionSwitchEventArgs e)
    {
        if (e.Reason == SessionSwitchReason.SessionLock && Session.IsUnlocked && Session.Data.Settings.LockOnWindowsLock)
            Dispatcher.BeginInvoke(LockFromUi);
    }

    private void OnUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        // Message only: never include vault contents in an error dialog or log.
        MessageBox.Show("Warden hit an unexpected error:\n\n" + e.Exception.Message, "Warden",
            MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }

    protected override void OnExit(ExitEventArgs e)
    {
        SystemEvents.SessionSwitch -= OnSessionSwitch;
        ClipboardService.ClearIfOurs();
        if (Session.IsUnlocked) Session.Lock();
        base.OnExit(e);
    }
}
