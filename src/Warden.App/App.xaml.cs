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
    private bool _lockPending;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        AppIdentity.Apply();

        // Allow a custom vault path for testing: Warden.exe --vault C:\path\to\file.wrdn
        var path = VaultFile.DefaultPath;
        for (int i = 0; i < e.Args.Length - 1; i++)
            if (e.Args[i] == "--vault") path = e.Args[i + 1];

        // Warden.exe --allow-capture: let screenshots and screen sharing see the windows for this run
        // (UI tests, or showing someone the app). Without it the vault's setting decides after unlock.
        if (e.Args.Contains("--allow-capture")) Controls.ChromeWindow.CaptureAlwaysAllowed = true;

        // One Warden per vault: a second launch (Start menu, taskbar, desktop) just brings the open one forward.
        if (!SingleInstance.TryClaim(path, () => Dispatcher.BeginInvoke(BringToFront)))
        {
            Shutdown();
            return;
        }

        Session = new VaultSession(path);
        DispatcherUnhandledException += OnUnhandledException;
        SystemEvents.SessionSwitch += OnSessionSwitch;

        RunUnlockFlow();
    }

    /// <summary>Shows the unlock dialog; on success opens the main window, otherwise exits.</summary>
    private void RunUnlockFlow()
    {
        // The unlock screen is always kept out of screenshots: no setting can be read before the vault is open.
        Controls.ChromeWindow.SetBlockCapture(true);
        var unlock = new UnlockWindow(Session);
        if (unlock.ShowDialog() != true)
        {
            Shutdown();
            return;
        }
        Controls.ChromeWindow.SetBlockCapture(Session.Data.Settings.BlockScreenCapture);
        _main = new MainWindow(Session);
        _main.Closed += (_, _) =>
        {
            if (_lockingFromCode) return;   // Lock() is handling the transition
            _main = null;
            Session.Lock();
            Shutdown();
        };
        _main.Show();

        if (Session.JustMigrated && TpmKeyStore.IsAvailable)
        {
            var answer = Ui.Ask(_main,
                "Your vault was upgraded to the new format. It still opens with your passphrase.\n\nSet up a PIN for this PC now? The PIN is checked by this PC's security chip and is the quickest way to unlock.",
                "Add a PIN?", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.Yes);
            if (answer == MessageBoxResult.Yes) _main.OpenSettings(startAddPin: true);
        }
    }

    /// <summary>
    /// Lock requested by the user, the idle timer, or Windows locking. If a MessageBox or a long operation
    /// is in progress the lock is deferred until it finishes; our own dialogs are closed first.
    /// </summary>
    public void RequestLock()
    {
        if (!Session.IsUnlocked) return;
        if (Ui.ModalDepth > 0)
        {
            _lockPending = true;
            return;
        }
        LockNow();
    }

    /// <summary>Called when a modal finishes. Runs any deferred lock after the current handler unwinds.</summary>
    public void FlushPendingLockSoon()
    {
        if (!_lockPending) return;
        Dispatcher.BeginInvoke(DispatcherPriority.Background, () =>
        {
            if (!_lockPending || Ui.ModalDepth > 0) return;
            _lockPending = false;
            if (Session.IsUnlocked) LockNow();
        });
    }

    private void LockNow()
    {
        _lockPending = false;
        ClipboardService.ClearIfOurs();
        _lockingFromCode = true;
        try
        {
            if (_main is not null)
            {
                CloseOwnedWindows(_main);
                _main.Close();
                _main = null;
            }
        }
        finally { _lockingFromCode = false; }
        Session.Lock();
        RunUnlockFlow();
    }

    /// <summary>Closes dialogs depth-first so no modal is left hanging over a window we are about to close.</summary>
    private static void CloseOwnedWindows(Window owner)
    {
        foreach (var child in owner.OwnedWindows.Cast<Window>().ToList())
        {
            CloseOwnedWindows(child);
            child.Close();
        }
    }

    /// <summary>Restores the main window if minimized and activates whichever of our windows is on top (a dialog, if one is open).</summary>
    private void BringToFront()
    {
        if (_main is not null && _main.WindowState == WindowState.Minimized) _main.WindowState = WindowState.Normal;
        var target = Windows.OfType<Window>().LastOrDefault(w => w.IsVisible && w.IsActive)
                     ?? Windows.OfType<Window>().LastOrDefault(w => w.IsVisible);
        if (target is null) return;
        if (target.WindowState == WindowState.Minimized) target.WindowState = WindowState.Normal;
        target.Activate();
        // Topmost toggle is the reliable way to surface over other apps once foreground rights were granted.
        target.Topmost = true;
        target.Topmost = false;
        target.Focus();
    }

    private void OnSessionSwitch(object sender, SessionSwitchEventArgs e)
    {
        if (e.Reason == SessionSwitchReason.SessionLock && Session.IsUnlocked && Session.Data.Settings.LockOnWindowsLock)
            Dispatcher.BeginInvoke(RequestLock);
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
        if (Session is not null && Session.IsUnlocked) Session.Lock();
        SingleInstance.Release();
        base.OnExit(e);
    }
}
