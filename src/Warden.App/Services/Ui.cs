using System.Windows;

namespace Warden.App.Services;

/// <summary>
/// Modal bookkeeping. A Win32 MessageBox cannot be closed by us, so while one is up the app must not
/// tear down the window underneath it. Every MessageBox goes through here and bumps the depth counter;
/// a lock requested in the meantime is applied right after the box closes.
/// </summary>
public static class Ui
{
    public static int ModalDepth { get; private set; }

    public static MessageBoxResult Ask(Window owner, string text, string caption, MessageBoxButton buttons,
        MessageBoxImage icon, MessageBoxResult defaultResult)
    {
        ModalDepth++;
        try { return MessageBox.Show(owner, text, caption, buttons, icon, defaultResult); }
        finally
        {
            ModalDepth--;
            ((App)Application.Current).FlushPendingLockSoon();
        }
    }

    /// <summary>Marks a long-running operation (e.g. a sync started from Settings) as non-interruptible by lock.</summary>
    public static IDisposable Busy()
    {
        ModalDepth++;
        return new Release();
    }

    private sealed class Release : IDisposable
    {
        private bool _done;
        public void Dispose()
        {
            if (_done) return;
            _done = true;
            ModalDepth--;
            ((App)Application.Current).FlushPendingLockSoon();
        }
    }
}
