using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Warden.App.Services;

/// <summary>
/// Keeps one Warden process per vault file in this Windows session. A second launch signals the first
/// (which brings its window forward) and exits. Different --vault paths (dev/test vaults) run side by side.
/// </summary>
internal static class SingleInstance
{
    private static Mutex? _mutex;
    private static EventWaitHandle? _activate;
    private static RegisteredWaitHandle? _wait;

    /// <returns>true if this is the first instance; false if another one was signalled and we should exit.</returns>
    public static bool TryClaim(string vaultPath, Action onActivateRequested)
    {
        var id = InstanceId(vaultPath);
        _mutex = new Mutex(initiallyOwned: true, @"Local\Warden.Instance." + id, out bool createdNew);
        var activate = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\Warden.Activate." + id);

        if (!createdNew)
        {
            // We were launched by the user, so we hold foreground rights; hand them to the running instance.
            AllowSetForegroundWindow(ASFW_ANY);
            activate.Set();
            activate.Dispose();
            _mutex.Dispose();
            _mutex = null;
            return false;
        }

        _activate = activate;
        _wait = ThreadPool.RegisterWaitForSingleObject(activate, (_, _) => onActivateRequested(), null, Timeout.Infinite, executeOnlyOnce: false);
        return true;
    }

    public static void Release()
    {
        _wait?.Unregister(null);
        _activate?.Dispose();
        try { _mutex?.ReleaseMutex(); } catch (ApplicationException) { /* not owned by this thread */ }
        _mutex?.Dispose();
    }

    private static string InstanceId(string vaultPath)
    {
        var normalized = System.IO.Path.GetFullPath(vaultPath).ToUpperInvariant();
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalized)))[..16];
    }

    private const int ASFW_ANY = -1;

    [DllImport("user32.dll")]
    private static extern bool AllowSetForegroundWindow(int processId);
}

/// <summary>
/// Explicit AppUserModelID so the taskbar groups every Warden window under one button and a pinned
/// Warden (or the Start-menu shortcut, which carries the same ID) launches and tracks this app.
/// </summary>
internal static class AppIdentity
{
    public const string AppUserModelId = "trn2fixer.Warden";

    public static void Apply() => _ = SetCurrentProcessExplicitAppUserModelID(AppUserModelId);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SetCurrentProcessExplicitAppUserModelID(string appId);
}
