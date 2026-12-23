using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Shell;

namespace Warden.App.Controls;

/// <summary>
/// Borderless window with our own title bar (see TitleBar). Handles the things WindowStyle=None forgets:
/// rounded corners on Windows 11, not overflowing the screen when maximized, and a 1px outline.
/// Every Warden window is also kept out of screenshots and screen sharing unless the user turns that off.
/// </summary>
public class ChromeWindow : Window
{
    /// <summary>Taskbar / Alt+Tab icon shared by every window.</summary>
    private static readonly System.Windows.Media.ImageSource AppIcon =
        System.Windows.Media.Imaging.BitmapFrame.Create(new Uri("pack://application:,,,/Assets/warden.ico"));

    private const uint WDA_NONE = 0x0;
    private const uint WDA_MONITOR = 0x1;                // older Windows 10: the window is captured as a black box
    private const uint WDA_EXCLUDEFROMCAPTURE = 0x11;    // Windows 10 2004+: the window is left out of captures entirely

    /// <summary>
    /// When true, Warden's windows do not appear in screenshots, recordings or screen sharing. On by default
    /// (the unlock screen is shown before any setting can be read); the vault's setting is applied after unlock.
    /// </summary>
    public static bool BlockCapture { get; private set; } = true;

    /// <summary>Set by the --allow-capture switch: capture stays allowed whatever the vault's setting says (UI tests, support).</summary>
    public static bool CaptureAlwaysAllowed { get; set; }

    /// <summary>Applies the setting to every open window and to windows opened later.</summary>
    public static void SetBlockCapture(bool block)
    {
        BlockCapture = block && !CaptureAlwaysAllowed;
        if (Application.Current is null) return;
        foreach (var w in Application.Current.Windows.OfType<ChromeWindow>()) w.ApplyCaptureProtection();
    }

    public ChromeWindow()
    {
        Style = (Style)Application.Current.FindResource(typeof(Window));
        Icon = AppIcon;
        WindowChrome.SetWindowChrome(this, new WindowChrome
        {
            CaptionHeight = 40,
            ResizeBorderThickness = new Thickness(6),
            GlassFrameThickness = new Thickness(0),
            CornerRadius = new CornerRadius(0),
            UseAeroCaptionButtons = false,
        });
        StateChanged += (_, _) => Padding = WindowState == WindowState.Maximized ? new Thickness(7) : new Thickness(0);
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        var handle = new WindowInteropHelper(this).Handle;
        // DWMWA_WINDOW_CORNER_PREFERENCE = 33, DWMWCP_ROUND = 2. Fails harmlessly on Windows 10.
        int preference = 2;
        _ = DwmSetWindowAttribute(handle, 33, ref preference, sizeof(int));
        ApplyCaptureProtection();
    }

    private void ApplyCaptureProtection()
    {
        var handle = new WindowInteropHelper(this).Handle;
        if (handle == IntPtr.Zero) return;
        if (!BlockCapture || CaptureAlwaysAllowed) { SetWindowDisplayAffinity(handle, WDA_NONE); return; }
        if (!SetWindowDisplayAffinity(handle, WDA_EXCLUDEFROMCAPTURE)) SetWindowDisplayAffinity(handle, WDA_MONITOR);
    }

    public void Minimize() => WindowState = WindowState.Minimized;
    public void ToggleMaximize() => WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetWindowDisplayAffinity(IntPtr hwnd, uint affinity);
}
