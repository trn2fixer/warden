using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Shell;

namespace Warden.App.Controls;

/// <summary>
/// Borderless window with our own title bar (see TitleBar). Handles the things WindowStyle=None forgets:
/// rounded corners on Windows 11, not overflowing the screen when maximized, and a 1px outline.
/// </summary>
public class ChromeWindow : Window
{
    /// <summary>Taskbar / Alt+Tab icon shared by every window.</summary>
    private static readonly System.Windows.Media.ImageSource AppIcon =
        System.Windows.Media.Imaging.BitmapFrame.Create(new Uri("pack://application:,,,/Assets/warden.ico"));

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
    }

    public void Minimize() => WindowState = WindowState.Minimized;
    public void ToggleMaximize() => WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);
}
