using System.IO;
using System.Windows;
using System.Windows.Threading;

namespace Warden.App.Services;

/// <summary>
/// Puts a code on the clipboard while keeping it out of Windows clipboard history and cloud clipboard sync,
/// then clears it after a delay (only if it is still our value).
/// </summary>
public static class ClipboardService
{
    private static DispatcherTimer? _clearTimer;
    private static string? _lastValue;

    public static void CopySensitive(string text, int clearAfterSeconds)
    {
        var data = new DataObject();
        data.SetData(DataFormats.UnicodeText, text);
        // Documented clipboard formats honoured by Windows 10+: suppress history and cross-device sync.
        // Streams are written to the clipboard as raw bytes (a DWORD here); other object types would be serialized.
        data.SetData("ExcludeClipboardContentFromMonitorProcessing", new MemoryStream(new byte[] { 1, 0, 0, 0 }));
        data.SetData("CanIncludeInClipboardHistory", new MemoryStream(new byte[] { 0, 0, 0, 0 }));
        data.SetData("CanUploadToCloudClipboard", new MemoryStream(new byte[] { 0, 0, 0, 0 }));

        try { Clipboard.SetDataObject(data, copy: true); }
        catch (System.Runtime.InteropServices.COMException)
        {
            // Another app is holding the clipboard open. One retry is all a user would do.
            Thread.Sleep(50);
            Clipboard.SetDataObject(data, copy: true);
        }
        _lastValue = text;

        _clearTimer?.Stop();
        if (clearAfterSeconds <= 0) return;
        _clearTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(clearAfterSeconds) };
        _clearTimer.Tick += (_, _) =>
        {
            _clearTimer.Stop();
            ClearIfOurs();
        };
        _clearTimer.Start();
    }

    public static void ClearIfOurs()
    {
        if (_lastValue is null) return;
        try
        {
            if (Clipboard.ContainsText() && Clipboard.GetText() == _lastValue) Clipboard.Clear();
        }
        catch (System.Runtime.InteropServices.COMException) { /* clipboard busy; nothing sensible to do */ }
        _lastValue = null;
    }
}
