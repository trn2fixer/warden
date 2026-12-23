using System.Drawing;
using System.Drawing.Imaging;
using System.Windows.Forms;
using ZXing;
using ZXing.Common;

namespace Warden.App.Services;

/// <summary>Finds QR codes on the screen or in a picture file. Used for "scan the QR code on my screen" and for imports.</summary>
public static class ScreenQrScanner
{
    /// <summary>Largest picture (in pixels) we will decode. A phone screenshot is about 3 million.</summary>
    private const long MaxPixels = 60_000_000;

    public static IReadOnlyList<string> ScanAllScreens()
    {
        var bounds = SystemInformation.VirtualScreen;
        using var bitmap = new Bitmap(bounds.Width, bounds.Height, PixelFormat.Format32bppArgb);
        using (var g = Graphics.FromImage(bitmap))
            g.CopyFromScreen(bounds.Left, bounds.Top, 0, 0, bounds.Size, CopyPixelOperation.SourceCopy);
        return Decode(bitmap);
    }

    /// <summary>
    /// Moves the given windows off every monitor (hiding a modal window would end its ShowDialog), captures
    /// the screen, and puts them back. Windows that are null are ignored.
    /// </summary>
    public static IReadOnlyList<string> ScanAllScreensWithout(params System.Windows.Window?[] windows)
    {
        var parked = new List<(System.Windows.Window W, double Left, double Top, System.Windows.WindowState State)>();
        foreach (var w in windows)
        {
            if (w is null || parked.Any(p => ReferenceEquals(p.W, w))) continue;
            parked.Add((w, w.Left, w.Top, w.WindowState));
            if (w.WindowState != System.Windows.WindowState.Normal) w.WindowState = System.Windows.WindowState.Normal;
            w.Left = System.Windows.SystemParameters.VirtualScreenLeft + System.Windows.SystemParameters.VirtualScreenWidth + 2000;
            w.Top = System.Windows.SystemParameters.VirtualScreenTop;
        }
        try
        {
            Thread.Sleep(350); // let the desktop composite without us
            return ScanAllScreens();
        }
        finally
        {
            for (int i = parked.Count - 1; i >= 0; i--)
            {
                var (w, left, top, state) = parked[i];
                w.Left = left;
                w.Top = top;
                w.WindowState = state;
            }
        }
    }

    /// <summary>Reads every QR code in a picture file (PNG, JPEG, BMP, GIF), e.g. a saved Google Authenticator export code.</summary>
    public static IReadOnlyList<string> DecodeImageFile(string path)
    {
        using var loaded = new Bitmap(path);
        if ((long)loaded.Width * loaded.Height > MaxPixels) throw new InvalidOperationException("That picture is too large to scan.");
        // Normalise to 32-bit BGRA so the luminance source below always sees the same layout.
        using var bitmap = new Bitmap(loaded.Width, loaded.Height, PixelFormat.Format32bppArgb);
        using (var g = Graphics.FromImage(bitmap))
        {
            g.Clear(Color.White);
            g.DrawImage(loaded, 0, 0, loaded.Width, loaded.Height);
        }
        return Decode(bitmap);
    }

    private static IReadOnlyList<string> Decode(Bitmap bitmap)
    {
        var results = new List<string>();
        var rect = new Rectangle(0, 0, bitmap.Width, bitmap.Height);
        var locked = bitmap.LockBits(rect, ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
        try
        {
            var bytes = new byte[Math.Abs(locked.Stride) * locked.Height];
            System.Runtime.InteropServices.Marshal.Copy(locked.Scan0, bytes, 0, bytes.Length);
            var source = new RGBLuminanceSource(bytes, bitmap.Width, bitmap.Height, RGBLuminanceSource.BitmapFormat.BGR32);
            var reader = new BarcodeReaderGeneric
            {
                AutoRotate = false,
                Options = new DecodingOptions
                {
                    PossibleFormats = new[] { BarcodeFormat.QR_CODE },
                    TryHarder = true,
                    TryInverted = true,
                },
            };
            var found = reader.DecodeMultiple(source);
            if (found is not null)
                results.AddRange(found.Select(r => r.Text).Where(t => !string.IsNullOrWhiteSpace(t)).Distinct());
            Array.Clear(bytes);
        }
        finally
        {
            bitmap.UnlockBits(locked);
        }
        return results;
    }
}
