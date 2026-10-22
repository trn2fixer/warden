using System.Drawing;
using System.Drawing.Imaging;
using System.Windows.Forms;
using ZXing;
using ZXing.Common;

namespace Warden.App.Services;

/// <summary>Captures every monitor and decodes any QR codes found. Used for "scan the QR code on my screen".</summary>
public static class ScreenQrScanner
{
    public static IReadOnlyList<string> ScanAllScreens()
    {
        var bounds = SystemInformation.VirtualScreen;
        using var bitmap = new Bitmap(bounds.Width, bounds.Height, PixelFormat.Format32bppArgb);
        using (var g = Graphics.FromImage(bitmap))
            g.CopyFromScreen(bounds.Left, bounds.Top, 0, 0, bounds.Size, CopyPixelOperation.SourceCopy);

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
                results.AddRange(found.Select(r => r.Text).Where(t => !string.IsNullOrWhiteSpace(t)));
            Array.Clear(bytes);
        }
        finally
        {
            bitmap.UnlockBits(locked);
        }
        return results;
    }
}
