using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Warden.App.Controls;
using Warden.Core;
using ZXing;
using ZXing.QrCode;
using ZXing.QrCode.Internal;

namespace Warden.App;

/// <summary>
/// Shows one account's setup QR code (its otpauth:// link) so it can be scanned into a phone authenticator.
/// The code is the secret, so the window closes by itself after a minute.
/// </summary>
public partial class QrDialog : ChromeWindow
{
    private const int SecondsOpen = 60;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(1) };
    private int _remaining = SecondsOpen;

    public QrDialog(Window owner, OtpEntry entry)
    {
        InitializeComponent();
        Owner = owner;
        NameText.Text = entry.DisplayName;
        QrImage.Source = Render(OtpAuthUri.Build(entry));
        UpdateStatus();

        _timer.Tick += (_, _) =>
        {
            _remaining--;
            if (_remaining <= 0) { Close(); return; }
            UpdateStatus();
        };
        Loaded += (_, _) => { _timer.Start(); DoneButton.Focus(); };
        Closed += (_, _) =>
        {
            _timer.Stop();
            QrImage.Source = null;
        };
    }

    private void UpdateStatus()
        => StatusText.Text = $"Closes in {_remaining} s" + (BlockCapture ? " · hidden from screenshots and screen sharing" : string.Empty);

    private void Done_Click(object sender, RoutedEventArgs e) => Close();

    /// <summary>One pixel per QR module; the Image control scales it up with nearest-neighbour so the edges stay sharp.</summary>
    private static BitmapSource Render(string text)
    {
        var hints = new Dictionary<EncodeHintType, object>
        {
            [EncodeHintType.ERROR_CORRECTION] = ErrorCorrectionLevel.M,
            [EncodeHintType.MARGIN] = 1,
            [EncodeHintType.CHARACTER_SET] = "UTF-8",
        };
        var matrix = new QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, hints);
        int width = matrix.Width, height = matrix.Height;
        var pixels = new byte[width * height];
        for (int y = 0; y < height; y++)
            for (int x = 0; x < width; x++)
                pixels[y * width + x] = matrix[x, y] ? (byte)0 : (byte)255;
        var bitmap = BitmapSource.Create(width, height, 96, 96, PixelFormats.Gray8, null, pixels, width);
        bitmap.Freeze();
        Array.Clear(pixels);
        return bitmap;
    }
}
