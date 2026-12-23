// Dev helper: shows a QR code for an otpauth:// URI in a window at the top-left of the primary screen,
// so the "Scan QR code on screen" path can be exercised without a real setup page.
// Usage: dotnet run --project tools/QrShow -- [otpauth-uri] [seconds-to-stay-open]
//        dotnet run --project tools/QrShow -- <uri> --png <file.png>     (writes a picture instead of showing a window)
using System.Drawing;
using System.Windows.Forms;
using ZXing;
using ZXing.QrCode;

var uri = args.Length > 0 ? args[0] : "otpauth://totp/Scanned%20Service:qr-test?secret=ORSXG5BAON2HE2LOM4&issuer=Scanned%20Service";
var seconds = args.Length > 1 && int.TryParse(args[1], out var s) ? s : 60;

const int size = 320;
var matrix = new QRCodeWriter().encode(uri, BarcodeFormat.QR_CODE, size, size);
var bmp = new Bitmap(matrix.Width, matrix.Height);
for (int y = 0; y < matrix.Height; y++)
    for (int x = 0; x < matrix.Width; x++)
        bmp.SetPixel(x, y, matrix[x, y] ? Color.Black : Color.White);

int pngAt = Array.IndexOf(args, "--png");
if (pngAt >= 0 && pngAt + 1 < args.Length)
{
    bmp.Save(args[pngAt + 1], System.Drawing.Imaging.ImageFormat.Png);
    return;
}

ApplicationConfiguration.Initialize();
var form = new Form
{
    Text = "QrShow",
    StartPosition = FormStartPosition.Manual,
    Location = new Point(20, 60),
    ClientSize = new Size(size + 40, size + 40),
    BackColor = Color.White,
    FormBorderStyle = FormBorderStyle.FixedToolWindow,
    TopMost = false,
};
form.Controls.Add(new PictureBox { Image = bmp, Location = new Point(20, 20), Size = new Size(size, size), SizeMode = PictureBoxSizeMode.Normal });
var timer = new System.Windows.Forms.Timer { Interval = seconds * 1000 };
timer.Tick += (_, _) => form.Close();
timer.Start();
Application.Run(form);
