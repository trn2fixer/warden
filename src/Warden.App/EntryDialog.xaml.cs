using System.Windows;
using System.Windows.Controls;
using Warden.App.Services;
using Warden.Core;

namespace Warden.App;

/// <summary>Add or edit one account. Result is a fresh OtpEntry (the caller copies fields when editing).</summary>
public partial class EntryDialog : Window
{
    private readonly OtpEntry? _existing;
    public OtpEntry? Result { get; private set; }

    public EntryDialog(Window owner, OtpEntry? existing)
    {
        InitializeComponent();
        Owner = owner;
        _existing = existing;

        if (existing is not null)
        {
            HeadingText.Text = "Edit account";
            QuickPanel.Visibility = QuickHint.Visibility = Visibility.Collapsed;
            IssuerBox.Text = existing.Issuer;
            LabelBox.Text = existing.Label;
            SecretBox.Text = Base32.Encode(existing.Secret);
            TypeBox.SelectedIndex = existing.Type == OtpType.Hotp ? 1 : 0;
            AlgoBox.SelectedIndex = existing.Algorithm switch { OtpAlgorithm.Sha256 => 1, OtpAlgorithm.Sha512 => 2, _ => 0 };
            DigitsBox.SelectedIndex = Math.Clamp(existing.Digits - 6, 0, 2);
            PeriodBox.Text = existing.Type == OtpType.Hotp ? existing.Counter.ToString() : existing.Period.ToString();
            Advanced.IsExpanded = existing.Type == OtpType.Hotp || existing.Algorithm != OtpAlgorithm.Sha1 || existing.Digits != 6 || existing.Period != 30;
        }
        Loaded += (_, _) => (existing is null ? IssuerBox : LabelBox).Focus();
    }

    private void Fill(OtpEntry e)
    {
        IssuerBox.Text = e.Issuer;
        LabelBox.Text = e.Label;
        SecretBox.Text = Base32.Encode(e.Secret);
        TypeBox.SelectedIndex = e.Type == OtpType.Hotp ? 1 : 0;
        AlgoBox.SelectedIndex = e.Algorithm switch { OtpAlgorithm.Sha256 => 1, OtpAlgorithm.Sha512 => 2, _ => 0 };
        DigitsBox.SelectedIndex = Math.Clamp(e.Digits - 6, 0, 2);
        PeriodBox.Text = e.Type == OtpType.Hotp ? e.Counter.ToString() : e.Period.ToString();
        bool nonDefault = e.Type == OtpType.Hotp || e.Algorithm != OtpAlgorithm.Sha1 || e.Digits != 6 || e.Period != 30;
        if (nonDefault) Advanced.IsExpanded = true;
        ErrorText.Visibility = Visibility.Collapsed;
    }

    private void Scan_Click(object sender, RoutedEventArgs e)
    {
        // Park our windows off every monitor instead of hiding them: Hide() on a modal window ends ShowDialog().
        var parked = new List<(Window W, double Left, double Top, WindowState State)>();
        void Park(Window? w)
        {
            if (w is null) return;
            parked.Add((w, w.Left, w.Top, w.WindowState));
            if (w.WindowState != WindowState.Normal) w.WindowState = WindowState.Normal;
            w.Left = SystemParameters.VirtualScreenLeft + SystemParameters.VirtualScreenWidth + 2000;
            w.Top = SystemParameters.VirtualScreenTop;
        }
        Park(this);
        Park(Owner);
        try
        {
            Thread.Sleep(350); // let the desktop composite without us
            var texts = ScreenQrScanner.ScanAllScreens();
            var hits = texts.Select(t => OtpAuthUri.TryParse(t, out var entry, out _) ? entry : null).Where(x => x is not null).ToList();
            if (hits.Count == 0)
            {
                ShowError(texts.Count == 0
                    ? "No QR code found on screen. Make sure the setup QR code is fully visible and not covered."
                    : "Found a QR code, but it is not a two-factor (otpauth://) code.");
                return;
            }
            Fill(hits[0]!);
            QuickHint.Text = hits.Count > 1
                ? $"Found {hits.Count} codes on screen; using the first. Check the fields, then Save."
                : "Scanned. Check the fields, then Save.";
        }
        catch (Exception ex)
        {
            ShowError("Screen capture failed: " + ex.Message);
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
            Activate();
        }
    }

    private void PasteUri_Click(object sender, RoutedEventArgs e)
    {
        string text;
        try { text = Clipboard.ContainsText() ? Clipboard.GetText() : string.Empty; }
        catch (System.Runtime.InteropServices.COMException) { text = string.Empty; }

        if (OtpAuthUri.TryParse(text, out var entry, out var error))
        {
            Fill(entry);
            ClipboardService.ClearIfOurs();
            return;
        }
        ShowError(string.IsNullOrWhiteSpace(text)
            ? "The clipboard is empty. Copy the otpauth:// link first."
            : "Clipboard does not hold a valid otpauth:// link: " + error);
    }

    private void Type_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (PeriodLabel is null) return;
        bool hotp = TypeBox.SelectedIndex == 1;
        PeriodLabel.Text = hotp ? "Counter (starts at)" : "Period (seconds)";
        if (hotp && PeriodBox.Text == "30") PeriodBox.Text = "0";
        if (!hotp && PeriodBox.Text == "0") PeriodBox.Text = "30";
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        if (!Base32.TryDecode(SecretBox.Text, out var secret) || secret.Length == 0)
        {
            ShowError("The secret key is not valid Base32. It should look like JBSW Y3DP EHPK 3PXP (letters A–Z and digits 2–7).");
            return;
        }
        bool hotp = TypeBox.SelectedIndex == 1;
        if (!long.TryParse(PeriodBox.Text.Trim(), out var periodOrCounter) || periodOrCounter < 0)
        {
            ShowError(hotp ? "Counter must be a whole number." : "Period must be a whole number of seconds.");
            return;
        }

        var entry = new OtpEntry
        {
            Id = _existing?.Id ?? Guid.NewGuid(),
            CreatedAt = _existing?.CreatedAt ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            Issuer = IssuerBox.Text.Trim(),
            Label = LabelBox.Text.Trim(),
            Secret = secret,
            Type = hotp ? OtpType.Hotp : OtpType.Totp,
            Algorithm = AlgoBox.SelectedIndex switch { 1 => OtpAlgorithm.Sha256, 2 => OtpAlgorithm.Sha512, _ => OtpAlgorithm.Sha1 },
            Digits = DigitsBox.SelectedIndex + 6,
            Period = hotp ? Totp.DefaultPeriod : (int)Math.Min(periodOrCounter, int.MaxValue),
            Counter = hotp ? periodOrCounter : 0,
        };
        try { entry.Validate(); }
        catch (InvalidOperationException ex) { ShowError(ex.Message); return; }

        Result = entry;
        SecretBox.Clear();
        DialogResult = true;
    }

    private void ShowError(string message)
    {
        ErrorText.Text = message;
        ErrorText.Visibility = Visibility.Visible;
    }
}
