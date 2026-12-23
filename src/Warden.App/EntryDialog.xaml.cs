using System.Windows;
using System.Windows.Controls;
using Warden.App.Controls;
using Warden.App.Services;
using Warden.Core;
using Warden.Core.Import;

namespace Warden.App;

/// <summary>
/// Add or edit one account. Result is a fresh OtpEntry (the caller copies fields when editing).
/// If a scan or paste finds several accounts (an export from another authenticator), <see cref="Imported"/>
/// is set instead and the caller runs the import flow.
/// </summary>
public partial class EntryDialog : ChromeWindow
{
    private readonly OtpEntry? _existing;
    public OtpEntry? Result { get; private set; }
    public ImportResult? Imported { get; private set; }

    public EntryDialog(Window owner, OtpEntry? existing)
    {
        InitializeComponent();
        Owner = owner;
        _existing = existing;
        Title = existing is null ? "Add account" : "Edit account";
        Chrome.Title = Title;

        Advanced.Expanded += (_, _) => UpdateAdvancedFields();
        Advanced.Collapsed += (_, _) => UpdateAdvancedFields();

        if (existing is not null)
        {
            QuickPanel.Visibility = QuickHint.Visibility = Visibility.Collapsed;
            Fill(existing);
        }
        Loaded += (_, _) => (existing is null ? IssuerBox : LabelBox).Focus();
    }

    private bool IsHotp => HotpPill.IsChecked == true;
    private bool IsSteam => SteamPill.IsChecked == true;

    private void Fill(OtpEntry e)
    {
        IssuerBox.Text = e.Issuer;
        LabelBox.Text = e.Label;
        SecretBox.Text = Base32.Encode(e.Secret);
        (e.Type switch { OtpType.Hotp => HotpPill, OtpType.Steam => SteamPill, _ => TotpPill }).IsChecked = true;
        AlgoBox.SelectedIndex = e.Algorithm switch { OtpAlgorithm.Sha256 => 1, OtpAlgorithm.Sha512 => 2, _ => 0 };
        SelectDigits(e.Type == OtpType.Steam ? Totp.DefaultDigits : e.Digits);
        PeriodBox.Text = e.Type == OtpType.Hotp ? e.Counter.ToString() : e.Type == OtpType.Steam ? "30" : e.Period.ToString();
        bool nonDefault = e.Type != OtpType.Totp || e.Algorithm != OtpAlgorithm.Sha1 || e.Digits != 6 || e.Period != 30;
        if (nonDefault) Advanced.IsExpanded = true;
        UpdateAdvancedFields();
        ErrorBox.Visibility = Visibility.Collapsed;
    }

    /// <summary>The list offers 6, 7 and 8. Any other valid length (4 to 10) is added, so editing an account never changes it silently.</summary>
    private void SelectDigits(int digits)
    {
        var text = digits.ToString();
        foreach (var item in DigitsBox.Items.OfType<ComboBoxItem>())
            if (item.Content as string == text) { DigitsBox.SelectedItem = item; return; }
        var extra = new ComboBoxItem { Content = text };
        DigitsBox.Items.Add(extra);
        DigitsBox.SelectedItem = extra;
    }

    private int SelectedDigits
        => int.TryParse((DigitsBox.SelectedItem as ComboBoxItem)?.Content as string, out var d) ? d : Totp.DefaultDigits;

    private void Scan_Click(object sender, RoutedEventArgs e)
    {
        IReadOnlyList<string> texts;
        try { texts = ScreenQrScanner.ScanAllScreensWithout(this, Owner); }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or ArgumentException or System.Runtime.InteropServices.ExternalException)
        {
            ShowError("Screen capture failed: " + ex.Message);
            return;
        }
        finally { Activate(); }

        if (texts.Count == 0)
        {
            ShowError("No QR code found on screen. Make sure the setup QR code is fully visible and not covered.");
            return;
        }
        Use(OtpImport.ParseLines(texts), "Scanned", "Found a QR code, but it is not a two-factor (otpauth://) code.");
    }

    private void PasteUri_Click(object sender, RoutedEventArgs e)
    {
        string text;
        try { text = Clipboard.ContainsText() ? Clipboard.GetText() : string.Empty; }
        catch (System.Runtime.InteropServices.COMException) { text = string.Empty; }

        if (string.IsNullOrWhiteSpace(text))
        {
            ShowError("The clipboard is empty. Copy the otpauth:// link first.");
            return;
        }
        if (OtpAuthUri.TryParse(text, out var entry, out var error))
        {
            Fill(entry);
            ClipboardService.ClearIfOurs();
            QuickHint.Text = "Pasted. Check the fields, then Save.";
            QuickHint.Foreground = (System.Windows.Media.Brush)FindResource("OkBrush");
            return;
        }
        // Not one link: maybe a list of links or an export copied from another authenticator.
        if (OtpImport.TryParse(text, out var result, out _))
        {
            Use(result, "Pasted", "Clipboard does not hold a valid otpauth:// link: " + error);
            return;
        }
        ShowError("Clipboard does not hold a valid otpauth:// link: " + error);
    }

    /// <summary>One account goes into the form; several close the dialog and hand over to the import flow.</summary>
    private void Use(ImportResult found, string verb, string nothingMessage)
    {
        if (found.Entries.Count == 0)
        {
            ShowError(found.Problems.Count > 0 ? found.Problems[0] : nothingMessage);
            return;
        }
        if (found.Entries.Count == 1 && found.Note is null)
        {
            Fill(found.Entries[0]);
            QuickHint.Text = $"{verb}. Check the fields, then Save.";
            QuickHint.Foreground = (System.Windows.Media.Brush)FindResource("OkBrush");
            return;
        }
        Imported = found;
        SecretBox.Clear();
        DialogResult = true;
    }

    private void Type_Changed(object sender, RoutedEventArgs e)
    {
        if (PeriodLabel is null) return;
        PeriodLabel.Text = IsHotp ? "COUNTER (starts at)" : "PERIOD (seconds)";
        if (IsHotp && PeriodBox.Text == "30") PeriodBox.Text = "0";
        if (!IsHotp && PeriodBox.Text == "0") PeriodBox.Text = "30";
        UpdateAdvancedFields();
    }

    /// <summary>Steam Guard has one fixed shape, so its algorithm, digits and period are not offered.</summary>
    private void UpdateAdvancedFields()
    {
        if (AlgoGrid is null || PeriodPanel is null) return;
        AlgoGrid.Visibility = IsSteam ? Visibility.Collapsed : Visibility.Visible;
        PeriodPanel.Visibility = Advanced.IsExpanded && !IsSteam ? Visibility.Visible : Visibility.Collapsed;
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        if (!Base32.TryDecode(SecretBox.Text, out var secret) || secret.Length == 0)
        {
            ShowError("The secret key is not valid Base32. It should look like JBSW Y3DP EHPK 3PXP (letters A–Z and digits 2–7).");
            return;
        }
        bool hotp = IsHotp, steam = IsSteam;
        long periodOrCounter = Totp.DefaultPeriod;
        if (!steam && (!long.TryParse(PeriodBox.Text.Trim(), out periodOrCounter) || periodOrCounter < 0))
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
            Type = hotp ? OtpType.Hotp : steam ? OtpType.Steam : OtpType.Totp,
            Algorithm = steam ? OtpAlgorithm.Sha1 : AlgoBox.SelectedIndex switch { 1 => OtpAlgorithm.Sha256, 2 => OtpAlgorithm.Sha512, _ => OtpAlgorithm.Sha1 },
            Digits = steam ? Totp.SteamDigits : SelectedDigits,
            Period = hotp ? Totp.DefaultPeriod : steam ? Totp.SteamPeriod : (int)Math.Min(periodOrCounter, int.MaxValue),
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
        ErrorBox.Visibility = Visibility.Visible;
    }
}
