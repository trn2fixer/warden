using System.Windows;
using Warden.App.Controls;
using Warden.App.Services;

namespace Warden.App;

/// <summary>Asks for a passphrase or PIN. With <c>confirm</c> it also enforces a repeat and the minimum strength.</summary>
public partial class PassphraseDialog : ChromeWindow
{
    private readonly bool _confirm;
    private readonly bool _pin;
    public byte[]? Result { get; private set; }

    private PassphraseDialog(string title, string prompt, bool confirm, bool pin)
    {
        InitializeComponent();
        Title = title;
        Chrome.Title = title;
        PromptText.Text = prompt;
        _confirm = confirm;
        _pin = pin;
        RepeatLabel.Visibility = Box2.Visibility = confirm ? Visibility.Visible : Visibility.Collapsed;
        OkButton.IsEnabled = !confirm;
        Loaded += (_, _) => Box1.Focus();
    }

    /// <summary>Returns the UTF-8 passphrase (caller zeroes it) or null if cancelled.</summary>
    public static byte[]? Ask(Window owner, string title, string prompt, bool confirm = false)
    {
        var dlg = new PassphraseDialog(title, prompt, confirm, pin: false) { Owner = owner };
        return dlg.ShowDialog() == true ? dlg.Result : null;
    }

    /// <summary>Returns the PIN as UTF-16 bytes for the TPM (caller zeroes it) or null if cancelled.</summary>
    public static byte[]? AskPin(Window owner, string title, string prompt, bool confirm = true)
    {
        var dlg = new PassphraseDialog(title, prompt, confirm, pin: true) { Owner = owner };
        return dlg.ShowDialog() == true ? dlg.Result : null;
    }

    private void Changed(object sender, RoutedEventArgs e)
    {
        if (!_confirm) { OkButton.IsEnabled = Box1.SecurePassword.Length > 0; return; }
        var weak = _pin ? TpmKeyStore.PinWeakness(Box1.SecurePassword) : Passphrase.Weakness(Box1.SecurePassword);
        bool match = Box2.SecurePassword.Length > 0 && Passphrase.Equal(Box1.SecurePassword, Box2.SecurePassword);
        HintText.Text = weak ?? (match ? "They match." : "They do not match yet.");
        OkButton.IsEnabled = weak is null && match;
    }

    private void Ok_Click(object sender, RoutedEventArgs e)
    {
        if (Box1.SecurePassword.Length == 0) return;
        if (_confirm && !Passphrase.Equal(Box1.SecurePassword, Box2.SecurePassword)) return;
        Result = _pin ? TpmKeyStore.PinBytes(Box1.SecurePassword) : Passphrase.ToUtf8(Box1.SecurePassword);
        Box1.Clear();
        Box2.Clear();
        DialogResult = true;
    }
}
