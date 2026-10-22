using System.Windows;
using System.Windows.Controls;
using Warden.App.Controls;
using Warden.App.Services;
using Warden.Core.Sync;

namespace Warden.App;

/// <summary>Shows a freshly generated account key (and makes the user acknowledge it), or asks for an existing one.</summary>
public partial class AccountKeyDialog : ChromeWindow
{
    private readonly bool _showMode;
    public AccountKey? EnteredKey { get; private set; }

    private AccountKeyDialog(Window owner, string? keyToShow)
    {
        InitializeComponent();
        Owner = owner;
        _showMode = keyToShow is not null;

        if (_showMode)
        {
            Title = Chrome.Title = "Your account key";
            BodyText.Text = "This is the whole account: no email, no password. Anyone with this key can read and change your codes; without it nobody can, including the server. Store it offline. You can see it again later in Settings on an unlocked device.";
            KeyText.Text = keyToShow;
            EnterPanel.Visibility = Visibility.Collapsed;
            Loaded += (_, _) => AckBox.Focus();
        }
        else
        {
            Title = Chrome.Title = "Connect with account key";
            BodyText.Text = "Enter the 35-character key from your other device (Settings → Show account key).";
            ShowPanel.Visibility = AckBox.Visibility = Visibility.Collapsed;
            EnterPanel.Visibility = Visibility.Visible;
            Loaded += (_, _) => EnterBox.Focus();
        }
    }

    public static bool Show(Window owner, string key)
        => new AccountKeyDialog(owner, key).ShowDialog() == true;

    /// <summary>Shows a vault recovery key right after creation. Cannot be dismissed without acknowledging.</summary>
    public static void ShowRecovery(Window owner, string key)
    {
        var dlg = new AccountKeyDialog(owner, key);
        dlg.Title = dlg.Chrome.Title = "Your recovery key";
        dlg.KeyLabel.Text = "RECOVERY KEY";
        dlg.BodyText.Text = "Write this down and keep it away from this PC. It opens your vault if the PC dies, Windows is reinstalled, or you forget your PIN. Anyone who has it can read your codes. It is shown once; you can create a new one later in Settings.";
        dlg.CancelButton.Visibility = Visibility.Collapsed;
        dlg.Closing += (_, e) => { if (dlg.DialogResult != true) e.Cancel = true; };
        dlg.ShowDialog();
    }

    public static AccountKey? Enter(Window owner)
    {
        var dlg = new AccountKeyDialog(owner, null);
        return dlg.ShowDialog() == true ? dlg.EnteredKey : null;
    }

    /// <summary>Asks for a 35-character recovery key; returns its raw bytes (caller zeroes) or null.</summary>
    public static byte[]? EnterRecovery(Window owner)
    {
        var dlg = new AccountKeyDialog(owner, null);
        dlg.Title = dlg.Chrome.Title = "Recovery key";
        dlg.BodyText.Text = "Type the 35-character recovery key you wrote down when the vault was created.";
        if (dlg.ShowDialog() != true || dlg.EnteredKey is null) return null;
        using var key = dlg.EnteredKey;
        return (byte[])key.Raw.Clone();
    }

    private void Copy_Click(object sender, RoutedEventArgs e) => ClipboardService.CopySensitive(KeyText.Text, 30);

    private void Ack_Changed(object sender, RoutedEventArgs e) => OkButton.IsEnabled = AckBox.IsChecked == true;

    private void Enter_Changed(object sender, TextChangedEventArgs e)
    {
        if (AccountKey.TryParse(EnterBox.Text, out var key, out var error))
        {
            key!.Dispose();
            EnterHint.Text = "Key looks valid.";
            EnterHint.Foreground = (System.Windows.Media.Brush)FindResource("OkBrush");
            OkButton.IsEnabled = true;
        }
        else
        {
            EnterHint.Text = EnterBox.Text.Trim().Length == 0 ? string.Empty : error;
            EnterHint.Foreground = (System.Windows.Media.Brush)FindResource("MutedBrush");
            OkButton.IsEnabled = false;
        }
    }

    private void Ok_Click(object sender, RoutedEventArgs e)
    {
        if (_showMode)
        {
            if (AckBox.IsChecked != true) return;
            DialogResult = true;
            return;
        }
        if (!AccountKey.TryParse(EnterBox.Text, out var key, out _)) return;
        EnteredKey = key;
        EnterBox.Clear();
        DialogResult = true;
    }
}
