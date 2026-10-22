using System.IO;
using System.Windows;
using Microsoft.Win32;
using Warden.App.Controls;
using Warden.App.Services;
using Warden.Core;

namespace Warden.App;

public partial class UnlockWindow : ChromeWindow
{
    private readonly VaultSession _session;
    private bool _busy;

    public UnlockWindow(VaultSession session)
    {
        InitializeComponent();
        _session = session;

        bool exists = VaultSession.VaultExists(session.Path);
        UnlockPanel.Visibility = exists ? Visibility.Visible : Visibility.Collapsed;
        CreatePanel.Visibility = exists ? Visibility.Collapsed : Visibility.Visible;
        HeadingText.Text = exists ? "Unlock Warden" : "Create your vault";
        SubtitleText.Text = exists ? "Enter your passphrase to see your codes." : "No vault on this machine yet. Choose a passphrase to start.";
        VaultPathText.Text = session.Path;

        Loaded += (_, _) => (exists ? UnlockPassword : NewPassword).Focus();
    }

    private async void Unlock_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var pw = Passphrase.ToUtf8(UnlockPassword.SecurePassword);
        if (pw.Length == 0) { ShowError("Enter your passphrase."); return; }

        SetBusy(true);
        try
        {
            await Task.Run(() => _session.Unlock(pw));
            UnlockPassword.Clear();
            DialogResult = true;
        }
        catch (VaultDecryptException ex)
        {
            ShowError(ex.Message);
            UnlockPassword.Clear();
            UnlockPassword.Focus();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ShowError("Could not read the vault file: " + ex.Message);
        }
        finally { SetBusy(false); }
    }

    private void NewPassword_Changed(object sender, RoutedEventArgs e)
    {
        var weak = Passphrase.Weakness(NewPassword.SecurePassword);
        bool match = NewPassword2.SecurePassword.Length > 0 && Passphrase.Equal(NewPassword.SecurePassword, NewPassword2.SecurePassword);
        StrengthText.Text = weak ?? (NewPassword2.SecurePassword.Length == 0 ? "Good. Now repeat it below." : match ? "Passphrases match." : "Passphrases do not match yet.");
        StrengthText.Foreground = (System.Windows.Media.Brush)FindResource(weak is null && match ? "OkBrush" : "MutedBrush");
        CreateButton.IsEnabled = weak is null && match;
    }

    private async void Create_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        if (!Passphrase.Equal(NewPassword.SecurePassword, NewPassword2.SecurePassword)) { ShowError("Passphrases do not match."); return; }
        var pw = Passphrase.ToUtf8(NewPassword.SecurePassword);

        SetBusy(true);
        try
        {
            await Task.Run(() => _session.Create(pw));
            NewPassword.Clear();
            NewPassword2.Clear();
            DialogResult = true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ShowError("Could not write the vault file: " + ex.Message);
        }
        finally { SetBusy(false); }
    }

    private async void Restore_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        if (Passphrase.Weakness(NewPassword.SecurePassword) is not null || !Passphrase.Equal(NewPassword.SecurePassword, NewPassword2.SecurePassword))
        {
            ShowError("First choose (and repeat) the passphrase for the new vault above, then restore.");
            return;
        }
        var dlg = new OpenFileDialog { Title = "Choose a Warden backup", Filter = "Warden backup (*.wrdn)|*.wrdn|All files|*.*" };
        if (dlg.ShowDialog(this) != true) return;

        var backupPw = PassphraseDialog.Ask(this, "Backup passphrase", "Enter the passphrase the backup was exported with.");
        if (backupPw is null) return;
        var newPw = Passphrase.ToUtf8(NewPassword.SecurePassword);

        SetBusy(true);
        try
        {
            await Task.Run(() =>
            {
                var data = VaultFile.ImportBackup(dlg.FileName, backupPw);
                _session.Create(newPw);
                _session.Data.Entries = data.Entries;
                _session.Data.Settings = data.Settings;
                _session.Data.Sync = data.Sync;
                _session.Save();
            });
            DialogResult = true;
        }
        catch (VaultDecryptException ex) { ShowError(ex.Message); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { ShowError(ex.Message); }
        finally { SetBusy(false); }
    }

    private void SetBusy(bool busy)
    {
        _busy = busy;
        BusyPanel.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        if (busy) ErrorBox.Visibility = Visibility.Collapsed;
        UnlockButton.IsEnabled = !busy;
        CreateButton.IsEnabled = !busy && CreatePanel.Visibility == Visibility.Visible && Passphrase.Weakness(NewPassword.SecurePassword) is null
                                 && Passphrase.Equal(NewPassword.SecurePassword, NewPassword2.SecurePassword);
        Cursor = busy ? System.Windows.Input.Cursors.Wait : null;
    }

    private void ShowError(string message)
    {
        ErrorText.Text = message;
        ErrorBox.Visibility = Visibility.Visible;
    }
}
