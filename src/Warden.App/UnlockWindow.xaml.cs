using System.IO;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Input;
using Microsoft.Win32;
using Warden.App.Controls;
using Warden.App.Services;
using Warden.Core;

namespace Warden.App;

public partial class UnlockWindow : ChromeWindow
{
    private enum Method { Pin, Passphrase, Recovery }

    private readonly VaultSession _session;
    private VaultHeader? _header;      // null = legacy passphrase-only vault
    private bool _legacy;
    private bool _busy;

    public UnlockWindow(VaultSession session)
    {
        InitializeComponent();
        _session = session;
        VaultPathText.Text = session.Path;

        bool exists = VaultSession.VaultExists(session.Path);
        UnlockPanel.Visibility = exists ? Visibility.Visible : Visibility.Collapsed;
        CreatePanel.Visibility = exists ? Visibility.Collapsed : Visibility.Visible;
        MethodPills.Visibility = exists ? Visibility.Visible : Visibility.Collapsed;

        if (exists) PrepareUnlock();
        else PrepareCreate();
    }

    // ---------------- unlock ----------------

    private void PrepareUnlock()
    {
        HeadingText.Text = "Unlock Warden";
        try
        {
            _header = _session.PeekHeader();
            _legacy = _header is null;
        }
        catch (VaultDecryptException ex)
        {
            ShowError(ex.Message);
            UnlockButton.IsEnabled = false;
            return;
        }

        bool pinUsable = _header?.OfType(SlotType.Tpm).Any(TpmKeyStore.UsableHere) == true;
        bool hasPassphrase = _legacy || _header!.Has(SlotType.Passphrase);
        bool hasRecovery = _header?.Has(SlotType.Recovery) == true;

        PinPill.Visibility = pinUsable ? Visibility.Visible : Visibility.Collapsed;
        PassphrasePill.Visibility = hasPassphrase ? Visibility.Visible : Visibility.Collapsed;
        RecoveryPill.Visibility = hasRecovery ? Visibility.Visible : Visibility.Collapsed;
        KeyPill.Visibility = _header?.Has(SlotType.Fido2) == true ? Visibility.Visible : Visibility.Collapsed;
        int visible = new[] { pinUsable, hasPassphrase, hasRecovery }.Count(b => b);
        MethodPills.Visibility = visible > 1 ? Visibility.Visible : Visibility.Collapsed;

        if (pinUsable) PinPill.IsChecked = true;
        else if (hasPassphrase) PassphrasePill.IsChecked = true;
        else RecoveryPill.IsChecked = true;
        Method_Changed(this, new RoutedEventArgs());

        if (_header is not null && _header.OfType(SlotType.Tpm).Any() && !pinUsable)
            SubtitleText.Text = "The PIN for this vault belongs to another PC. " + SubtitleText.Text;

        Loaded += (_, _) => FocusInput();
    }

    private Method Current => PinPill.IsChecked == true ? Method.Pin : RecoveryPill.IsChecked == true ? Method.Recovery : Method.Passphrase;

    private void Method_Changed(object sender, RoutedEventArgs e)
    {
        if (SecretBox is null || RecoveryBox is null) return;
        var m = Current;
        SecretBox.Visibility = m == Method.Recovery ? Visibility.Collapsed : Visibility.Visible;
        RecoveryBox.Visibility = m == Method.Recovery ? Visibility.Visible : Visibility.Collapsed;
        SubtitleText.Text = m switch
        {
            Method.Pin => "Enter the PIN you set up on this PC.",
            Method.Recovery => "Type the 35-character recovery key you wrote down.",
            _ => "Enter your passphrase to see your codes.",
        };
        MethodHint.Text = m == Method.Pin ? "Checked by this PC's security chip. Five wrong tries pause for 30 seconds." : string.Empty;
        ErrorBox.Visibility = Visibility.Collapsed;
        SecretBox.Clear();
        RecoveryBox.Clear();
        if (IsLoaded) FocusInput();
    }

    private void FocusInput()
    {
        if (CreatePanel.Visibility == Visibility.Visible) { NewSecret.Focus(); return; }
        if (Current == Method.Recovery) RecoveryBox.Focus(); else SecretBox.Focus();
    }

    private void SecretBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) { Unlock_Click(sender, e); e.Handled = true; }
    }

    private async void Unlock_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var method = Current;
        byte[]? secret = null;
        try
        {
            if (method == Method.Recovery)
            {
                if (!HumanKey.TryParse(RecoveryBox.Text, out secret, out var err)) { ShowError(err); return; }
            }
            else
            {
                if (SecretBox.SecurePassword.Length == 0) { ShowError(method == Method.Pin ? "Enter your PIN." : "Enter your passphrase."); return; }
                secret = method == Method.Pin ? TpmKeyStore.PinBytes(SecretBox.SecurePassword) : Passphrase.ToUtf8(SecretBox.SecurePassword);
            }

            SetBusy(true, method == Method.Passphrase ? "Deriving key… slow on purpose" : "Unlocking…");
            var captured = secret;
            await Task.Run(() =>
            {
                if (_legacy)
                {
                    _session.UnlockLegacy(captured);  // zeroes the buffer
                    return;
                }
                var header = _header!;
                byte[] vmk = method switch
                {
                    Method.Pin => UnwrapFirst(header.OfType(SlotType.Tpm).Where(TpmKeyStore.UsableHere), s => TpmKeyStore.Unwrap(s, captured)),
                    Method.Recovery => UnwrapFirst(header.OfType(SlotType.Recovery), s => KeySlots.UnwrapRecovery(s, captured)),
                    _ => UnwrapFirst(header.OfType(SlotType.Passphrase), s => KeySlots.UnwrapPassphrase(s, captured)),
                };
                _session.UnlockWithVmk(vmk);
            });
            SecretBox.Clear();
            RecoveryBox.Clear();
            DialogResult = true;
        }
        catch (VaultDecryptException ex)
        {
            ShowError(ex.Message);
            SecretBox.Clear();
            FocusInput();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ShowError("Could not read the vault file: " + ex.Message);
        }
        finally
        {
            if (secret is not null) CryptographicOperations.ZeroMemory(secret);
            SetBusy(false);
        }
    }

    /// <summary>Tries each slot of a type; several passphrase slots could exist after merges.</summary>
    private static byte[] UnwrapFirst(IEnumerable<KeySlot> slots, Func<KeySlot, byte[]> unwrap)
    {
        VaultDecryptException? last = null;
        foreach (var slot in slots)
        {
            try { return unwrap(slot); }
            catch (VaultDecryptException ex) { last = ex; }
        }
        throw last ?? new VaultDecryptException("This vault has no unlock method of that kind.");
    }

    // ---------------- create ----------------

    private void PrepareCreate()
    {
        HeadingText.Text = "Create your vault";
        SubtitleText.Text = "No vault on this PC yet. Pick how you want to unlock it.";
        bool tpm = TpmKeyStore.IsAvailable;
        CreatePinPill.IsEnabled = tpm;
        if (!tpm)
        {
            CreatePassphrasePill.IsChecked = true;
            CreatePinPill.ToolTip = "This PC has no usable TPM, so a PIN cannot be bound to it.";
        }
        CreateMethod_Changed(this, new RoutedEventArgs());
        Loaded += (_, _) => NewSecret.Focus();
    }

    private bool CreateWithPin => CreatePinPill.IsChecked == true;

    private void CreateMethod_Changed(object sender, RoutedEventArgs e)
    {
        if (CreateExplain is null) return;
        if (CreateWithPin)
        {
            CreateLabel1.Text = "PIN (6 or more digits)";
            CreateExplain.Text = "Your codes are locked to this PC's security chip (TPM). The PIN is checked by the chip, which locks out after repeated wrong guesses, so a short PIN is safe. You also get a recovery key to write down for other PCs or emergencies.";
        }
        else
        {
            CreateLabel1.Text = "PASSPHRASE";
            CreateExplain.Text = "Your codes are encrypted with this passphrase (Argon2id + XChaCha20-Poly1305). You also get a recovery key to write down. There is no reset: lose both and the vault is gone.";
        }
        NewSecret.Clear();
        NewSecret2.Clear();
        StrengthText.Text = string.Empty;
        CreateButton.IsEnabled = false;
    }

    private void NewSecret_Changed(object sender, RoutedEventArgs e)
    {
        var weak = CreateWithPin ? TpmKeyStore.PinWeakness(NewSecret.SecurePassword) : Passphrase.Weakness(NewSecret.SecurePassword);
        bool match = NewSecret2.SecurePassword.Length > 0 && Passphrase.Equal(NewSecret.SecurePassword, NewSecret2.SecurePassword);
        StrengthText.Text = weak ?? (NewSecret2.SecurePassword.Length == 0 ? "Good. Now repeat it below." : match ? "They match." : "They do not match yet.");
        StrengthText.Foreground = (System.Windows.Media.Brush)FindResource(weak is null && match ? "OkBrush" : "MutedBrush");
        CreateButton.IsEnabled = weak is null && match;
    }

    private async void Create_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        if (!Passphrase.Equal(NewSecret.SecurePassword, NewSecret2.SecurePassword)) { ShowError("They do not match."); return; }
        bool pin = CreateWithPin;
        var secret = pin ? TpmKeyStore.PinBytes(NewSecret.SecurePassword) : Passphrase.ToUtf8(NewSecret.SecurePassword);

        SetBusy(true, pin ? "Creating a key inside this PC's security chip…" : "Deriving key… slow on purpose");
        byte[]? recoveryKey = null;
        try
        {
            await Task.Run(() =>
            {
                var vmk = KeySlots.NewVmk();
                var header = new VaultHeader();
                header.Slots.Add(pin ? TpmKeyStore.CreateSlot(vmk, secret) : KeySlots.NewPassphrase(vmk, secret));
                var (recoverySlot, key) = KeySlots.NewRecovery(vmk);
                header.Slots.Add(recoverySlot);
                recoveryKey = key;
                _session.Create(vmk, header);
            });
            NewSecret.Clear();
            NewSecret2.Clear();
            SetBusy(false);

            AccountKeyDialog.ShowRecovery(this, HumanKey.Format(recoveryKey!));
            DialogResult = true;
        }
        catch (CryptographicException ex)
        {
            ShowError("The security chip refused to create a key: " + ex.Message + " You can create a passphrase vault instead.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ShowError("Could not write the vault file: " + ex.Message);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            if (recoveryKey is not null) CryptographicOperations.ZeroMemory(recoveryKey);
            SetBusy(false);
        }
    }

    private async void Restore_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        if (!CreateButton.IsEnabled)
        {
            ShowError("First choose (and repeat) the PIN or passphrase for the new vault above, then restore.");
            return;
        }
        var dlg = new OpenFileDialog { Title = "Choose a Warden backup", Filter = "Warden backup (*.wrdn)|*.wrdn|All files|*.*" };
        if (dlg.ShowDialog(this) != true) return;
        var backupPw = PassphraseDialog.Ask(this, "Backup passphrase", "Enter the passphrase the backup was exported with.");
        if (backupPw is null) return;

        bool pin = CreateWithPin;
        var secret = pin ? TpmKeyStore.PinBytes(NewSecret.SecurePassword) : Passphrase.ToUtf8(NewSecret.SecurePassword);
        SetBusy(true, "Restoring…");
        byte[]? recoveryKey = null;
        try
        {
            await Task.Run(() =>
            {
                var data = VaultFile.ImportBackup(dlg.FileName, backupPw);
                var vmk = KeySlots.NewVmk();
                var header = new VaultHeader();
                header.Slots.Add(pin ? TpmKeyStore.CreateSlot(vmk, secret) : KeySlots.NewPassphrase(vmk, secret));
                var (recoverySlot, key) = KeySlots.NewRecovery(vmk);
                header.Slots.Add(recoverySlot);
                recoveryKey = key;
                _session.Create(vmk, header);
                _session.Data.Entries = data.Entries;
                _session.Data.Settings = data.Settings;
                _session.Data.Sync = data.Sync;
                _session.Save();
            });
            SetBusy(false);
            AccountKeyDialog.ShowRecovery(this, HumanKey.Format(recoveryKey!));
            DialogResult = true;
        }
        catch (VaultDecryptException ex) { ShowError(ex.Message); }
        catch (CryptographicException ex) { ShowError("The security chip refused to create a key: " + ex.Message); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { ShowError(ex.Message); }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            if (recoveryKey is not null) CryptographicOperations.ZeroMemory(recoveryKey);
            SetBusy(false);
        }
    }

    // ---------------- helpers ----------------

    private void SetBusy(bool busy, string? text = null)
    {
        _busy = busy;
        BusyPanel.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        if (text is not null) BusyText.Text = text;
        if (busy) ErrorBox.Visibility = Visibility.Collapsed;
        UnlockButton.IsEnabled = !busy;
        MethodPills.IsEnabled = CreatePills.IsEnabled = !busy;
        if (!busy && CreatePanel.Visibility == Visibility.Visible) NewSecret_Changed(this, new RoutedEventArgs());
        else if (busy) CreateButton.IsEnabled = false;
        Cursor = busy ? Cursors.Wait : null;
    }

    private void ShowError(string message)
    {
        ErrorText.Text = message;
        ErrorBox.Visibility = Visibility.Visible;
    }
}
