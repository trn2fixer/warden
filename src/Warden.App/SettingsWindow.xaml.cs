using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using Warden.App.Controls;
using Warden.App.Services;
using Warden.Core;
using Warden.Core.Sync;

namespace Warden.App;

public partial class SettingsWindow : ChromeWindow
{
    private readonly VaultSession _session;
    private bool _busy;
    private readonly bool _loaded;

    public SettingsWindow(Window owner, VaultSession session)
    {
        InitializeComponent();
        Owner = owner;
        _session = session;

        var s = session.Data.Settings;
        AutoLockBox.Text = s.AutoLockMinutes.ToString();
        ClipboardBox.Text = s.ClipboardClearSeconds.ToString();
        LockWithWindowsBox.IsChecked = s.LockOnWindowsLock;
        HideCodesBox.IsChecked = s.HideCodes;
        BlockCaptureBox.IsChecked = s.BlockScreenCapture;
        if (ChromeWindow.CaptureAlwaysAllowed)
        {
            BlockCaptureBox.IsEnabled = false;
            BlockCaptureBox.ToolTip = "Warden was started with --allow-capture, so its windows can be captured until it is restarted without that switch.";
        }
        ServerUrlBox.Text = session.Data.DeviceSync?.ServerUrl ?? string.Empty;
        VaultPathText.Text = session.Path;
        VersionText.Text = "Warden " + (typeof(SettingsWindow).Assembly.GetName().Version?.ToString(3) ?? "dev");
        LicensesButton.Visibility = File.Exists(NoticesPath) ? Visibility.Visible : Visibility.Collapsed;
        RefreshSyncUi();
        RefreshSlots();
        _loaded = true;
    }

    /// <summary>The license texts of the libraries Warden ships with; installed next to Warden.exe.</summary>
    private static string NoticesPath => System.IO.Path.Combine(AppContext.BaseDirectory, "THIRD-PARTY-NOTICES.txt");

    /// <summary>Opens Settings and immediately starts the "Add PIN" flow (used after a legacy vault was upgraded).</summary>
    public void StartAddPin() => Loaded += (_, _) => AddPin_Click(this, new RoutedEventArgs());

    private void RefreshSyncUi()
    {
        bool connected = _session.IsSyncConnected;
        SyncDisconnectedButtons.Visibility = connected ? Visibility.Collapsed : Visibility.Visible;
        SyncConnectedPanel.Visibility = connected ? Visibility.Visible : Visibility.Collapsed;
        ServerUrlBox.IsEnabled = !connected;
        if (connected)
        {
            var s = _session.Data.DeviceSync!;
            ServerUrlBox.Text = s.ServerUrl;
            var last = s.LastSyncAt > 0 ? DateTimeOffset.FromUnixTimeMilliseconds(s.LastSyncAt).ToLocalTime().ToString("g") : "never";
            SyncStatusText.Text = $"This PC is \"{s.DeviceName}\" · key epoch {s.Epoch} · version {s.LastVersion} · last sync {last}";
            SyncStatusText.Foreground = (System.Windows.Media.Brush)FindResource("MutedBrush");
            SyncChipText.Text = "Connected";
            SyncChipText.Foreground = (System.Windows.Media.Brush)FindResource("OkBrush");
            SyncChip.Background = (System.Windows.Media.Brush)FindResource("OkSoftBrush");
            _ = RefreshDevicesAsync();
        }
        else
        {
            SyncStatusText.Text = "Not connected. Codes live only on this PC.";
            SyncStatusText.Foreground = (System.Windows.Media.Brush)FindResource("MutedBrush");
            SyncChipText.Text = "Local only";
            SyncChipText.Foreground = (System.Windows.Media.Brush)FindResource("MutedBrush");
            SyncChip.Background = (System.Windows.Media.Brush)FindResource("TrackBrush");
            DeviceList.Children.Clear();
        }
    }

    private async Task RefreshDevicesAsync()
    {
        DeviceList.Children.Clear();
        DeviceList.Children.Add(new TextBlock { Text = "Loading…", Style = (Style)FindResource("Muted") });
        List<DeviceInfo> devices;
        try { devices = await DeviceSyncEngine.ListDevicesAsync(_session.Data); }
        catch (SyncException ex)
        {
            DeviceList.Children.Clear();
            DeviceList.Children.Add(new TextBlock { Text = "Could not load devices: " + ex.Message, Style = (Style)FindResource("Muted") });
            return;
        }
        if (!_session.IsUnlocked) return;
        _session.Save();   // epoch may have advanced while listing
        DeviceList.Children.Clear();
        var myId = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(_session.Data.DeviceSync!.SignPublicKey)).ToLowerInvariant();
        foreach (var d in devices.OrderBy(d => d.AddedAt))
        {
            bool me = d.Id == myId;
            var row = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var badge = new Border
            {
                Width = 34, Height = 34, CornerRadius = new CornerRadius(9), VerticalAlignment = VerticalAlignment.Center,
                Background = (System.Windows.Media.Brush)FindResource(me ? "AccentSoftBrush" : "TrackBrush"),
                Child = new TextBlock { Text = "\uE7F8", Style = (Style)FindResource("Icon"), HorizontalAlignment = HorizontalAlignment.Center,
                    Foreground = (System.Windows.Media.Brush)FindResource(me ? "Accent2Brush" : "MutedBrush") },
            };
            Grid.SetColumn(badge, 0);
            row.Children.Add(badge);
            var text = new StackPanel { Margin = new Thickness(12, 0, 10, 0), VerticalAlignment = VerticalAlignment.Center };
            text.Children.Add(new TextBlock { Text = d.Name + (me ? "  ·  this PC" : string.Empty), FontWeight = FontWeights.SemiBold });
            text.Children.Add(new TextBlock { Text = "added " + DateTimeOffset.FromUnixTimeMilliseconds(d.AddedAt).ToLocalTime().ToString("g"), Style = (Style)FindResource("Muted") });
            Grid.SetColumn(text, 1);
            row.Children.Add(text);
            if (!me)
            {
                var remove = new Button { Content = "Remove", Padding = new Thickness(10, 4, 10, 4), MinHeight = 30, VerticalAlignment = VerticalAlignment.Center, Tag = d,
                    ToolTip = "Removes this PC and rotates the vault key so it can no longer read anything" };
                remove.Click += RemoveDevice_Click;
                Grid.SetColumn(remove, 2);
                row.Children.Add(remove);
            }
            DeviceList.Children.Add(row);
        }
    }

    // ---------- general settings ----------

    private bool ApplyGeneralSettings()
    {
        if (!int.TryParse(AutoLockBox.Text.Trim(), out var autoLock) || autoLock is < 0 or > 1440) { ShowError("Auto-lock must be 0–1440 minutes."); return false; }
        if (!int.TryParse(ClipboardBox.Text.Trim(), out var clip) || clip is < 0 or > 600) { ShowError("Clipboard clear must be 0–600 seconds."); return false; }
        var s = _session.Data.Settings;
        bool hide = HideCodesBox.IsChecked == true, block = BlockCaptureBox.IsChecked == true;
        bool changed = s.AutoLockMinutes != autoLock || s.ClipboardClearSeconds != clip || s.LockOnWindowsLock != (LockWithWindowsBox.IsChecked == true)
                       || s.HideCodes != hide || s.BlockScreenCapture != block;
        s.AutoLockMinutes = autoLock;
        s.ClipboardClearSeconds = clip;
        s.LockOnWindowsLock = LockWithWindowsBox.IsChecked == true;
        s.HideCodes = hide;
        s.BlockScreenCapture = block;
        if (changed) _session.Save();
        return true;
    }

    /// <summary>Takes effect at once, so the switch can be flipped right before sharing the screen. Saved when Settings closes.</summary>
    private void BlockCapture_Changed(object sender, RoutedEventArgs e)
    {
        if (_loaded) ChromeWindow.SetBlockCapture(BlockCaptureBox.IsChecked == true);
    }

    private void Close_Click(object sender, RoutedEventArgs e)
    {
        if (ApplyGeneralSettings()) Close();
    }

    protected override void OnClosing(System.ComponentModel.CancelEventArgs e)
    {
        if (!_busy) ApplyGeneralSettings();
        base.OnClosing(e);
    }

    // ---------- sync (device trust) ----------

    private string? ValidatedServerUrl()
    {
        var url = ServerUrlBox.Text.Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || (uri.Scheme != "https" && !(uri.Scheme == "http" && uri.IsLoopback)))
        {
            ShowError("Enter the server URL first (https://…). Plain http is only allowed for localhost testing.");
            return null;
        }
        return url;
    }

    /// <summary>The recovery slot carries the public half of the sync recovery identity; without it we cannot create an account.</summary>
    private KeySlot? RecoverySlotForSync()
    {
        var slot = _session.Header.OfType(SlotType.Recovery).FirstOrDefault(s => s.SyncSignPub is { Length: 32 } && s.SyncBoxPub is { Length: 32 });
        if (slot is null)
            ShowError("Create a recovery key first (Unlock methods → New recovery key). Sync uses it as the emergency way back in.");
        return slot;
    }

    private async void CreateSync_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var url = ValidatedServerUrl();
        if (url is null) return;
        var recovery = RecoverySlotForSync();
        if (recovery is null) return;

        await RunBusy(async () =>
        {
            await DeviceSyncEngine.CreateAccountAsync(_session.Data, url, Environment.MachineName, recovery.SyncSignPub!, recovery.SyncBoxPub!);
            _session.Save();
            ShowInfo("Syncing. This PC is the first trusted device; pair others from Settings on them.");
        }, onError: () => { _session.Data.DeviceSync?.Wipe(); _session.Data.DeviceSync = null; });
        RefreshSyncUi();
    }

    private void PairNew_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var url = ValidatedServerUrl();
        if (url is null) return;
        if (_session.Data.LiveEntries.Any())
        {
            var answer = Ui.Ask(this,
                $"This PC already has {_session.Data.LiveEntries.Count()} account(s). After pairing, they are merged with the other PC's accounts and both sides end up with all of them.\n\nContinue?",
                "Pair", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.Yes);
            if (answer != MessageBoxResult.Yes) return;
        }
        using var busy = Ui.Busy();
        if (PairDialog.PairNewDevice(this, _session, url)) ShowInfo("Paired. Syncing with your other PCs now.");
        RefreshSyncUi();
    }

    private void Approve_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        using var busy = Ui.Busy();
        if (PairDialog.ApproveDevice(this, _session)) ShowInfo("Approved. The new PC connects as soon as it confirms the numbers.");
        RefreshSyncUi();
    }

    private async void Recover_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var url = ValidatedServerUrl();
        if (url is null) return;
        var key = AccountKeyDialog.EnterRecovery(this);
        if (key is null) return;
        await RunBusy(async () =>
        {
            try
            {
                var result = await DeviceSyncEngine.RecoverAsync(_session.Data, url, key, Environment.MachineName);
                _session.Save();
                ShowInfo($"Recovered. {result.EntriesChangedLocally} account(s) pulled; this PC is now a trusted device.");
            }
            finally { VaultSession.Zero(key); }
        }, onError: () => { _session.Data.DeviceSync?.Wipe(); _session.Data.DeviceSync = null; });
        RefreshSyncUi();
    }

    private async void SyncNow_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        await RunBusy(async () =>
        {
            var result = await DeviceSyncEngine.SyncAsync(_session.Data);
            _session.Save();
            ShowInfo("Sync finished: " + result.Outcome);
        });
        RefreshSyncUi();
    }

    private async void RemoveDevice_Click(object sender, RoutedEventArgs e)
    {
        if (_busy || sender is not Button { Tag: DeviceInfo device }) return;
        var answer = Ui.Ask(this,
            $"Remove \"{device.Name}\"?\n\nThe vault key is rotated: that PC keeps whatever it already downloaded but can never read new changes, and it cannot write. Your other PCs pick up the new key on their next sync.",
            "Remove PC", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        if (answer != MessageBoxResult.Yes) return;
        await RunBusy(async () =>
        {
            await DeviceSyncEngine.RemoveDeviceAsync(_session.Data, device.Id);
            _session.Save();
            ShowInfo($"\"{device.Name}\" removed and the vault key rotated.");
        });
        RefreshSyncUi();
    }

    private void Disconnect_Click(object sender, RoutedEventArgs e)
    {
        var answer = Ui.Ask(this,
            "This PC stops syncing and forgets its device key. It stays listed on the server until another PC removes it (which rotates the key). Your accounts stay on this PC.\n\nDisconnect?",
            "Disconnect", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No);
        if (answer != MessageBoxResult.Yes) return;
        _session.Data.DeviceSync?.Wipe();
        _session.Data.DeviceSync = null;
        _session.Save();
        ServerUrlBox.Text = string.Empty;
        RefreshSyncUi();
        ShowInfo("Disconnected.");
    }

    private async void DeleteRemote_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var answer = Ui.Ask(this,
            "Deletes the account and the encrypted vault from the server. Every other PC stops syncing. Accounts on this PC are kept.\n\nDelete from server?",
            "Delete from server", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        if (answer != MessageBoxResult.Yes) return;
        await RunBusy(async () =>
        {
            await DeviceSyncEngine.DeleteAccountAsync(_session.Data);
            _session.Data.DeviceSync?.Wipe();
            _session.Data.DeviceSync = null;
            _session.Save();
            ServerUrlBox.Text = string.Empty;
            ShowInfo("Deleted from the server and disconnected.");
        });
        RefreshSyncUi();
    }

    /// <summary>When the paper key changes while connected, the sync account's recovery identity must follow it.</summary>
    private async Task PointSyncRecoveryAtAsync(KeySlot recoverySlot)
    {
        if (!_session.IsSyncConnected || recoverySlot.SyncSignPub is null || recoverySlot.SyncBoxPub is null) return;
        await DeviceSyncEngine.UpdateRecoveryAsync(_session.Data, recoverySlot.SyncSignPub, recoverySlot.SyncBoxPub);
    }

    // ---------- backup ----------

    private async void Export_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var dlg = new SaveFileDialog
        {
            Title = "Export encrypted backup",
            Filter = "Warden backup (*.wrdn)|*.wrdn",
            FileName = $"warden-backup-{DateTime.Now:yyyy-MM-dd}.wrdn",
        };
        if (dlg.ShowDialog(this) != true) return;
        var pw = PassphraseDialog.Ask(this, "Backup passphrase", "Choose a passphrase for this backup file. You will need it to import.", confirm: true);
        if (pw is null) return;

        await RunBusy(async () =>
        {
            // The backup carries entries and settings, never device or sync keys.
            var copy = new VaultData { Entries = _session.Data.Entries, Settings = _session.Data.Settings, Sync = null, DeviceSync = null };
            await Task.Run(() => VaultFile.ExportBackup(dlg.FileName, pw, copy));
            ShowInfo("Backup written to " + dlg.FileName);
        });
    }

    private async void Import_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var dlg = new OpenFileDialog { Title = "Import backup", Filter = "Warden backup or vault (*.wrdn)|*.wrdn|All files|*.*" };
        if (dlg.ShowDialog(this) != true) return;
        var pw = PassphraseDialog.Ask(this, "Backup passphrase", "Enter the passphrase this file was encrypted with.");
        if (pw is null) return;

        await RunBusy(async () =>
        {
            var imported = await Task.Run(() => VaultFile.ImportBackup(dlg.FileName, pw));
            var merged = SyncMerge.Merge(_session.Data.Entries, imported.Entries);
            int changed = SyncMerge.CountDifferences(_session.Data.Entries, merged);
            _session.Data.Entries = merged;
            _session.Save();
            ShowInfo($"Imported. {changed} account(s) added or updated.");
        });
    }

    // ---------- import from other authenticators ----------

    private void ImportOther_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        ErrorBox.Visibility = InfoBox.Visibility = Visibility.Collapsed;
        int added = ImportFlow.FromFile(this, _session);
        if (added > 0) ShowInfo(added == 1 ? "Imported 1 account." : $"Imported {added} accounts.");
    }

    private void ImportScreen_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        ErrorBox.Visibility = InfoBox.Visibility = Visibility.Collapsed;
        int added = ImportFlow.FromScreen(this, _session);
        if (added > 0) ShowInfo(added == 1 ? "Imported 1 account." : $"Imported {added} accounts.");
    }

    private void Licenses_Click(object sender, RoutedEventArgs e)
    {
        try { Process.Start(new ProcessStartInfo("notepad.exe", $"\"{NoticesPath}\"") { UseShellExecute = false }); }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { ShowError("Could not open the license file: " + ex.Message); }
    }

    // ---------- unlock methods ----------

    private void RefreshSlots()
    {
        SlotList.Children.Clear();
        var header = _session.Header;
        foreach (var slot in header.Slots.OrderBy(SlotOrder))
        {
            var (icon, title, subtitle, usable) = Describe(slot);
            var row = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var badge = new Border
            {
                Width = 34, Height = 34, CornerRadius = new CornerRadius(9), VerticalAlignment = VerticalAlignment.Center,
                Background = (System.Windows.Media.Brush)FindResource(usable ? "AccentSoftBrush" : "TrackBrush"),
                Child = new TextBlock
                {
                    Text = icon, Style = (Style)FindResource("Icon"), HorizontalAlignment = HorizontalAlignment.Center,
                    Foreground = (System.Windows.Media.Brush)FindResource(usable ? "Accent2Brush" : "MutedBrush"),
                },
            };
            Grid.SetColumn(badge, 0);
            row.Children.Add(badge);

            var text = new StackPanel { Margin = new Thickness(12, 0, 10, 0), VerticalAlignment = VerticalAlignment.Center };
            text.Children.Add(new TextBlock { Text = title, FontWeight = FontWeights.SemiBold });
            text.Children.Add(new TextBlock { Text = subtitle, Style = (Style)FindResource("Muted") });
            Grid.SetColumn(text, 1);
            row.Children.Add(text);

            var remove = new Button
            {
                Content = "Remove", Padding = new Thickness(10, 4, 10, 4), MinHeight = 30, VerticalAlignment = VerticalAlignment.Center,
                IsEnabled = _session.CanRemove(slot),
                ToolTip = _session.CanRemove(slot) ? null : "Keep at least one passphrase or recovery key, or you could lock yourself out.",
                Tag = slot,
            };
            remove.Click += RemoveSlot_Click;
            Grid.SetColumn(remove, 2);
            row.Children.Add(remove);
            SlotList.Children.Add(row);
        }

        bool pinHere = header.OfType(SlotType.Tpm).Any(TpmKeyStore.UsableHere);
        AddPinButton.Content = pinHere ? "Change PIN" : "Add PIN for this PC";
        AddPinButton.IsEnabled = TpmKeyStore.IsAvailable;
        AddPinButton.ToolTip = TpmKeyStore.IsAvailable ? null : "This PC has no usable TPM.";
        AddPassphraseButton.Content = header.Has(SlotType.Passphrase) ? "Change passphrase" : "Add passphrase";
    }

    private static int SlotOrder(KeySlot s) => s.Type switch { SlotType.Tpm => 0, SlotType.Fido2 => 1, SlotType.Passphrase => 2, _ => 3 };

    private static (string Icon, string Title, string Subtitle, bool Usable) Describe(KeySlot slot)
    {
        var created = DateTimeOffset.FromUnixTimeMilliseconds(slot.CreatedAt).ToLocalTime().ToString("d");
        return slot.Type switch
        {
            SlotType.Tpm when TpmKeyStore.UsableHere(slot) => ("\uE72E", "PIN on this PC", $"Checked by the TPM on {slot.Label} · added {created}", true),
            SlotType.Tpm => ("\uE72E", $"PIN on {slot.Label}", $"Only works on that PC · added {created}", false),
            SlotType.Passphrase => ("\uE8AC", "Passphrase", $"Argon2id, 256 MiB · added {created}", true),
            SlotType.Recovery => ("\uE8D7", "Recovery key", $"35 characters on paper · added {created}", true),
            SlotType.Fido2 => ("\uE8D8", "Security key", slot.Label ?? $"added {created}", true),
            _ => ("\uE897", slot.Type, created, false),
        };
    }

    private async void AddPin_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var pin = PassphraseDialog.AskPin(this, "PIN for this PC", "Choose a PIN (6 or more digits). This PC's security chip checks it and locks out after repeated wrong guesses.");
        if (pin is null) return;
        var old = _session.Header.OfType(SlotType.Tpm).Where(TpmKeyStore.UsableHere).ToList();
        await RunBusy(async () =>
        {
            await Task.Run(() => _session.AddSlot(vmk => TpmKeyStore.CreateSlot(vmk, pin)));
            foreach (var s in old) _session.RemoveSlot(s);
            ShowInfo(old.Count > 0 ? "PIN changed." : "PIN added. You can now unlock with it on this PC.");
        });
        VaultSession.Zero(pin);
        RefreshSlots();
    }

    private async void AddPassphrase_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var pw = PassphraseDialog.Ask(this, "Passphrase", "Choose a passphrase. It works on any PC.", confirm: true);
        if (pw is null) return;
        var old = _session.Header.OfType(SlotType.Passphrase).ToList();
        await RunBusy(async () =>
        {
            await Task.Run(() => _session.AddSlot(vmk => KeySlots.NewPassphrase(vmk, pw)));
            foreach (var s in old) _session.RemoveSlot(s);
            ShowInfo(old.Count > 0 ? "Passphrase changed." : "Passphrase added.");
        });
        VaultSession.Zero(pw);
        RefreshSlots();
    }

    private async void NewRecovery_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var answer = Ui.Ask(this, "This replaces your current recovery key. The old one stops working the moment you continue.\n\nCreate a new recovery key?",
            "New recovery key", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No);
        if (answer != MessageBoxResult.Yes) return;
        var old = _session.Header.OfType(SlotType.Recovery).ToList();
        byte[]? key = null;
        KeySlot? created = null;
        await RunBusy(async () =>
        {
            created = await Task.Run(() => _session.AddSlot(vmk =>
            {
                var (slot, raw) = KeySlots.NewRecovery(vmk);
                key = raw;
                return slot;
            }));
            foreach (var s in old) _session.RemoveSlot(s);
            await PointSyncRecoveryAtAsync(created);
        });
        if (key is not null)
        {
            AccountKeyDialog.ShowRecovery(this, HumanKey.Format(key));
            VaultSession.Zero(key);
            ShowInfo("Recovery key replaced.");
        }
        RefreshSlots();
    }

    private void RemoveSlot_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: KeySlot slot }) return;
        var (_, title, _, _) = Describe(slot);
        var answer = Ui.Ask(this, $"Remove \"{title}\" as a way to unlock this vault?", "Remove unlock method",
            MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        if (answer != MessageBoxResult.Yes) return;
        if (!_session.CanRemove(slot)) { ShowError("Keep at least one passphrase or recovery key."); return; }
        _session.RemoveSlot(slot);
        ShowInfo($"{title} removed.");
        RefreshSlots();
    }

    private void OpenFolder_Click(object sender, RoutedEventArgs e)
    {
        var dir = System.IO.Path.GetDirectoryName(_session.Path);
        if (dir is not null && System.IO.Directory.Exists(dir))
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{dir}\"") { UseShellExecute = true });
    }

    // ---------- helpers ----------

    private async Task RunBusy(Func<Task> work, Action? onError = null)
    {
        _busy = true;
        Cursor = System.Windows.Input.Cursors.Wait;
        ErrorBox.Visibility = InfoBox.Visibility = Visibility.Collapsed;
        using var busy = Ui.Busy();   // defer any lock until this operation has finished
        try { await work(); }
        catch (SyncException ex) { onError?.Invoke(); ShowError(ex.Message); }
        catch (VaultDecryptException ex) { onError?.Invoke(); ShowError(ex.Message); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.Security.Cryptography.CryptographicException) { onError?.Invoke(); ShowError(ex.Message); }
        finally
        {
            _busy = false;
            Cursor = null;
        }
    }

    private void ShowError(string message)
    {
        ErrorText.Text = message;
        ErrorBox.Visibility = Visibility.Visible;
        InfoBox.Visibility = Visibility.Collapsed;
    }

    private void ShowInfo(string message)
    {
        InfoText.Text = message;
        InfoBox.Visibility = Visibility.Visible;
        ErrorBox.Visibility = Visibility.Collapsed;
    }
}
