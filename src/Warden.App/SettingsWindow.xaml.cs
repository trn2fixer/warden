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

    public SettingsWindow(Window owner, VaultSession session)
    {
        InitializeComponent();
        Owner = owner;
        _session = session;

        var s = session.Data.Settings;
        AutoLockBox.Text = s.AutoLockMinutes.ToString();
        ClipboardBox.Text = s.ClipboardClearSeconds.ToString();
        LockWithWindowsBox.IsChecked = s.LockOnWindowsLock;
        ServerUrlBox.Text = session.Data.Sync?.ServerUrl ?? string.Empty;
        VaultPathText.Text = session.Path;
        VersionText.Text = "Warden " + (typeof(SettingsWindow).Assembly.GetName().Version?.ToString(3) ?? "dev");
        RefreshSyncUi();
        RefreshSlots();
    }

    /// <summary>Opens Settings and immediately starts the "Add PIN" flow (used after a legacy vault was upgraded).</summary>
    public void StartAddPin() => Loaded += (_, _) => AddPin_Click(this, new RoutedEventArgs());

    private void RefreshSyncUi()
    {
        bool connected = _session.IsSyncConnected;
        SyncDisconnectedButtons.Visibility = connected ? Visibility.Collapsed : Visibility.Visible;
        SyncConnectedButtons.Visibility = connected ? Visibility.Visible : Visibility.Collapsed;
        ServerUrlBox.IsEnabled = !connected;
        if (connected)
        {
            var sync = _session.Data.Sync!;
            var last = sync.LastSyncAt > 0 ? DateTimeOffset.FromUnixTimeMilliseconds(sync.LastSyncAt).ToLocalTime().ToString("g") : "never";
            SyncStatusText.Text = $"Server version {sync.LastVersion} · last sync {last}";
            SyncStatusText.Foreground = (System.Windows.Media.Brush)FindResource("MutedBrush");
            SyncChipText.Text = "Connected";
            SyncChipText.Foreground = (System.Windows.Media.Brush)FindResource("OkBrush");
            SyncChip.Background = (System.Windows.Media.Brush)FindResource("OkSoftBrush");
        }
        else
        {
            SyncStatusText.Text = "Not connected. Codes live only on this machine.";
            SyncStatusText.Foreground = (System.Windows.Media.Brush)FindResource("MutedBrush");
            SyncChipText.Text = "Local only";
            SyncChipText.Foreground = (System.Windows.Media.Brush)FindResource("MutedBrush");
            SyncChip.Background = (System.Windows.Media.Brush)FindResource("TrackBrush");
        }
    }

    // ---------- general settings ----------

    private bool ApplyGeneralSettings()
    {
        if (!int.TryParse(AutoLockBox.Text.Trim(), out var autoLock) || autoLock is < 0 or > 1440) { ShowError("Auto-lock must be 0–1440 minutes."); return false; }
        if (!int.TryParse(ClipboardBox.Text.Trim(), out var clip) || clip is < 0 or > 600) { ShowError("Clipboard clear must be 0–600 seconds."); return false; }
        var s = _session.Data.Settings;
        bool changed = s.AutoLockMinutes != autoLock || s.ClipboardClearSeconds != clip || s.LockOnWindowsLock != (LockWithWindowsBox.IsChecked == true);
        s.AutoLockMinutes = autoLock;
        s.ClipboardClearSeconds = clip;
        s.LockOnWindowsLock = LockWithWindowsBox.IsChecked == true;
        if (changed) _session.Save();
        return true;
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

    // ---------- sync ----------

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

    private async void CreateSync_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var url = ValidatedServerUrl();
        if (url is null) return;

        using var key = AccountKey.Generate();
        if (!AccountKeyDialog.Show(this, key.Format())) return;

        var previous = _session.Data.Sync;
        _session.Data.Sync = new SyncSettings { AccountKey = (byte[])key.Raw.Clone(), ServerUrl = url };
        await RunBusy(async () =>
        {
            var (exists, count) = await SyncEngine.ProbeAsync(url, key);
            if (exists) throw new SyncException($"The server already has a vault for this key ({count} entries). That should be impossible for a new random key; try again.");
            await SyncEngine.CreateRemoteAsync(_session.Data);
            _session.Save();
            ShowInfo("Sync account created and this vault uploaded.");
        }, onError: () => _session.Data.Sync = previous);
        RefreshSyncUi();
    }

    private async void ConnectSync_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var url = ValidatedServerUrl();
        if (url is null) return;

        var key = AccountKeyDialog.Enter(this);
        if (key is null) return;
        using (key)
        {
            var previous = _session.Data.Sync;
            await RunBusy(async () =>
            {
                var (exists, count) = await SyncEngine.ProbeAsync(url, key);
                if (exists)
                {
                    var local = _session.Data.LiveEntries.Count();
                    var answer = Ui.Ask(this,
                        $"Found a vault on the server with {count} account(s). It will be merged with the {local} account(s) on this machine, and both sides end up with the union.\n\nContinue?",
                        "Connect", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.Yes);
                    if (answer != MessageBoxResult.Yes) return;
                    _session.Data.Sync = new SyncSettings { AccountKey = (byte[])key.Raw.Clone(), ServerUrl = url };
                    var result = await SyncEngine.SyncAsync(_session.Data);
                    _session.Save();
                    ShowInfo($"Connected. {result.EntriesChangedLocally} account(s) pulled from the server.");
                }
                else
                {
                    var answer = Ui.Ask(this,
                        "The server has no vault for this key.\n\nIf you expected one, cancel and double-check the key and server URL. Otherwise, upload this machine's accounts as the first copy?",
                        "Nothing on server", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
                    if (answer != MessageBoxResult.Yes) return;
                    _session.Data.Sync = new SyncSettings { AccountKey = (byte[])key.Raw.Clone(), ServerUrl = url };
                    await SyncEngine.CreateRemoteAsync(_session.Data);
                    _session.Save();
                    ShowInfo("Connected and uploaded this vault as the first copy.");
                }
            }, onError: () => _session.Data.Sync = previous);
        }
        RefreshSyncUi();
    }

    private async void SyncNow_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        await RunBusy(async () =>
        {
            var result = await SyncEngine.SyncAsync(_session.Data);
            if (result.Outcome == SyncOutcome.RemoteEmpty)
            {
                var answer = Ui.Ask(this, "The server has no vault for this key any more. Upload this machine's copy?", "Sync",
                    MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No);
                if (answer == MessageBoxResult.Yes) await SyncEngine.CreateRemoteAsync(_session.Data);
            }
            _session.Save();
            ShowInfo("Sync finished: " + result.Outcome);
        });
        RefreshSyncUi();
    }

    private void ShowKey_Click(object sender, RoutedEventArgs e)
    {
        if (_session.Data.Sync is null) return;
        using var key = AccountKey.FromRaw(_session.Data.Sync.AccountKey);
        AccountKeyDialog.Show(this, key.Format());
    }

    private void Disconnect_Click(object sender, RoutedEventArgs e)
    {
        var answer = Ui.Ask(this,
            "This machine stops syncing and forgets the account key. The vault on the server and other devices are untouched. Your accounts stay on this machine.\n\nDisconnect?",
            "Disconnect", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No);
        if (answer != MessageBoxResult.Yes) return;
        _session.Data.Sync?.Wipe();
        _session.Data.Sync = null;
        _session.Save();
        ServerUrlBox.Text = string.Empty;
        RefreshSyncUi();
        ShowInfo("Disconnected.");
    }

    private async void DeleteRemote_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var answer = Ui.Ask(this,
            "Deletes the encrypted vault from the server. Other devices using this key will stop receiving updates. Accounts on this machine are kept.\n\nDelete from server?",
            "Delete from server", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        if (answer != MessageBoxResult.Yes) return;
        await RunBusy(async () =>
        {
            await SyncEngine.DeleteRemoteAsync(_session.Data);
            _session.Data.Sync?.Wipe();
            _session.Data.Sync = null;
            _session.Save();
            ServerUrlBox.Text = string.Empty;
            ShowInfo("Deleted from the server and disconnected.");
        });
        RefreshSyncUi();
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
            // The backup carries entries and settings, never the sync account key.
            var copy = new VaultData { Entries = _session.Data.Entries, Settings = _session.Data.Settings, Sync = null };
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
        await RunBusy(async () =>
        {
            await Task.Run(() => _session.AddSlot(vmk =>
            {
                var (slot, raw) = KeySlots.NewRecovery(vmk);
                key = raw;
                return slot;
            }));
            foreach (var s in old) _session.RemoveSlot(s);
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
