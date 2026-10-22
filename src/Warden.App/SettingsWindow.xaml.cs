using System.Diagnostics;
using System.IO;
using System.Windows;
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
    }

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

    // ---------- vault ----------

    private async void ChangePassphrase_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var current = PassphraseDialog.Ask(this, "Current passphrase", "Enter your current passphrase.");
        if (current is null) return;
        var next = PassphraseDialog.Ask(this, "New passphrase", "Choose the new passphrase.", confirm: true);
        if (next is null) { System.Security.Cryptography.CryptographicOperations.ZeroMemory(current); return; }

        await RunBusy(async () =>
        {
            await Task.Run(() =>
            {
                // Prove the current passphrase before re-keying.
                var (probeKey, _) = VaultFile.Open(_session.Path, current);
                probeKey.Dispose();
                _session.ChangePassphrase(next);
            });
            ShowInfo("Passphrase changed.");
        });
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
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException) { onError?.Invoke(); ShowError(ex.Message); }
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
