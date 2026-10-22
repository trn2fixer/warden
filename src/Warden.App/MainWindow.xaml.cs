using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;
using Warden.App.Controls;
using Warden.App.Services;
using Warden.Core;

namespace Warden.App;

public partial class MainWindow : ChromeWindow
{
    public static readonly RoutedCommand LockCommand = new();
    public static readonly RoutedCommand AddCommand = new();
    public static readonly RoutedCommand SearchCommand = new();
    public static readonly RoutedCommand SyncCommand = new();
    public static readonly RoutedCommand SettingsCommand = new();
    public static readonly RoutedCommand ApproveCommand = new();

    private readonly VaultSession _session;
    private readonly List<EntryRow> _rows = new();
    private readonly ObservableCollection<EntryRow> _visible = new();
    private readonly DispatcherTimer _tick = new() { Interval = TimeSpan.FromMilliseconds(250) };
    private readonly DispatcherTimer _syncDebounce = new() { Interval = TimeSpan.FromSeconds(1.5) };
    private DateTime _lastActivity = DateTime.UtcNow;
    private CancellationTokenSource? _syncCts;
    private readonly Action<string> _syncStatusHandler;
    private bool _closed;

    public MainWindow(VaultSession session)
    {
        InitializeComponent();
        _session = session;
        List.ItemsSource = _visible;

        CommandBindings.Add(new CommandBinding(LockCommand, (_, _) => Lock()));
        CommandBindings.Add(new CommandBinding(AddCommand, (_, _) => AddEntry()));
        CommandBindings.Add(new CommandBinding(SearchCommand, (_, _) => { SearchBox.Focus(); SearchBox.SelectAll(); }));
        CommandBindings.Add(new CommandBinding(SyncCommand, (_, _) => RequestSync(immediate: true)));
        CommandBindings.Add(new CommandBinding(SettingsCommand, (_, _) => Settings_Click(this, new RoutedEventArgs())));
        CommandBindings.Add(new CommandBinding(ApproveCommand, (_, _) => ApproveNewPc()));

        _syncStatusHandler = status => Dispatcher.BeginInvoke(() => { if (!_closed) SetSyncStatus(status); });
        _session.SyncStatusChanged += _syncStatusHandler;

        _tick.Tick += (_, _) => OnTick();
        _syncDebounce.Tick += (_, _) => { _syncDebounce.Stop(); RequestSync(immediate: true); };

        // Any keyboard or mouse input anywhere in the app (dialogs included) counts as activity for auto-lock.
        InputManager.Current.PreProcessInput += OnAnyInput;

        Loaded += (_, _) =>
        {
            ReloadRows();
            _tick.Start();
            UpdateSyncUi();
            if (_session.IsSyncConnected) RequestSync(immediate: true);
        };
        Closed += (_, _) =>
        {
            _closed = true;
            _tick.Stop();
            _syncDebounce.Stop();
            _syncCts?.Cancel();
            _session.SyncStatusChanged -= _syncStatusHandler;
            InputManager.Current.PreProcessInput -= OnAnyInput;
        };
    }

    private void OnAnyInput(object sender, PreProcessInputEventArgs e)
    {
        if (e.StagingItem.Input is KeyEventArgs or MouseButtonEventArgs or MouseWheelEventArgs or TextCompositionEventArgs)
            _lastActivity = DateTime.UtcNow;
    }

    // ---------- rows ----------

    private void ReloadRows()
    {
        if (_closed) return;
        _rows.Clear();
        foreach (var e in _session.Data.LiveEntries
                     .OrderBy(e => string.IsNullOrWhiteSpace(e.Issuer) ? e.Label : e.Issuer, StringComparer.OrdinalIgnoreCase)
                     .ThenBy(e => e.Label, StringComparer.OrdinalIgnoreCase))
            _rows.Add(new EntryRow(e));
        ApplyFilter();
    }

    private void ApplyFilter()
    {
        var filter = SearchBox.Text.Trim();
        _visible.Clear();
        foreach (var r in _rows.Where(r => r.Matches(filter))) _visible.Add(r);

        bool empty = _rows.Count == 0;
        EmptyState.Visibility = empty ? Visibility.Visible : Visibility.Collapsed;
        List.Visibility = empty ? Visibility.Collapsed : Visibility.Visible;
        NoResults.Visibility = !empty && _visible.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        SearchHint.Visibility = SearchBox.Text.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        CountText.Text = (_rows.Count == 1 ? "1 account" : $"{_rows.Count} accounts") + (filter.Length > 0 ? $" · {_visible.Count} shown" : string.Empty);
        Chrome.Subtitle = _rows.Count == 0 ? string.Empty : CountText.Text;
    }

    private void OnTick()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        foreach (var r in _rows) r.Tick(now);

        var minutes = _session.Data.Settings.AutoLockMinutes;
        if (minutes > 0 && (DateTime.UtcNow - _lastActivity).TotalMinutes >= minutes)
        {
            _lastActivity = DateTime.UtcNow;   // one request per idle period
            Lock();
        }
    }

    private void UpdateSyncUi()
    {
        SyncButton.Visibility = _session.IsSyncConnected ? Visibility.Visible : Visibility.Collapsed;
        if (!_session.IsSyncConnected) SetSyncStatus("Local only · not synced");
    }

    private void SetSyncStatus(string status)
    {
        SyncText.Text = status;
        var key = status.StartsWith("Sync failed", StringComparison.Ordinal) ? "DangerBrush"
                : status.StartsWith("Synced", StringComparison.Ordinal) ? "OkBrush"
                : status.StartsWith("Syncing", StringComparison.Ordinal) ? "AccentBrush"
                : "MutedBrush";
        SyncDot.Fill = (System.Windows.Media.Brush)FindResource(key);
    }

    private CancellationToken ResetSyncCts()
    {
        _syncCts?.Cancel();
        _syncCts = new CancellationTokenSource();
        return _syncCts.Token;
    }

    /// <summary>Sync soon (debounced) or now. Reloads rows afterwards because a pull may change them.</summary>
    private void RequestSync(bool immediate)
    {
        if (!_session.IsSyncConnected || _closed) return;
        _syncDebounce.Stop();
        if (immediate)
            _ = _session.TrySyncAsync(ResetSyncCts()).ContinueWith(_ => Dispatcher.BeginInvoke(ReloadRows));
        else
            _syncDebounce.Start();
    }

    private void SaveAndSync()
    {
        _session.Save();
        ReloadRows();
        RequestSync(immediate: false);
    }

    // ---------- actions ----------

    private void Lock() => ((App)Application.Current).RequestLock();

    private void AddEntry()
    {
        var dlg = new EntryDialog(this, null);
        if (dlg.ShowDialog() != true || dlg.Result is null) return;
        _session.Data.Entries.Add(dlg.Result);
        SaveAndSync();
    }

    private void EditEntry(EntryRow row)
    {
        var dlg = new EntryDialog(this, row.Entry);
        if (dlg.ShowDialog() != true || dlg.Result is null) return;
        var updated = dlg.Result;
        var e = row.Entry;
        e.Issuer = updated.Issuer;
        e.Label = updated.Label;
        if (!e.Secret.AsSpan().SequenceEqual(updated.Secret)) { e.Wipe(); e.Secret = updated.Secret; }
        e.Type = updated.Type;
        e.Algorithm = updated.Algorithm;
        e.Digits = updated.Digits;
        e.Period = updated.Period;
        e.Counter = updated.Counter;
        e.Touch();
        SaveAndSync();
    }

    private void DeleteEntry(EntryRow row)
    {
        var answer = Ui.Ask(this,
            $"Delete \"{row.Entry.DisplayName}\"?\n\nIf this account still uses two-factor codes you will be locked out of it. Make sure you have turned 2FA off or moved it elsewhere first.",
            "Delete account", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        if (answer != MessageBoxResult.Yes) return;
        row.Entry.Deleted = true;
        row.Entry.Touch();
        row.Entry.Wipe();
        SaveAndSync();
    }

    private void CopyCode(EntryRow row)
    {
        if (row.RawCode.Length == 0) return;
        ClipboardService.CopySensitive(row.RawCode, _session.Data.Settings.ClipboardClearSeconds);
        row.JustCopied = true;
        var t = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1.5) };
        t.Tick += (_, _) => { t.Stop(); row.JustCopied = false; };
        t.Start();
    }

    // ---------- event handlers ----------

    private static EntryRow? RowOf(object sender) => (sender as FrameworkElement)?.DataContext as EntryRow;

    private void Card_Click(object sender, MouseButtonEventArgs e)
    {
        // Ignore clicks that were on a button inside the card (Next ›, More).
        if (e.OriginalSource is DependencyObject source && FindAncestor<Button>(source) is not null) return;
        if (RowOf(sender) is { } row) CopyCode(row);
    }

    private static T? FindAncestor<T>(DependencyObject node) where T : DependencyObject
    {
        while (node is not null)
        {
            if (node is T hit) return hit;
            node = System.Windows.Media.VisualTreeHelper.GetParent(node);
        }
        return null;
    }

    private void Card_ContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        // Make sure the menu items can find the row even though the ContextMenu is not in the visual tree.
        if (sender is Border { ContextMenu: { } menu, DataContext: EntryRow row }) menu.DataContext = row;
    }

    /// <summary>The "…" button: open the card's context menu anchored to the button.</summary>
    private void More_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button button) return;
        DependencyObject? node = button;
        while (node is not null && node is not Border { ContextMenu: not null }) node = System.Windows.Media.VisualTreeHelper.GetParent(node);
        if (node is Border { ContextMenu: { } menu } card)
        {
            menu.DataContext = card.DataContext;
            menu.PlacementTarget = button;
            menu.Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom;
            menu.IsOpen = true;
        }
        e.Handled = true;
    }

    private void MenuCopy_Click(object sender, RoutedEventArgs e) { if (RowOf(sender) is { } row) CopyCode(row); }
    private void MenuEdit_Click(object sender, RoutedEventArgs e) { if (RowOf(sender) is { } row) EditEntry(row); }
    private void MenuDelete_Click(object sender, RoutedEventArgs e) { if (RowOf(sender) is { } row) DeleteEntry(row); }

    private void MenuCopyUri_Click(object sender, RoutedEventArgs e)
    {
        if (RowOf(sender) is not { } row) return;
        var answer = Ui.Ask(this,
            "The setup link contains the secret key in plain text. Anyone who gets it can generate your codes.\n\nCopy it anyway? It will be cleared from the clipboard after the usual delay.",
            "Copy setup link", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        if (answer != MessageBoxResult.Yes) return;
        ClipboardService.CopySensitive(OtpAuthUri.Build(row.Entry), Math.Max(10, _session.Data.Settings.ClipboardClearSeconds));
    }

    private void HotpNext_Click(object sender, RoutedEventArgs e)
    {
        if (RowOf(sender) is not { } row) return;
        row.Entry.Counter++;
        row.Entry.Touch();
        row.Refresh();
        _session.Save();
        RequestSync(immediate: false);
        CopyCode(row);
        e.Handled = true;
    }

    private void Add_Click(object sender, RoutedEventArgs e) => AddEntry();
    private void Lock_Click(object sender, RoutedEventArgs e) => Lock();
    private void Sync_Click(object sender, RoutedEventArgs e) => RequestSync(immediate: true);

    private void Settings_Click(object sender, RoutedEventArgs e) => OpenSettings(startAddPin: false);

    /// <summary>Ctrl+P: approve a new PC straight from the main window (Settings has the same button).</summary>
    private void ApproveNewPc()
    {
        if (!_session.IsSyncConnected) { OpenSettings(startAddPin: false); return; }
        using var busy = Ui.Busy();
        if (PairDialog.ApproveDevice(this, _session)) RequestSync(immediate: true);
    }

    public void OpenSettings(bool startAddPin)
    {
        var dlg = new SettingsWindow(this, _session);
        if (startAddPin) dlg.StartAddPin();
        dlg.ShowDialog();
        ReloadRows();
        UpdateSyncUi();
    }

    private void Search_Changed(object sender, TextChangedEventArgs e) => ApplyFilter();

    private void Search_KeyDown(object sender, KeyEventArgs e)
    {
        // PreviewKeyDown: TextBox swallows arrow keys before the bubbling KeyDown would reach us.
        if (e.Key == Key.Escape) { SearchBox.Clear(); e.Handled = true; }
        else if (e.Key == Key.Enter && _visible.Count > 0) { CopyCode(_visible[0]); e.Handled = true; }
        else if (e.Key == Key.Down && _visible.Count > 0)
        {
            List.SelectedIndex = 0;
            List.UpdateLayout();
            var item = List.ItemContainerGenerator.ContainerFromIndex(0) as ListBoxItem;
            if (item is not null) { item.Focus(); e.Handled = true; }
        }
    }

    private void List_KeyDown(object sender, KeyEventArgs e)
    {
        if (List.SelectedItem is not EntryRow row) return;
        if (e.Key == Key.Enter || (e.Key == Key.C && Keyboard.Modifiers == ModifierKeys.Control)) { CopyCode(row); e.Handled = true; }
        else if (e.Key == Key.Delete) { DeleteEntry(row); e.Handled = true; }
        else if (e.Key == Key.F2) { EditEntry(row); e.Handled = true; }
    }
}
