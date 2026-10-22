using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Warden.App.Controls;
using Warden.App.Services;
using Warden.Core;
using Warden.Core.Sync;

namespace Warden.App;

/// <summary>
/// Two faces of the same handshake.
///   New PC:   shows an 8-character code, waits, then shows the six check digits and asks the user to confirm.
///   Known PC: asks for the code, shows the new PC's name and the same six digits, and approves.
/// Both sides compute the digits from their own key exchange, so a swapped key on the server shows up as a mismatch.
/// </summary>
public partial class PairDialog : ChromeWindow
{
    private readonly VaultSession _session;
    private readonly bool _isNewDevice;
    private readonly string _serverUrl;
    private PairingSession? _pairing;
    private PairingOffer? _offer;
    private DeviceSyncEngine.PairingCandidate? _candidate;
    private readonly DispatcherTimer _poll = new() { Interval = TimeSpan.FromSeconds(2) };
    private bool _busy;

    public bool Completed { get; private set; }

    private PairDialog(Window owner, VaultSession session, bool isNewDevice, string serverUrl)
    {
        InitializeComponent();
        Owner = owner;
        _session = session;
        _isNewDevice = isNewDevice;
        _serverUrl = serverUrl;

        if (isNewDevice)
        {
            Title = Chrome.Title = "Pair this PC";
            BodyText.Text = "On a PC that already has Warden syncing, open Settings → Approve a new PC and type this code. Nothing secret travels with the code: the vault key is encrypted to this PC alone.";
            Loaded += async (_, _) => await StartAsync();
            Closed += (_, _) => { _poll.Stop(); _pairing?.Dispose(); };
            _poll.Tick += async (_, _) => await PollAsync();
        }
        else
        {
            Title = Chrome.Title = "Approve a new PC";
            BodyText.Text = "Type the pairing code shown on the new PC. You will then see its name and six check digits; approve only if the new PC shows the same digits.";
            CodePanel.Visibility = Visibility.Collapsed;
            EnterPanel.Visibility = Visibility.Visible;
            OkButton.Content = "Look up";
            Loaded += (_, _) => EnterBox.Focus();
        }
    }

    public static bool PairNewDevice(Window owner, VaultSession session, string serverUrl)
        => new PairDialog(owner, session, isNewDevice: true, serverUrl).ShowDialog() == true;

    public static bool ApproveDevice(Window owner, VaultSession session)
        => new PairDialog(owner, session, isNewDevice: false, session.Data.DeviceSync!.ServerUrl).ShowDialog() == true;

    // ---------------- new device ----------------

    private async Task StartAsync()
    {
        try
        {
            _pairing = await DeviceSyncEngine.StartPairingAsync(_serverUrl, Environment.MachineName);
            CodeText.Text = _pairing.Ticket.Code[..4] + "-" + _pairing.Ticket.Code[4..];
            _poll.Start();
        }
        catch (SyncException ex) { ShowError(ex.Message); }
    }

    private async Task PollAsync()
    {
        if (_pairing is null || _offer is not null || _busy) return;
        try
        {
            var offer = await DeviceSyncEngine.PollPairingAsync(_pairing);
            if (offer is null) return;
            _poll.Stop();
            _offer = offer;
            CodePanel.Visibility = Visibility.Collapsed;
            SasPanel.Visibility = Visibility.Visible;
            SasText.Text = offer.Sas;
            SasHint.Text = $"\"{offer.ApproverName}\" approved this PC. Does it show these same numbers? If not, cancel: someone may be in the middle.";
            OkButton.Content = "Yes, same numbers · connect";
            OkButton.IsEnabled = true;
        }
        catch (SyncException ex)
        {
            _poll.Stop();
            ShowError(ex.Message);
        }
    }

    // ---------------- approver ----------------

    private void Enter_Changed(object sender, TextChangedEventArgs e)
    {
        var clean = EnterBox.Text.Replace("-", string.Empty).Trim();
        OkButton.IsEnabled = clean.Length == 8 && _candidate is null;
        ErrorBox.Visibility = Visibility.Collapsed;
    }

    private async void Ok_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        _busy = true;
        OkButton.IsEnabled = false;
        Cursor = System.Windows.Input.Cursors.Wait;
        try
        {
            if (_isNewDevice)
            {
                if (_offer is null || _pairing is null) return;
                var result = await DeviceSyncEngine.AcceptPairingAsync(_session.Data, _pairing, _offer);
                _session.Save();
                Completed = true;
                DialogResult = true;
                _ = result;
                return;
            }

            if (_candidate is null)
            {
                var candidate = await DeviceSyncEngine.LookupPairingAsync(_session.Data, EnterBox.Text);
                if (candidate is null) { ShowError("No pairing request with that code. Check the code on the new PC; codes expire after 10 minutes."); OkButton.IsEnabled = true; return; }
                _candidate = candidate;
                EnterPanel.Visibility = Visibility.Collapsed;
                SasPanel.Visibility = Visibility.Visible;
                SasLabel.Text = $"NEW PC: {candidate.Peer.Name.ToUpperInvariant()}";
                SasText.Text = candidate.Sas;
                SasHint.Text = "After you approve, the new PC will show six numbers. They must match these. If they do not, remove the device immediately.";
                OkButton.Content = "Approve this PC";
                OkButton.IsEnabled = true;
                return;
            }

            await DeviceSyncEngine.ApprovePairingAsync(_session.Data, _candidate);
            _session.Save();
            Completed = true;
            DialogResult = true;
        }
        catch (SyncException ex)
        {
            ShowError(ex.Message);
            OkButton.IsEnabled = _candidate is not null || _offer is not null || EnterBox.Text.Replace("-", "").Trim().Length == 8;
        }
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
    }
}
