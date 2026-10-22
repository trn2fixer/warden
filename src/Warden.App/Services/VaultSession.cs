using Warden.Core;
using Warden.Core.Sync;

namespace Warden.App.Services;

/// <summary>The one unlocked vault for this process. Lock() wipes keys and secrets from memory.</summary>
public sealed class VaultSession
{
    private readonly object _gate = new();
    private VaultKey? _key;
    private CancellationTokenSource _lifetime = new();
    private Task? _inflightSync;

    public string Path { get; }
    public VaultData Data { get; private set; } = new();
    public bool IsUnlocked => _key is not null;
    public bool IsSyncConnected => Data.Sync is { AccountKey.Length: > 0 } && !string.IsNullOrWhiteSpace(Data.Sync.ServerUrl);

    /// <summary>Raised from whichever thread finished the sync; marshal to the UI yourself.</summary>
    public event Action<string>? SyncStatusChanged;

    public VaultSession(string path) => Path = path;

    public static bool VaultExists(string path) => VaultFile.Exists(path);

    public void Create(byte[] passphraseUtf8)
    {
        var data = new VaultData();
        var key = VaultFile.Create(Path, passphraseUtf8, data);
        lock (_gate) { _key = key; Data = data; }
    }

    public void Unlock(byte[] passphraseUtf8)
    {
        var (key, data) = VaultFile.Open(Path, passphraseUtf8);
        lock (_gate) { _key = key; Data = data; }
    }

    public void Save()
    {
        lock (_gate)
        {
            if (_key is null) throw new InvalidOperationException("Vault is locked.");
            VaultFile.Save(Path, _key, Data);
        }
    }

    public void ChangePassphrase(byte[] newPassphraseUtf8)
    {
        lock (_gate)
        {
            if (_key is null) throw new InvalidOperationException("Vault is locked.");
            _key = VaultFile.ChangePassphrase(Path, _key, newPassphraseUtf8, Data);
        }
    }

    /// <summary>
    /// Cancels any sync in flight and waits for it to stop before wiping, so a half-finished merge can never
    /// upload zeroed secrets. Then zeroes the key and every secret.
    /// </summary>
    public void Lock()
    {
        _lifetime.Cancel();
        var inflight = _inflightSync;
        if (inflight is not null)
        {
            try { inflight.Wait(TimeSpan.FromSeconds(5)); }
            catch (AggregateException) { /* cancelled or failed; either way it has stopped */ }
        }
        lock (_gate)
        {
            _key?.Dispose();
            _key = null;
            Data.WipeSecrets();
            Data = new VaultData();
            _lifetime = new CancellationTokenSource();
        }
        GC.Collect();
    }

    /// <summary>Pull/merge/push if connected. Saves when the merge changed local entries. Never throws; reports via status.</summary>
    public Task<SyncResult?> TrySyncAsync(CancellationToken ct = default)
    {
        if (!IsSyncConnected || !IsUnlocked) return Task.FromResult<SyncResult?>(null);
        var task = RunSyncAsync(ct, _lifetime.Token);
        _inflightSync = task;
        return task;
    }

    private async Task<SyncResult?> RunSyncAsync(CancellationToken callerCt, CancellationToken lifetimeCt)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(callerCt, lifetimeCt);
        var ct = linked.Token;
        var data = Data;
        SyncStatusChanged?.Invoke("Syncing…");
        try
        {
            // Run entirely off the UI thread so Lock() can wait for us without deadlocking.
            var result = await Task.Run(() => SyncEngine.SyncAsync(data, ct), ct).ConfigureAwait(false);
            if (result.Outcome == SyncOutcome.RemoteEmpty)
            {
                SyncStatusChanged?.Invoke("Server has no vault for this key yet");
                return result;
            }
            ct.ThrowIfCancellationRequested();
            lock (_gate)
            {
                // Only persist if the vault we synced is still the live one (not locked meanwhile).
                if (_key is null || !ReferenceEquals(data, Data)) return null;
                VaultFile.Save(Path, _key, Data);
            }
            SyncStatusChanged?.Invoke(result.Outcome switch
            {
                SyncOutcome.UpToDate => $"Synced · up to date (v{result.RemoteVersion})",
                SyncOutcome.Pulled => $"Synced · {result.EntriesChangedLocally} pulled (v{result.RemoteVersion})",
                SyncOutcome.Pushed => $"Synced · pushed (v{result.RemoteVersion})",
                SyncOutcome.PulledAndPushed => $"Synced · {result.EntriesChangedLocally} pulled, pushed (v{result.RemoteVersion})",
                _ => "Synced",
            });
            return result;
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch (SyncException ex)
        {
            SyncStatusChanged?.Invoke("Sync failed: " + ex.Message);
            return null;
        }
        catch (Exception ex)
        {
            SyncStatusChanged?.Invoke("Sync failed: " + ex.GetType().Name);
            return null;
        }
        finally
        {
            _inflightSync = null;
        }
    }
}
