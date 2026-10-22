using Warden.Core;
using Warden.Core.Sync;

namespace Warden.App.Services;

/// <summary>The one unlocked vault for this process. Lock() wipes keys and secrets from memory.</summary>
public sealed class VaultSession
{
    private readonly object _gate = new();
    private VaultKey? _key;

    public string Path { get; }
    public VaultData Data { get; private set; } = new();
    public bool IsUnlocked => _key is not null;
    public bool IsSyncConnected => Data.Sync is { AccountKey.Length: > 0 } && !string.IsNullOrWhiteSpace(Data.Sync.ServerUrl);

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

    public void Lock()
    {
        lock (_gate)
        {
            _key?.Dispose();
            _key = null;
            Data.WipeSecrets();
            Data = new VaultData();
        }
        GC.Collect();
    }

    /// <summary>Pull/merge/push if connected. Saves when the merge changed local entries. Never throws; reports via status.</summary>
    public async Task<SyncResult?> TrySyncAsync(CancellationToken ct = default)
    {
        if (!IsSyncConnected) return null;
        SyncStatusChanged?.Invoke("Syncing…");
        try
        {
            var result = await SyncEngine.SyncAsync(Data, ct);
            if (result.Outcome == SyncOutcome.RemoteEmpty)
            {
                SyncStatusChanged?.Invoke("Server has no vault for this key yet");
                return result;
            }
            Save(); // persists LastVersion/LastSyncAt and any pulled entries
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
        catch (SyncException ex)
        {
            SyncStatusChanged?.Invoke("Sync failed: " + ex.Message);
            return null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            SyncStatusChanged?.Invoke("Sync failed: " + ex.GetType().Name);
            return null;
        }
    }
}
