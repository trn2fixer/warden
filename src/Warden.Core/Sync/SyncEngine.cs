using System.Security.Cryptography;
using System.Text.Json;

namespace Warden.Core.Sync;

public enum SyncOutcome { NotConnected, UpToDate, Pulled, Pushed, PulledAndPushed, CreatedRemote, RemoteEmpty }

public sealed record SyncResult(SyncOutcome Outcome, int EntriesChangedLocally, long RemoteVersion)
{
    public bool LocalChanged => EntriesChangedLocally > 0;
}

/// <summary>
/// Pull, merge, push. The server holds one encrypted blob per account plus a version counter;
/// writes are conditional on the version so two devices cannot overwrite each other blindly.
/// </summary>
public static class SyncEngine
{
    private const int MaxRetries = 3;

    /// <summary>
    /// Synchronises <paramref name="data"/> in place. Returns RemoteEmpty (and changes nothing) when the server
    /// has no vault for this account yet; call <see cref="CreateRemoteAsync"/> to upload the first copy.
    /// </summary>
    public static async Task<SyncResult> SyncAsync(VaultData data, CancellationToken ct = default)
    {
        if (data.Sync is null || data.Sync.AccountKey.Length == 0) return new SyncResult(SyncOutcome.NotConnected, 0, 0);

        using var key = AccountKey.FromRaw(data.Sync.AccountKey);
        var client = new SyncClient(data.Sync.ServerUrl, key);

        var remote = await client.GetAsync(ct);
        if (remote is null) return new SyncResult(SyncOutcome.RemoteEmpty, 0, 0);

        int localChanges = 0;
        bool pushed = false;
        for (int attempt = 0; ; attempt++)
        {
            if (remote.Version < data.Sync.LastVersion)
                throw new SyncException($"The server returned version {remote.Version} but this device has already seen {data.Sync.LastVersion}. Refusing to roll back.");

            var remoteEntries = Decrypt(remote.Blob, key, remote.Version);
            var merged = SyncMerge.Merge(data.Entries, remoteEntries);
            localChanges += SyncMerge.CountDifferences(data.Entries, merged);
            bool needPush = SyncMerge.CountDifferences(remoteEntries, merged) > 0;

            ApplyMerged(data, merged);
            data.Sync.LastVersion = remote.Version;

            if (!needPush) break;

            var blob = Encrypt(merged, key, remote.Version + 1);
            var (newVersion, conflict) = await client.PutAsync(remote.Version, blob, ct);
            if (newVersion is { } v)
            {
                data.Sync.LastVersion = v;
                pushed = true;
                break;
            }
            if (attempt >= MaxRetries) throw new SyncException("Another device kept changing the vault. Try again in a moment.");
            remote = conflict!;
        }

        data.Sync.LastSyncAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var outcome = (localChanges > 0, pushed) switch
        {
            (true, true) => SyncOutcome.PulledAndPushed,
            (true, false) => SyncOutcome.Pulled,
            (false, true) => SyncOutcome.Pushed,
            _ => SyncOutcome.UpToDate,
        };
        return new SyncResult(outcome, localChanges, data.Sync.LastVersion);
    }

    /// <summary>Uploads the local entries as version 1 of a brand-new remote vault.</summary>
    public static async Task<SyncResult> CreateRemoteAsync(VaultData data, CancellationToken ct = default)
    {
        if (data.Sync is null) throw new SyncException("Sync is not configured.");
        using var key = AccountKey.FromRaw(data.Sync.AccountKey);
        var client = new SyncClient(data.Sync.ServerUrl, key);
        var version = await client.CreateAsync(Encrypt(data.Entries, key, 1), ct);
        data.Sync.LastVersion = version;
        data.Sync.LastSyncAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        return new SyncResult(SyncOutcome.CreatedRemote, 0, version);
    }

    public static async Task DeleteRemoteAsync(VaultData data, CancellationToken ct = default)
    {
        if (data.Sync is null) return;
        using var key = AccountKey.FromRaw(data.Sync.AccountKey);
        await new SyncClient(data.Sync.ServerUrl, key).DeleteAsync(ct);
    }

    /// <summary>Probe: does the server already hold a vault for this key, and can we decrypt it?</summary>
    public static async Task<(bool Exists, int EntryCount)> ProbeAsync(string serverUrl, AccountKey key, CancellationToken ct = default)
    {
        var remote = await new SyncClient(serverUrl, key).GetAsync(ct);
        if (remote is null) return (false, 0);
        var entries = Decrypt(remote.Blob, key, remote.Version);
        return (true, entries.Count(e => !e.Deleted));
    }

    private static void ApplyMerged(VaultData data, List<OtpEntry> merged)
    {
        // Local entry objects that lost the merge are no longer referenced; wipe their secrets.
        var kept = new HashSet<OtpEntry>(merged, ReferenceEqualityComparer.Instance);
        foreach (var old in data.Entries)
            if (!kept.Contains(old)) old.Wipe();
        data.Entries = merged;
    }

    private static byte[] AssociatedData(AccountKey key, long version) => VaultCrypto.Utf8($"warden/v1/sync|{key.AccountId}|{version}");

    private static byte[] Encrypt(List<OtpEntry> entries, AccountKey key, long version)
    {
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(new SyncPayload { Entries = entries }, VaultData.JsonOptions);
        try { return VaultCrypto.SealRaw(plaintext, key.VaultKey, AssociatedData(key, version)); }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    private static List<OtpEntry> Decrypt(byte[] blob, AccountKey key, long version)
    {
        byte[] plaintext;
        try { plaintext = VaultCrypto.OpenRaw(blob, key.VaultKey, AssociatedData(key, version)); }
        catch (VaultDecryptException)
        {
            throw new SyncException("The vault on the server could not be decrypted with this account key. Either the key is wrong or the server data was tampered with.");
        }
        try
        {
            return JsonSerializer.Deserialize<SyncPayload>(plaintext, VaultData.JsonOptions)?.Entries ?? new List<OtpEntry>();
        }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    private sealed class SyncPayload
    {
        public List<OtpEntry> Entries { get; set; } = new();
    }
}

/// <summary>Per-entry last-write-wins with tombstones.</summary>
public static class SyncMerge
{
    public static List<OtpEntry> Merge(IEnumerable<OtpEntry> local, IEnumerable<OtpEntry> remote)
    {
        var result = new Dictionary<Guid, OtpEntry>();
        foreach (var e in local) result[e.Id] = e;
        foreach (var r in remote)
        {
            if (!result.TryGetValue(r.Id, out var l))
            {
                result[r.Id] = r;
                continue;
            }
            // Newer UpdatedAt wins. On an exact tie, a deletion wins (safer than resurrecting).
            if (r.UpdatedAt > l.UpdatedAt || (r.UpdatedAt == l.UpdatedAt && r.Deleted && !l.Deleted))
                result[r.Id] = r;
        }
        return result.Values.OrderBy(e => e.CreatedAt).ThenBy(e => e.Id).ToList();
    }

    /// <summary>Number of entries in <paramref name="after"/> that are new or differ from <paramref name="before"/>.</summary>
    public static int CountDifferences(IEnumerable<OtpEntry> before, IEnumerable<OtpEntry> after)
    {
        var byId = before.ToDictionary(e => e.Id, Fingerprint);
        int diff = 0;
        foreach (var a in after)
            if (!byId.TryGetValue(a.Id, out var fp) || fp != Fingerprint(a)) diff++;
        return diff;
    }

    private static string Fingerprint(OtpEntry e)
        => $"{e.UpdatedAt}|{e.Deleted}|{e.Counter}|{e.Issuer}|{e.Label}|{e.Type}|{e.Algorithm}|{e.Digits}|{e.Period}|{e.Pinned}|{Convert.ToBase64String(e.Secret)}";
}
