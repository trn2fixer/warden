using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Sodium;

namespace Warden.Core.Sync;

/// <summary>Settings stored (encrypted) in the vault for device-trust sync.</summary>
public sealed class DeviceSyncSettings
{
    public string AccountId { get; set; } = string.Empty;
    public string ServerUrl { get; set; } = string.Empty;
    public string DeviceName { get; set; } = string.Empty;
    public byte[] SignPrivateKey { get; set; } = Array.Empty<byte>();
    public byte[] SignPublicKey { get; set; } = Array.Empty<byte>();
    public byte[] BoxPrivateKey { get; set; } = Array.Empty<byte>();
    public byte[] BoxPublicKey { get; set; } = Array.Empty<byte>();
    /// <summary>The shared vault key for the current epoch. Rotated when a device is removed.</summary>
    public byte[] VaultKey { get; set; } = Array.Empty<byte>();
    public long Epoch { get; set; }
    public long LastVersion { get; set; }
    public long LastSyncAt { get; set; }

    public DeviceIdentity Identity() => new(DeviceName, (byte[])SignPrivateKey.Clone(), (byte[])SignPublicKey.Clone(), (byte[])BoxPrivateKey.Clone(), (byte[])BoxPublicKey.Clone());

    public static DeviceSyncSettings From(DeviceIdentity id, string accountId, string serverUrl, byte[] vaultKey, long epoch) => new()
    {
        AccountId = accountId, ServerUrl = serverUrl, DeviceName = id.Name,
        SignPrivateKey = (byte[])id.SignPrivateKey.Clone(), SignPublicKey = (byte[])id.SignPublicKey.Clone(),
        BoxPrivateKey = (byte[])id.BoxPrivateKey.Clone(), BoxPublicKey = (byte[])id.BoxPublicKey.Clone(),
        VaultKey = (byte[])vaultKey.Clone(), Epoch = epoch,
    };

    public void Wipe()
    {
        foreach (var b in new[] { SignPrivateKey, BoxPrivateKey, VaultKey }) CryptographicOperations.ZeroMemory(b);
        SignPrivateKey = BoxPrivateKey = VaultKey = Array.Empty<byte>();
    }
}

/// <summary>A pairing in progress on the new device.</summary>
public sealed class PairingSession : IDisposable
{
    public required DeviceIdentity Device { get; init; }
    public required PairingTicket Ticket { get; init; }
    public required string ServerUrl { get; init; }
    public void Dispose() => Device.Dispose();
}

/// <summary>What the new device receives once the other side approved; confirm the SAS before accepting.</summary>
public sealed class PairingOffer
{
    public required string AccountId { get; init; }
    public required long Epoch { get; init; }
    public required byte[] VaultKey { get; init; }
    public required string ApproverName { get; init; }
    public required string Sas { get; init; }
}

/// <summary>Device-trust sync: per-device keys, approve-to-pair, remove-to-rotate. Server holds ciphertext only.</summary>
public static class DeviceSyncEngine
{
    private const int MaxRetries = 3;

    // ---------------- create ----------------

    /// <summary>Creates the account on the server with this machine as the first device. The paper recovery key's public halves must be known.</summary>
    public static async Task<SyncResult> CreateAccountAsync(VaultData data, string serverUrl, string deviceName, byte[] recoverySignPub, byte[] recoveryBoxPub, CancellationToken ct = default)
    {
        var client = new DeviceSyncClient(serverUrl);
        using var device = DeviceIdentity.Generate(deviceName);
        var vaultKey = RandomNumberGenerator.GetBytes(32);
        try
        {
            var accountId = Convert.ToHexString(SHA256.HashData(recoverySignPub)).ToLowerInvariant();
            var wrapped = new Dictionary<string, byte[]>
            {
                [device.DeviceId] = DeviceIdentity.Seal(vaultKey, device.BoxPublicKey),
                ["recovery"] = DeviceIdentity.Seal(vaultKey, recoveryBoxPub),
            };
            var blob = Encrypt(data.Entries, vaultKey, accountId, epoch: 1, version: 1);
            await client.CreateAccountAsync(accountId, device, recoverySignPub, recoveryBoxPub, wrapped, blob, ct);
            data.DeviceSync = DeviceSyncSettings.From(device, accountId, serverUrl, vaultKey, epoch: 1);
            data.DeviceSync.LastVersion = 1;
            data.DeviceSync.LastSyncAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            return new SyncResult(SyncOutcome.CreatedRemote, 0, 1);
        }
        finally { CryptographicOperations.ZeroMemory(vaultKey); }
    }

    // ---------------- sync ----------------

    public static async Task<SyncResult> SyncAsync(VaultData data, CancellationToken ct = default)
    {
        var s = data.DeviceSync;
        if (s is null || s.VaultKey.Length == 0) return new SyncResult(SyncOutcome.NotConnected, 0, 0);
        var client = new DeviceSyncClient(s.ServerUrl);
        using var device = s.Identity();

        var remote = await client.GetAccountAsync(s.AccountId, device, device.DeviceId, ct)
                     ?? throw new SyncException("The account no longer exists on the server.");
        AdoptEpoch(s, device, remote);

        int localChanges = 0;
        bool pushed = false;
        long version = remote.Version;
        byte[] blob = remote.Blob;
        for (int attempt = 0; ; attempt++)
        {
            if (version < s.LastVersion)
                throw new SyncException($"The server returned version {version} but this device has already seen {s.LastVersion}. Refusing to roll back.");

            var remoteEntries = Decrypt(blob, s.VaultKey, s.AccountId, s.Epoch, version);
            var merged = SyncMerge.Merge(data.Entries, remoteEntries);
            localChanges += SyncMerge.CountDifferences(data.Entries, merged);
            bool needPush = SyncMerge.CountDifferences(remoteEntries, merged) > 0;
            ApplyMerged(data, merged);
            s.LastVersion = version;
            if (!needPush) break;

            var (newVersion, conflict) = await client.PutBlobAsync(s.AccountId, device, version, Encrypt(merged, s.VaultKey, s.AccountId, s.Epoch, version + 1), ct);
            if (newVersion is { } v) { s.LastVersion = v; pushed = true; break; }
            if (attempt >= MaxRetries) throw new SyncException("Another device kept changing the vault. Try again in a moment.");
            // A conflict may also mean a rotation happened; refresh the whole account state.
            var again = await client.GetAccountAsync(s.AccountId, device, device.DeviceId, ct) ?? throw new SyncException("The account no longer exists on the server.");
            AdoptEpoch(s, device, again);
            version = again.Version;
            blob = again.Blob;
            _ = conflict;
        }

        s.LastSyncAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var outcome = (localChanges > 0, pushed) switch
        {
            (true, true) => SyncOutcome.PulledAndPushed,
            (true, false) => SyncOutcome.Pulled,
            (false, true) => SyncOutcome.Pushed,
            _ => SyncOutcome.UpToDate,
        };
        return new SyncResult(outcome, localChanges, s.LastVersion);
    }

    /// <summary>If the server moved to a newer epoch, unseal the new vault key for this device (or learn we were removed).</summary>
    private static void AdoptEpoch(DeviceSyncSettings s, DeviceIdentity device, AccountState remote)
    {
        if (remote.Epoch < s.Epoch) throw new SyncException($"The server reports epoch {remote.Epoch} but this device is at {s.Epoch}. Refusing to roll back.");
        if (remote.Epoch == s.Epoch) return;
        if (remote.WrappedForMe is null) throw new SyncException("This device was removed from the sync account. Pair it again from another device to rejoin.");
        var newKey = device.Unseal(remote.WrappedForMe);
        CryptographicOperations.ZeroMemory(s.VaultKey);
        s.VaultKey = newKey;
        s.Epoch = remote.Epoch;
    }

    public static async Task<List<DeviceInfo>> ListDevicesAsync(VaultData data, CancellationToken ct = default)
    {
        var s = data.DeviceSync ?? throw new SyncException("Sync is not configured.");
        using var device = s.Identity();
        var remote = await new DeviceSyncClient(s.ServerUrl).GetAccountAsync(s.AccountId, device, device.DeviceId, ct)
                     ?? throw new SyncException("The account no longer exists on the server.");
        AdoptEpoch(s, device, remote);
        return remote.Devices;
    }

    // ---------------- pairing: new device side ----------------

    public static async Task<PairingSession> StartPairingAsync(string serverUrl, string deviceName, CancellationToken ct = default)
    {
        var client = new DeviceSyncClient(serverUrl);
        var device = DeviceIdentity.Generate(deviceName);
        try
        {
            var ticket = await client.StartPairingAsync(device, ct);
            return new PairingSession { Device = device, Ticket = ticket, ServerUrl = serverUrl };
        }
        catch { device.Dispose(); throw; }
    }

    /// <summary>Polls once. Returns null while waiting; the offer (with SAS) once the other device approved.</summary>
    public static async Task<PairingOffer?> PollPairingAsync(PairingSession session, CancellationToken ct = default)
    {
        var delivery = await new DeviceSyncClient(session.ServerUrl).PollPairingAsync(session.Ticket, ct);
        if (delivery is null) return null;
        if (delivery.DeviceId != session.Device.DeviceId) throw new SyncException("The pairing reply was meant for a different device.");

        // bundle = approverBoxPub(32) || nonce(24) || crypto_box(json)
        if (delivery.Bundle.Length < 32 + 24 + 16) throw new SyncException("Malformed pairing bundle.");
        var approverBoxPub = delivery.Bundle[..32];
        var nonce = delivery.Bundle[32..56];
        byte[] plain;
        try { plain = PublicKeyBox.Open(delivery.Bundle[56..], nonce, session.Device.BoxPrivateKey, approverBoxPub); }
        catch (CryptographicException) { throw new SyncException("The pairing bundle could not be decrypted. Start the pairing again."); }
        try
        {
            var dto = JsonSerializer.Deserialize<BundleDto>(plain) ?? throw new SyncException("Empty pairing bundle.");
            if (dto.accountId != delivery.AccountId) throw new SyncException("Pairing bundle does not match the account.");
            return new PairingOffer
            {
                AccountId = dto.accountId,
                Epoch = dto.epoch,
                VaultKey = Convert.FromBase64String(dto.vaultKey),
                ApproverName = dto.approverName,
                Sas = session.Device.Sas(approverBoxPub),
            };
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    /// <summary>The user compared the SAS on both screens: adopt the account and pull everything.</summary>
    public static async Task<SyncResult> AcceptPairingAsync(VaultData data, PairingSession session, PairingOffer offer, CancellationToken ct = default)
    {
        data.DeviceSync = DeviceSyncSettings.From(session.Device, offer.AccountId, session.ServerUrl, offer.VaultKey, offer.Epoch);
        CryptographicOperations.ZeroMemory(offer.VaultKey);
        try { return await SyncAsync(data, ct); }
        catch
        {
            data.DeviceSync.Wipe();
            data.DeviceSync = null;
            throw;
        }
    }

    // ---------------- pairing: approving device side ----------------

    public sealed record PairingCandidate(PairingPeer Peer, string Sas, string Code);

    public static async Task<PairingCandidate?> LookupPairingAsync(VaultData data, string code, CancellationToken ct = default)
    {
        var s = data.DeviceSync ?? throw new SyncException("Sync is not configured.");
        code = code.Trim().ToUpperInvariant().Replace("-", string.Empty);
        using var device = s.Identity();
        var peer = await new DeviceSyncClient(s.ServerUrl).PeekPairingAsync(s.AccountId, device, code, ct);
        return peer is null ? null : new PairingCandidate(peer, device.Sas(peer.BoxPub), code);
    }

    public static async Task ApprovePairingAsync(VaultData data, PairingCandidate candidate, CancellationToken ct = default)
    {
        var s = data.DeviceSync ?? throw new SyncException("Sync is not configured.");
        using var device = s.Identity();
        var client = new DeviceSyncClient(s.ServerUrl);

        // Make sure we hold the current epoch's key before handing it out.
        var remote = await client.GetAccountAsync(s.AccountId, device, device.DeviceId, ct) ?? throw new SyncException("The account no longer exists on the server.");
        AdoptEpoch(s, device, remote);

        var json = JsonSerializer.SerializeToUtf8Bytes(new BundleDto(s.AccountId, s.Epoch, Convert.ToBase64String(s.VaultKey), s.DeviceName));
        try
        {
            var nonce = PublicKeyBox.GenerateNonce();
            var box = PublicKeyBox.Create(json, nonce, device.BoxPrivateKey, candidate.Peer.BoxPub);
            var bundle = new byte[32 + 24 + box.Length];
            device.BoxPublicKey.CopyTo(bundle, 0);
            nonce.CopyTo(bundle, 32);
            box.CopyTo(bundle, 56);
            var wrapped = DeviceIdentity.Seal(s.VaultKey, candidate.Peer.BoxPub);
            await client.AddDeviceAsync(s.AccountId, device, device.DeviceId, candidate.Peer, wrapped, candidate.Code, bundle, ct);
        }
        finally { CryptographicOperations.ZeroMemory(json); }
    }

    // ---------------- remove device (key rotation) ----------------

    public static async Task RemoveDeviceAsync(VaultData data, string removeDeviceId, CancellationToken ct = default)
    {
        var s = data.DeviceSync ?? throw new SyncException("Sync is not configured.");
        if (removeDeviceId == s.AccountId) throw new SyncException("Bad device id.");
        using var device = s.Identity();
        if (removeDeviceId == device.DeviceId) throw new SyncException("Use another device to remove this one, or disconnect instead.");
        var client = new DeviceSyncClient(s.ServerUrl);

        // Pull first so the rotated blob contains everything.
        await SyncAsync(data, ct);
        var remote = await client.GetAccountAsync(s.AccountId, device, device.DeviceId, ct) ?? throw new SyncException("The account no longer exists on the server.");
        AdoptEpoch(s, device, remote);
        if (!remote.Devices.Any(d => d.Id == removeDeviceId)) throw new SyncException("That device is not part of the account any more.");

        var newKey = RandomNumberGenerator.GetBytes(32);
        try
        {
            long newEpoch = remote.Epoch + 1;
            long newVersion = remote.Version + 1;
            var wrapped = new Dictionary<string, byte[]> { ["recovery"] = DeviceIdentity.Seal(newKey, remote.RecoveryBoxPub) };
            foreach (var d in remote.Devices.Where(d => d.Id != removeDeviceId))
                wrapped[d.Id] = DeviceIdentity.Seal(newKey, Convert.FromBase64String(d.BoxPub));
            var blob = Encrypt(data.Entries, newKey, s.AccountId, newEpoch, newVersion);
            var (epoch, version) = await client.RotateAsync(s.AccountId, device, removeDeviceId, newEpoch, wrapped, blob, remote.Version, ct);

            CryptographicOperations.ZeroMemory(s.VaultKey);
            s.VaultKey = (byte[])newKey.Clone();
            s.Epoch = epoch;
            s.LastVersion = version;
            s.LastSyncAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        }
        finally { CryptographicOperations.ZeroMemory(newKey); }
    }

    // ---------------- recovery key changes / disaster recovery ----------------

    /// <summary>After the user generated a new paper recovery key: point the account's recovery identity at it.</summary>
    public static async Task UpdateRecoveryAsync(VaultData data, byte[] recoverySignPub, byte[] recoveryBoxPub, CancellationToken ct = default)
    {
        var s = data.DeviceSync ?? throw new SyncException("Sync is not configured.");
        using var device = s.Identity();
        var client = new DeviceSyncClient(s.ServerUrl);
        var remote = await client.GetAccountAsync(s.AccountId, device, device.DeviceId, ct) ?? throw new SyncException("The account no longer exists on the server.");
        AdoptEpoch(s, device, remote);
        await client.UpdateRecoveryAsync(s.AccountId, device, recoverySignPub, recoveryBoxPub, DeviceIdentity.Seal(s.VaultKey, recoveryBoxPub), ct);
    }

    /// <summary>Blank PC + paper key: find the account, open the vault key, register this device, pull everything.</summary>
    public static async Task<SyncResult> RecoverAsync(VaultData data, string serverUrl, byte[] recoveryKey, string deviceName, CancellationToken ct = default)
    {
        var client = new DeviceSyncClient(serverUrl);
        using var recovery = DeviceIdentity.FromRecoveryKey(recoveryKey);
        var accountId = await client.LookupAccountByRecoveryAsync(recovery, ct)
                        ?? throw new SyncException("No sync account is registered for this recovery key on that server.");
        var remote = await client.GetAccountAsync(accountId, recovery, "recovery", ct) ?? throw new SyncException("The account no longer exists on the server.");
        if (remote.WrappedForMe is null) throw new SyncException("The server has no recovery copy of the vault key.");
        var vaultKey = recovery.Unseal(remote.WrappedForMe);
        try
        {
            using var device = DeviceIdentity.Generate(deviceName);
            var peer = new PairingPeer(device.SignPublicKey, device.BoxPublicKey, deviceName);
            await client.AddDeviceAsync(accountId, recovery, "recovery", peer, DeviceIdentity.Seal(vaultKey, device.BoxPublicKey), ct: ct);
            data.DeviceSync = DeviceSyncSettings.From(device, accountId, serverUrl, vaultKey, remote.Epoch);
        }
        finally { CryptographicOperations.ZeroMemory(vaultKey); }
        return await SyncAsync(data, ct);
    }

    public static async Task DeleteAccountAsync(VaultData data, CancellationToken ct = default)
    {
        var s = data.DeviceSync;
        if (s is null) return;
        using var device = s.Identity();
        await new DeviceSyncClient(s.ServerUrl).DeleteAccountAsync(s.AccountId, device, device.DeviceId, ct);
    }

    // ---------------- blob crypto ----------------

    private static byte[] AssociatedData(string accountId, long epoch, long version) => Encoding.UTF8.GetBytes($"warden/v2/blob|{accountId}|{epoch}|{version}");

    private static byte[] Encrypt(List<OtpEntry> entries, byte[] key, string accountId, long epoch, long version)
    {
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(new SyncPayload { Entries = entries }, VaultData.JsonOptions);
        try { return VaultCrypto.SealRaw(plaintext, key, AssociatedData(accountId, epoch, version)); }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    private static List<OtpEntry> Decrypt(byte[] blob, byte[] key, string accountId, long epoch, long version)
    {
        byte[] plaintext;
        try { plaintext = VaultCrypto.OpenRaw(blob, key, AssociatedData(accountId, epoch, version)); }
        catch (VaultDecryptException)
        {
            throw new SyncException("The vault on the server could not be decrypted with this device's key. The account may have rotated; sync again, or re-pair this device.");
        }
        try { return JsonSerializer.Deserialize<SyncPayload>(plaintext, VaultData.JsonOptions)?.Entries ?? new List<OtpEntry>(); }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    private static void ApplyMerged(VaultData data, List<OtpEntry> merged)
    {
        var kept = new HashSet<OtpEntry>(merged, ReferenceEqualityComparer.Instance);
        foreach (var old in data.Entries) if (!kept.Contains(old)) old.Wipe();
        data.Entries = merged;
    }

    private sealed class SyncPayload { public List<OtpEntry> Entries { get; set; } = new(); }
    private sealed record BundleDto(string accountId, long epoch, string vaultKey, string approverName);
}
