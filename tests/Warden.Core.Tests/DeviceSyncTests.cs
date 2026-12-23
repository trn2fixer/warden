using Warden.Core;
using Warden.Core.Sync;
using Xunit;

namespace Warden.Core.Tests;

public class DeviceIdentityTests
{
    [Fact]
    public void Seal_Unseal_RoundTrip_And_Wrong_Device_Fails()
    {
        using var a = DeviceIdentity.Generate("A");
        using var b = DeviceIdentity.Generate("B");
        var secret = new byte[] { 1, 2, 3, 4 };
        var sealedForA = DeviceIdentity.Seal(secret, a.BoxPublicKey);
        Assert.Equal(secret, a.Unseal(sealedForA));
        Assert.Throws<SyncException>(() => b.Unseal(sealedForA));
    }

    [Fact]
    public void Sas_Matches_On_Both_Sides_And_Differs_For_Impostor()
    {
        using var a = DeviceIdentity.Generate("A");
        using var b = DeviceIdentity.Generate("B");
        using var mallory = DeviceIdentity.Generate("M");
        Assert.Equal(a.Sas(b.BoxPublicKey), b.Sas(a.BoxPublicKey));
        Assert.Matches(@"^\d{3} \d{3}$", a.Sas(b.BoxPublicKey));
        Assert.NotEqual(a.Sas(b.BoxPublicKey), a.Sas(mallory.BoxPublicKey));
    }

    [Fact]
    public void Recovery_Identity_Is_Deterministic_From_The_Paper_Key()
    {
        var paper = HumanKey.Generate();
        using var r1 = DeviceIdentity.FromRecoveryKey(paper);
        using var r2 = DeviceIdentity.FromRecoveryKey(paper);
        Assert.Equal(r1.SignPublicKey, r2.SignPublicKey);
        Assert.Equal(r1.BoxPublicKey, r2.BoxPublicKey);
        var (signPub, boxPub) = DeviceIdentity.RecoveryPublicKeys(paper);
        Assert.Equal(r1.SignPublicKey, signPub);
        Assert.Equal(r1.BoxPublicKey, boxPub);
        using var other = DeviceIdentity.FromRecoveryKey(HumanKey.Generate());
        Assert.NotEqual(r1.SignPublicKey, other.SignPublicKey);
    }

    [Fact]
    public void Recovery_Slot_Carries_Sync_Public_Keys()
    {
        var (slot, raw) = KeySlots.NewRecovery(KeySlots.NewVmk());
        var (signPub, boxPub) = DeviceIdentity.RecoveryPublicKeys(raw);
        Assert.Equal(signPub, slot.SyncSignPub);
        Assert.Equal(boxPub, slot.SyncBoxPub);
    }
}

/// <summary>Live protocol tests against a running server (skipped without WARDEN_SYNC_URL).</summary>
[Collection("device-sync-client")]
public class DeviceSyncIntegrationTests
{
    private static readonly string? ServerUrl = Environment.GetEnvironmentVariable("WARDEN_SYNC_URL");

    private static OtpEntry Entry(string issuer) => new() { Issuer = issuer, Label = "me", Secret = Base32.Decode("JBSWY3DPEHPK3PXP") };

    [SkippableFact]
    public async Task Create_Pair_Sync_Remove_Rotate_Recover()
    {
        Skip.If(ServerUrl is null, "WARDEN_SYNC_URL not set");

        // Device A creates the account; its recovery identity comes from a paper key.
        var paper = HumanKey.Generate();
        var (recSignPub, recBoxPub) = DeviceIdentity.RecoveryPublicKeys(paper);
        var a = new VaultData();
        a.Entries.Add(Entry("GitHub"));
        var created = await DeviceSyncEngine.CreateAccountAsync(a, ServerUrl!, "Desktop-A", recSignPub, recBoxPub);
        Assert.Equal(SyncOutcome.CreatedRemote, created.Outcome);
        Assert.NotNull(a.DeviceSync);
        Assert.Equal(1, a.DeviceSync!.Epoch);

        // Device B pairs: starts a session, A looks it up, SAS must match, A approves, B accepts and pulls.
        var b = new VaultData();
        using var session = await DeviceSyncEngine.StartPairingAsync(ServerUrl!, "Laptop-B");
        Assert.Matches("^[A-Z2-7]{8}$", session.Ticket.Code);
        Assert.Null(await DeviceSyncEngine.PollPairingAsync(session));           // nothing approved yet

        var candidate = await DeviceSyncEngine.LookupPairingAsync(a, session.Ticket.Code);
        Assert.NotNull(candidate);
        Assert.Equal("Laptop-B", candidate!.Peer.Name);
        await DeviceSyncEngine.ApprovePairingAsync(a, candidate);

        var offer = await DeviceSyncEngine.PollPairingAsync(session);
        Assert.NotNull(offer);
        Assert.Equal(candidate.Sas, offer!.Sas);                                  // both screens show the same numbers
        Assert.Equal("Desktop-A", offer.ApproverName);
        var accepted = await DeviceSyncEngine.AcceptPairingAsync(b, session, offer);
        Assert.Equal(SyncOutcome.Pulled, accepted.Outcome);
        Assert.Single(b.LiveEntries);
        Assert.Equal("GitHub", b.Entries[0].Issuer);
        Assert.Equal(a.DeviceSync.VaultKey, b.DeviceSync!.VaultKey);

        // Edits flow both ways.
        b.Entries.Add(Entry("AWS"));
        Assert.Equal(SyncOutcome.Pushed, (await DeviceSyncEngine.SyncAsync(b)).Outcome);
        Assert.Equal(SyncOutcome.Pulled, (await DeviceSyncEngine.SyncAsync(a)).Outcome);
        Assert.Equal(2, a.LiveEntries.Count());

        var devices = await DeviceSyncEngine.ListDevicesAsync(a);
        Assert.Equal(2, devices.Count);

        // A removes B: the vault key rotates, B is locked out, A keeps working.
        var bId = b.DeviceSync.SignPublicKey;
        var bDeviceId = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bId)).ToLowerInvariant();
        var oldKey = (byte[])a.DeviceSync.VaultKey.Clone();
        await DeviceSyncEngine.RemoveDeviceAsync(a, bDeviceId);
        Assert.Equal(2, a.DeviceSync.Epoch);
        Assert.NotEqual(oldKey, a.DeviceSync.VaultKey);
        var ex = await Assert.ThrowsAsync<SyncException>(() => DeviceSyncEngine.SyncAsync(b));
        Assert.Contains("removed", ex.Message, StringComparison.OrdinalIgnoreCase);
        a.Entries.Add(Entry("Proton"));
        Assert.Equal(SyncOutcome.Pushed, (await DeviceSyncEngine.SyncAsync(a)).Outcome);

        // Disaster: blank PC C has only the paper key.
        var c = new VaultData();
        var recovered = await DeviceSyncEngine.RecoverAsync(c, ServerUrl!, paper, "Rebuilt-C");
        Assert.Equal(SyncOutcome.Pulled, recovered.Outcome);
        Assert.Equal(3, c.LiveEntries.Count());
        Assert.Equal(2, c.DeviceSync!.Epoch);
        Assert.Equal(a.DeviceSync.VaultKey, c.DeviceSync.VaultKey);

        // New paper key: account follows it; the old paper key no longer finds the account.
        var paper2 = HumanKey.Generate();
        var (sign2, box2) = DeviceIdentity.RecoveryPublicKeys(paper2);
        await DeviceSyncEngine.UpdateRecoveryAsync(a, sign2, box2);
        var d = new VaultData();
        Assert.Equal(SyncOutcome.Pulled, (await DeviceSyncEngine.RecoverAsync(d, ServerUrl!, paper2, "Rebuilt-D")).Outcome);
        Assert.Equal(3, d.LiveEntries.Count());

        await DeviceSyncEngine.DeleteAccountAsync(a);
        await Assert.ThrowsAsync<SyncException>(() => DeviceSyncEngine.SyncAsync(c));
    }

    [SkippableFact]
    public async Task Pins_Steam_Entries_And_Unknown_Fields_Reach_The_Other_Device()
    {
        Skip.If(ServerUrl is null, "WARDEN_SYNC_URL not set");

        var paper = HumanKey.Generate();
        var (recSignPub, recBoxPub) = DeviceIdentity.RecoveryPublicKeys(paper);
        var a = new VaultData();
        var plain = Entry("GitHub");
        a.Entries.Add(plain);
        await DeviceSyncEngine.CreateAccountAsync(a, ServerUrl!, "Desktop-A", recSignPub, recBoxPub);

        // A server behind Cloudflare sends a Date header, which doubles as a clock comparison (the local dev
        // server sends none). When it is there, both ends agree to within the usual few seconds.
        if (DeviceSyncClient.LastClockSkew is { } skew) Assert.InRange(skew.TotalSeconds, -60, 60);

        // A second device joins through the recovery key and pulls.
        var b = new VaultData();
        await DeviceSyncEngine.RecoverAsync(b, ServerUrl!, paper, "Laptop-B");
        Assert.Single(b.LiveEntries);

        // A pins an account, adds a Steam Guard account, and carries a field from some future version.
        plain.Pinned = true;
        plain.Extra = new Dictionary<string, System.Text.Json.JsonElement> { ["Notes"] = System.Text.Json.JsonDocument.Parse("\"kept\"").RootElement.Clone() };
        plain.Touch();
        a.Entries.Add(new OtpEntry { Issuer = "Steam", Label = "gamer", Secret = Base32.Decode("JBSWY3DPEHPK3PXP"), Type = OtpType.Steam, Digits = Totp.SteamDigits });
        Assert.Equal(SyncOutcome.Pushed, (await DeviceSyncEngine.SyncAsync(a)).Outcome);

        Assert.Equal(SyncOutcome.Pulled, (await DeviceSyncEngine.SyncAsync(b)).Outcome);
        var pulled = b.Entries.Single(e => e.Id == plain.Id);
        Assert.True(pulled.Pinned);
        Assert.Equal("kept", pulled.Extra!["Notes"].GetString());
        var steam = b.Entries.Single(e => e.Type == OtpType.Steam);
        Assert.Equal("2KM2P", steam.CurrentCode(1700000000));

        // Nothing left to do on either side: a second sync must not ping-pong.
        Assert.Equal(SyncOutcome.UpToDate, (await DeviceSyncEngine.SyncAsync(b)).Outcome);
        Assert.Equal(SyncOutcome.UpToDate, (await DeviceSyncEngine.SyncAsync(a)).Outcome);

        await DeviceSyncEngine.DeleteAccountAsync(a);
    }

    [SkippableFact]
    public async Task Pairing_Code_Alone_Reveals_Nothing_Useful()
    {
        Skip.If(ServerUrl is null, "WARDEN_SYNC_URL not set");
        using var session = await DeviceSyncEngine.StartPairingAsync(ServerUrl!, "Victim");

        // Polling with the wrong token is refused.
        var client = new DeviceSyncClient(ServerUrl!);
        var bad = new PairingTicket(session.Ticket.Code, new string('0', 64), 600);
        var ex = await Assert.ThrowsAsync<SyncException>(() => client.PollPairingAsync(bad));
        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, ex.Status);

        // A stranger who guesses the code cannot approve: approval requires a signature from an account device.
        var stranger = new VaultData();
        Assert.Null(stranger.DeviceSync);
        await Assert.ThrowsAsync<SyncException>(() => DeviceSyncEngine.LookupPairingAsync(stranger, session.Ticket.Code));
    }
}
