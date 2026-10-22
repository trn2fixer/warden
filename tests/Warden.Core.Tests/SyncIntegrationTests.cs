using Warden.Core;
using Warden.Core.Sync;
using Xunit;

namespace Warden.Core.Tests;

/// <summary>
/// End-to-end against a running sync server. Skipped unless WARDEN_SYNC_URL is set, e.g.
///   cd server; npm run dev          (starts http://localhost:8787)
///   $env:WARDEN_SYNC_URL="http://localhost:8787"; dotnet test
/// </summary>
public class SyncIntegrationTests
{
    private static readonly string? ServerUrl = Environment.GetEnvironmentVariable("WARDEN_SYNC_URL");

    private static OtpEntry Entry(string issuer) => new()
    {
        Issuer = issuer, Label = "me", Secret = Base32.Decode("JBSWY3DPEHPK3PXP"),
    };

    private static VaultData Connected(AccountKey key) => new()
    {
        Sync = new SyncSettings { AccountKey = (byte[])key.Raw.Clone(), ServerUrl = ServerUrl! },
    };

    [SkippableFact]
    public async Task Two_Devices_Create_Pull_Merge_Push_Delete()
    {
        Skip.If(ServerUrl is null, "WARDEN_SYNC_URL not set");

        using var key = AccountKey.Generate();

        // Device A: nothing on the server yet.
        var a = Connected(key);
        a.Entries.Add(Entry("GitHub"));
        var first = await SyncEngine.SyncAsync(a);
        Assert.Equal(SyncOutcome.RemoteEmpty, first.Outcome);

        var created = await SyncEngine.CreateRemoteAsync(a);
        Assert.Equal(SyncOutcome.CreatedRemote, created.Outcome);
        Assert.Equal(1, created.RemoteVersion);

        // Device B joins with the same key and gets GitHub.
        var b = Connected(key);
        var pulled = await SyncEngine.SyncAsync(b);
        Assert.Equal(SyncOutcome.Pulled, pulled.Outcome);
        Assert.Single(b.LiveEntries);
        Assert.Equal("GitHub", b.Entries[0].Issuer);
        Assert.Equal(a.Entries[0].Secret, b.Entries[0].Secret);

        // Both edit offline: A adds AWS, B deletes GitHub.
        a.Entries.Add(Entry("AWS"));
        var pushA = await SyncEngine.SyncAsync(a);
        Assert.Equal(SyncOutcome.Pushed, pushA.Outcome);
        Assert.Equal(2, pushA.RemoteVersion);

        b.Entries[0].Deleted = true;
        b.Entries[0].Touch();
        var syncB = await SyncEngine.SyncAsync(b);   // pulls AWS (v2), merges the delete, pushes v3
        Assert.Equal(SyncOutcome.PulledAndPushed, syncB.Outcome);
        Assert.Equal(3, syncB.RemoteVersion);
        Assert.Single(b.LiveEntries);
        Assert.Equal("AWS", b.LiveEntries.Single().Issuer);

        // A real race: a PUT against a stale base version must come back as a 409 carrying the current blob.
        var raceClient = new SyncClient(ServerUrl!, key);
        var (none, conflict) = await raceClient.PutAsync(baseVersion: 1, blob: new byte[64]);
        Assert.Null(none);
        Assert.NotNull(conflict);
        Assert.Equal(3, conflict!.Version);

        // A pulls B's deletion.
        var syncA = await SyncEngine.SyncAsync(a);
        Assert.Equal(SyncOutcome.Pulled, syncA.Outcome);
        Assert.Single(a.LiveEntries);
        Assert.Equal("AWS", a.LiveEntries.Single().Issuer);
        Assert.Equal(3, a.Sync!.LastVersion);

        var idle = await SyncEngine.SyncAsync(a);
        Assert.Equal(SyncOutcome.UpToDate, idle.Outcome);

        // Wrong key cannot read or write it.
        using var wrongKey = AccountKey.Generate();
        var (exists, _) = await SyncEngine.ProbeAsync(ServerUrl!, wrongKey);
        Assert.False(exists);

        // Tamper: a client that knows the account id but not the key is rejected by the signature check.
        var impostor = new SyncClient(ServerUrl!, wrongKey);
        Assert.Null(await impostor.GetAsync());

        await SyncEngine.DeleteRemoteAsync(a);
        var (afterDelete, _) = await SyncEngine.ProbeAsync(ServerUrl!, key);
        Assert.False(afterDelete);
    }

    [SkippableFact]
    public async Task Server_Rejects_Bad_Signatures_And_Squatting()
    {
        Skip.If(ServerUrl is null, "WARDEN_SYNC_URL not set");

        using var key = AccountKey.Generate();
        var data = Connected(key);
        data.Entries.Add(Entry("X"));
        await SyncEngine.CreateRemoteAsync(data);

        // Second create with the same key -> 409.
        var ex = await Assert.ThrowsAsync<SyncException>(() => SyncEngine.CreateRemoteAsync(Connected(key)));
        Assert.Equal(System.Net.HttpStatusCode.Conflict, ex.Status);

        // Raw request with a garbage signature against the real account id -> 401.
        using var http = new HttpClient();
        using var req = new HttpRequestMessage(HttpMethod.Get, new Uri(new Uri(ServerUrl!), $"/v1/vault/{key.AccountId}"));
        req.Headers.TryAddWithoutValidation("Authorization", "Warden ts=" + DateTimeOffset.UtcNow.ToUnixTimeSeconds() + ",sig=" + Convert.ToBase64String(new byte[64]));
        using var resp = await http.SendAsync(req);
        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, resp.StatusCode);

        // Stale timestamp -> 401 even with a valid key (replay window).
        using var req2 = new HttpRequestMessage(HttpMethod.Get, new Uri(new Uri(ServerUrl!), $"/v1/vault/{key.AccountId}"));
        var staleTs = DateTimeOffset.UtcNow.AddHours(-1).ToUnixTimeSeconds();
        var canonical = System.Text.Encoding.UTF8.GetBytes($"GET\n/v1/vault/{key.AccountId}\n{staleTs}\n{Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Array.Empty<byte>())).ToLowerInvariant()}");
        req2.Headers.TryAddWithoutValidation("Authorization", $"Warden ts={staleTs},sig={Convert.ToBase64String(key.Sign(canonical))}");
        using var resp2 = await http.SendAsync(req2);
        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, resp2.StatusCode);

        await SyncEngine.DeleteRemoteAsync(data);
    }
}
