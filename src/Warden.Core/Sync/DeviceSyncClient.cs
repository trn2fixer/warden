using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Warden.Core.Sync;

public sealed record DeviceInfo(string Id, string Name, string BoxPub, long AddedAt);

public sealed record AccountState(long Epoch, long Version, byte[] Blob, List<DeviceInfo> Devices, byte[]? WrappedForMe, byte[] RecoveryBoxPub);

public sealed record PairingTicket(string Code, string PollToken, int ExpiresInSeconds);

public sealed record PairingPeer(byte[] SignPub, byte[] BoxPub, string Name);

public sealed record PairingDelivery(string AccountId, byte[] Bundle, string DeviceId);

/// <summary>HTTP client for the v2 (device-trust) protocol. Requests are signed by a device or the recovery identity.</summary>
public sealed class DeviceSyncClient
{
    public const int MaxBlobBytes = 1024 * 1024;
    private static readonly HttpClient Http = CreateHttp();
    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };
    private readonly Uri _base;

    public DeviceSyncClient(string serverUrl)
    {
        if (!Uri.TryCreate(serverUrl.Trim(), UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttps && !(uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)))
            throw new SyncException("Server URL must be https:// (http:// is only allowed for localhost).");
        _base = new Uri(uri.GetLeftPart(UriPartial.Authority));
    }

    private static HttpClient CreateHttp()
    {
        var handler = new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = true, PooledConnectionLifetime = TimeSpan.FromMinutes(5) };
        var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("Warden/1.0");
        return client;
    }

    // ---------------- account ----------------

    public async Task CreateAccountAsync(string accountId, DeviceIdentity device, byte[] recoverySignPub, byte[] recoveryBoxPub,
        IReadOnlyDictionary<string, byte[]> wrapped, byte[] blob, CancellationToken ct = default)
    {
        CheckBlob(blob);
        var body = Serialize(new
        {
            accountId,
            recovery = new { signPub = B64(recoverySignPub), boxPub = B64(recoveryBoxPub) },
            device = new { signPub = B64(device.SignPublicKey), boxPub = B64(device.BoxPublicKey), name = device.Name },
            wrapped = wrapped.ToDictionary(kv => kv.Key, kv => B64(kv.Value)),
            blob = B64(blob),
        });
        using var response = await SendAsync(HttpMethod.Post, "/v2/accounts", body, device, device.DeviceId, ct);
        if (response.StatusCode == HttpStatusCode.Conflict) throw new SyncException("An account with this id already exists on the server.", response.StatusCode);
        await EnsureSuccess(response);
    }

    public async Task<AccountState?> GetAccountAsync(string accountId, DeviceIdentity signer, string kid, CancellationToken ct = default)
    {
        using var response = await SendAsync(HttpMethod.Get, $"/v2/accounts/{accountId}", null, signer, kid, ct);
        if (response.StatusCode == HttpStatusCode.NotFound) return null;
        await EnsureSuccess(response);
        var dto = await Read<AccountDto>(response, ct);
        var blob = Convert.FromBase64String(dto.Blob ?? throw new SyncException("Server returned no blob."));
        CheckBlob(blob);
        return new AccountState(dto.Epoch, dto.Version, blob,
            (dto.Devices ?? new()).Select(d => new DeviceInfo(d.Id, d.Name, d.BoxPub, d.AddedAt)).ToList(),
            dto.Wrapped is null ? null : Convert.FromBase64String(dto.Wrapped),
            Convert.FromBase64String(dto.RecoveryBoxPub ?? throw new SyncException("Server returned no recovery key.")));
    }

    public async Task<(long? NewVersion, (long Version, byte[] Blob)? Conflict)> PutBlobAsync(string accountId, DeviceIdentity device, long baseVersion, byte[] blob, CancellationToken ct = default)
    {
        CheckBlob(blob);
        var body = Serialize(new { baseVersion, blob = B64(blob) });
        using var response = await SendAsync(HttpMethod.Put, $"/v2/accounts/{accountId}/blob", body, device, device.DeviceId, ct);
        if (response.StatusCode == HttpStatusCode.Conflict)
        {
            var c = await Read<ConflictDto>(response, ct);
            return (null, (c.Version, Convert.FromBase64String(c.Blob ?? string.Empty)));
        }
        if (response.StatusCode == HttpStatusCode.NotFound) throw new SyncException("The account no longer exists on the server.", response.StatusCode);
        await EnsureSuccess(response);
        return ((await Read<VersionDto>(response, ct)).Version, null);
    }

    public async Task<string> AddDeviceAsync(string accountId, DeviceIdentity signer, string kid, PairingPeer newDevice, byte[] wrappedForNewDevice,
        string? pairCode = null, byte[]? bundle = null, CancellationToken ct = default)
    {
        var body = Serialize(new
        {
            device = new { signPub = B64(newDevice.SignPub), boxPub = B64(newDevice.BoxPub), name = newDevice.Name },
            wrapped = B64(wrappedForNewDevice),
            pairCode,
            bundle = bundle is null ? null : B64(bundle),
        });
        using var response = await SendAsync(HttpMethod.Post, $"/v2/accounts/{accountId}/devices", body, signer, kid, ct);
        if (response.StatusCode == HttpStatusCode.NotFound) throw new SyncException("The pairing code is unknown or has expired.", response.StatusCode);
        await EnsureSuccess(response);
        return (await Read<DeviceIdDto>(response, ct)).DeviceId;
    }

    public async Task<(long Epoch, long Version)> RotateAsync(string accountId, DeviceIdentity device, string removeDeviceId, long newEpoch,
        IReadOnlyDictionary<string, byte[]> wrapped, byte[] blob, long baseVersion, CancellationToken ct = default)
    {
        CheckBlob(blob);
        var body = Serialize(new { removeDeviceId, epoch = newEpoch, wrapped = wrapped.ToDictionary(kv => kv.Key, kv => B64(kv.Value)), blob = B64(blob), baseVersion });
        using var response = await SendAsync(HttpMethod.Post, $"/v2/accounts/{accountId}/rotate", body, device, device.DeviceId, ct);
        if (response.StatusCode == HttpStatusCode.Conflict) throw new SyncException("Another device changed the account first. Sync and try again.", response.StatusCode);
        await EnsureSuccess(response);
        var dto = await Read<EpochVersionDto>(response, ct);
        return (dto.Epoch, dto.Version);
    }

    public async Task UpdateRecoveryAsync(string accountId, DeviceIdentity device, byte[] recoverySignPub, byte[] recoveryBoxPub, byte[] wrappedForRecovery, CancellationToken ct = default)
    {
        var body = Serialize(new { recovery = new { signPub = B64(recoverySignPub), boxPub = B64(recoveryBoxPub) }, wrapped = B64(wrappedForRecovery) });
        using var response = await SendAsync(HttpMethod.Post, $"/v2/accounts/{accountId}/recovery", body, device, device.DeviceId, ct);
        await EnsureSuccess(response);
    }

    public async Task DeleteAccountAsync(string accountId, DeviceIdentity signer, string kid, CancellationToken ct = default)
    {
        using var response = await SendAsync(HttpMethod.Delete, $"/v2/accounts/{accountId}", null, signer, kid, ct);
        if (response.StatusCode == HttpStatusCode.NotFound) return;
        await EnsureSuccess(response);
    }

    public async Task<string?> LookupAccountByRecoveryAsync(DeviceIdentity recovery, CancellationToken ct = default)
    {
        var path = "/v2/recover/lookup";
        var query = "?signPub=" + Uri.EscapeDataString(B64(recovery.SignPublicKey));
        using var response = await SendAsync(HttpMethod.Get, path, null, recovery, "recovery", ct, query);
        if (response.StatusCode == HttpStatusCode.NotFound) return null;
        await EnsureSuccess(response);
        return (await Read<AccountIdDto>(response, ct)).AccountId;
    }

    // ---------------- pairing (unauthenticated rendezvous) ----------------

    public async Task<PairingTicket> StartPairingAsync(DeviceIdentity newDevice, CancellationToken ct = default)
    {
        var body = Serialize(new { signPub = B64(newDevice.SignPublicKey), boxPub = B64(newDevice.BoxPublicKey), name = newDevice.Name });
        using var response = await SendAsync(HttpMethod.Post, "/v2/pair", body, null, null, ct);
        await EnsureSuccess(response);
        var dto = await Read<PairStartDto>(response, ct);
        return new PairingTicket(dto.Code, dto.PollToken, dto.ExpiresInSeconds);
    }

    public async Task<PairingPeer?> PeekPairingAsync(string accountId, DeviceIdentity device, string code, CancellationToken ct = default)
    {
        using var response = await SendAsync(HttpMethod.Get, $"/v2/accounts/{accountId}/pair/{code}", null, device, device.DeviceId, ct);
        if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.BadRequest) return null;
        await EnsureSuccess(response);
        var dto = await Read<PeekDto>(response, ct);
        return new PairingPeer(Convert.FromBase64String(dto.Device.SignPub), Convert.FromBase64String(dto.Device.BoxPub), dto.Device.Name);
    }

    /// <summary>Null while the other side has not approved yet.</summary>
    public async Task<PairingDelivery?> PollPairingAsync(PairingTicket ticket, CancellationToken ct = default)
    {
        using var response = await SendAsync(HttpMethod.Get, $"/v2/pair/{ticket.Code}/result", null, null, null, ct, "?token=" + ticket.PollToken);
        if (response.StatusCode == HttpStatusCode.NotFound) throw new SyncException("The pairing request expired or was already used. Start again.", response.StatusCode);
        await EnsureSuccess(response);
        var dto = await Read<PairResultDto>(response, ct);
        if (dto.Pending) return null;
        return new PairingDelivery(dto.AccountId!, Convert.FromBase64String(dto.Bundle!), dto.DeviceId!);
    }

    // ---------------- plumbing ----------------

    private async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, byte[]? body, DeviceIdentity? signer, string? kid, CancellationToken ct, string query = "")
    {
        using var request = new HttpRequestMessage(method, new Uri(_base, path + query));
        if (signer is not null)
        {
            var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var bodyHash = Convert.ToHexString(SHA256.HashData(body ?? Array.Empty<byte>())).ToLowerInvariant();
            var canonical = Encoding.UTF8.GetBytes($"{method.Method}\n{path}\n{ts}\n{bodyHash}");
            var sig = Convert.ToBase64String(signer.Sign(canonical));
            request.Headers.Authorization = new AuthenticationHeaderValue("Warden", $"ts={ts},kid={kid},sig={sig}");
        }
        if (body is not null)
        {
            request.Content = new ByteArrayContent(body);
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        }
        try
        {
            var response = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            // The server's Date header doubles as a clock check: time-based codes are wrong when this PC's clock is off.
            if (response.Headers.Date is { } serverTime) LastClockSkew = DateTimeOffset.UtcNow - serverTime;
            return response;
        }
        catch (HttpRequestException ex) { throw new SyncException($"Could not reach the sync server: {ex.Message}"); }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested) { throw new SyncException("The sync server did not respond in time."); }
    }

    /// <summary>
    /// This PC's clock minus the sync server's, from the most recent response (positive = this PC is ahead).
    /// Accurate to a second or two; null until a server has answered.
    /// </summary>
    public static TimeSpan? LastClockSkew { get; private set; }

    private static async Task<T> Read<T>(HttpResponseMessage response, CancellationToken ct)
        => await JsonSerializer.DeserializeAsync<T>(await response.Content.ReadAsStreamAsync(ct), Json, ct) ?? throw new SyncException("Empty response from server.");

    private static async Task EnsureSuccess(HttpResponseMessage response)
    {
        if (response.IsSuccessStatusCode) return;
        string detail = string.Empty;
        try
        {
            var text = await response.Content.ReadAsStringAsync();
            if (text.Length is > 0 and < 500)
            {
                try { detail = ": " + (JsonSerializer.Deserialize<ErrorDto>(text, Json)?.Error ?? text); }
                catch (JsonException) { detail = ": " + text; }
            }
        }
        catch { /* best effort */ }
        throw new SyncException(response.StatusCode switch
        {
            HttpStatusCode.Unauthorized when LastClockSkew is { } skew && Math.Abs(skew.TotalSeconds) >= 60
                => $"The server rejected the request because this PC's clock is off by about {DescribeSkew(skew)}. Open Windows Settings, Time & language, Date & time and press Sync now.",
            HttpStatusCode.Unauthorized => "The server rejected this device's signature. It may have been removed from the account, or the clock on this PC is off.",
            HttpStatusCode.Forbidden => "The server refused the request" + detail,
            HttpStatusCode.RequestEntityTooLarge => "The vault is too large for the server.",
            _ => $"Sync server error {(int)response.StatusCode}{detail}",
        }, response.StatusCode);
    }

    /// <summary>"3 minutes", "45 seconds", "2 hours": the size of a clock difference, without its direction.</summary>
    public static string DescribeSkew(TimeSpan skew)
    {
        var s = Math.Abs(skew.TotalSeconds);
        if (s < 90) return $"{Math.Round(s)} seconds";
        if (s < 5400) return $"{Math.Round(s / 60)} minutes";
        return $"{Math.Round(s / 3600)} hours";
    }

    private static byte[] Serialize<T>(T value) => JsonSerializer.SerializeToUtf8Bytes(value, Json);
    private static string B64(byte[] b) => Convert.ToBase64String(b);
    private static void CheckBlob(byte[] blob) { if (blob.Length > MaxBlobBytes) throw new SyncException("Encrypted vault exceeds the 1 MB sync limit."); }

    private sealed record AccountDto(long Epoch, long Version, string? Blob, List<DeviceDto>? Devices, string? Wrapped, string? RecoveryBoxPub);
    private sealed record DeviceDto(string Id, string Name, string BoxPub, long AddedAt);
    private sealed record ConflictDto(long Version, string? Blob);
    private sealed record VersionDto(long Version);
    private sealed record EpochVersionDto(long Epoch, long Version);
    private sealed record DeviceIdDto(string DeviceId);
    private sealed record AccountIdDto(string AccountId);
    private sealed record PairStartDto(string Code, string PollToken, int ExpiresInSeconds);
    private sealed record PeekDto(PeekDeviceDto Device);
    private sealed record PeekDeviceDto(string SignPub, string BoxPub, string Name);
    private sealed record PairResultDto(bool Pending, string? AccountId, string? Bundle, string? DeviceId);
    private sealed record ErrorDto(string? Error);
}
