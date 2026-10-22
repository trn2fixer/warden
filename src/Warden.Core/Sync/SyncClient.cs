using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Warden.Core.Sync;

public sealed class SyncException(string message, HttpStatusCode? status = null) : Exception(message)
{
    public HttpStatusCode? Status { get; } = status;
}

public sealed record RemoteVault(long Version, byte[] Blob);

/// <summary>
/// Talks to the sync server. Every request is signed with the account's Ed25519 key over
///   METHOD \n path \n unix-seconds \n sha256hex(body)
/// and carried as:  Authorization: Warden ts=&lt;seconds&gt;,sig=&lt;base64&gt;
/// The server only ever sees: account id, public key, version numbers, and ciphertext.
/// </summary>
public sealed class SyncClient
{
    public const int MaxBlobBytes = 1024 * 1024;
    private static readonly HttpClient Http = CreateHttp();
    private readonly Uri _base;
    private readonly AccountKey _key;

    public SyncClient(string serverUrl, AccountKey key)
    {
        if (!Uri.TryCreate(serverUrl.Trim(), UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttps && !(uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)))
            throw new SyncException("Server URL must be https:// (http:// is only allowed for localhost).");
        _base = new Uri(uri.GetLeftPart(UriPartial.Authority));
        _key = key;
    }

    private static HttpClient CreateHttp()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,         // never follow a redirect with a signed request
            UseCookies = false,
            UseProxy = true,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        };
        var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("Warden/1.0");
        return client;
    }

    public async Task<RemoteVault?> GetAsync(CancellationToken ct = default)
    {
        using var response = await SendAsync(HttpMethod.Get, $"/v1/vault/{_key.AccountId}", null, ct);
        if (response.StatusCode == HttpStatusCode.NotFound) return null;
        await EnsureSuccess(response);
        return await ReadVault(response, ct);
    }

    /// <summary>Creates the account and stores the first blob as version 1.</summary>
    public async Task<long> CreateAsync(byte[] blob, CancellationToken ct = default)
    {
        CheckBlob(blob);
        var body = JsonSerializer.SerializeToUtf8Bytes(new
        {
            accountId = _key.AccountId,
            publicKey = Convert.ToBase64String(_key.SigningPublicKey),
            blob = Convert.ToBase64String(blob),
        });
        using var response = await SendAsync(HttpMethod.Post, "/v1/accounts", body, ct);
        if (response.StatusCode == HttpStatusCode.Conflict)
            throw new SyncException("An account with this key already exists on the server.", response.StatusCode);
        await EnsureSuccess(response);
        var dto = await JsonSerializer.DeserializeAsync<VersionDto>(await response.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
        return dto?.version ?? throw new SyncException("Server returned no version.");
    }

    /// <summary>Replaces the blob if the server is still at baseVersion. Returns the new version, or the current remote vault on conflict.</summary>
    public async Task<(long? NewVersion, RemoteVault? Conflict)> PutAsync(long baseVersion, byte[] blob, CancellationToken ct = default)
    {
        CheckBlob(blob);
        var body = JsonSerializer.SerializeToUtf8Bytes(new { baseVersion, blob = Convert.ToBase64String(blob) });
        using var response = await SendAsync(HttpMethod.Put, $"/v1/vault/{_key.AccountId}", body, ct);
        if (response.StatusCode == HttpStatusCode.Conflict)
            return (null, await ReadVault(response, ct));
        if (response.StatusCode == HttpStatusCode.NotFound)
            throw new SyncException("The account no longer exists on the server.", response.StatusCode);
        await EnsureSuccess(response);
        var dto = await JsonSerializer.DeserializeAsync<VersionDto>(await response.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
        return (dto?.version ?? throw new SyncException("Server returned no version."), null);
    }

    public async Task DeleteAsync(CancellationToken ct = default)
    {
        using var response = await SendAsync(HttpMethod.Delete, $"/v1/accounts/{_key.AccountId}", null, ct);
        if (response.StatusCode == HttpStatusCode.NotFound) return;
        await EnsureSuccess(response);
    }

    private async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, byte[]? body, CancellationToken ct)
    {
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var bodyHash = Convert.ToHexString(SHA256.HashData(body ?? Array.Empty<byte>())).ToLowerInvariant();
        var canonical = Encoding.UTF8.GetBytes($"{method.Method}\n{path}\n{ts}\n{bodyHash}");
        var sig = Convert.ToBase64String(_key.Sign(canonical));

        using var request = new HttpRequestMessage(method, new Uri(_base, path));
        request.Headers.Authorization = new AuthenticationHeaderValue("Warden", $"ts={ts},sig={sig}");
        if (body is not null)
        {
            request.Content = new ByteArrayContent(body);
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        }
        try
        {
            return await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        }
        catch (HttpRequestException ex)
        {
            throw new SyncException($"Could not reach the sync server: {ex.Message}");
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new SyncException("The sync server did not respond in time.");
        }
    }

    private static async Task<RemoteVault> ReadVault(HttpResponseMessage response, CancellationToken ct)
    {
        var dto = await JsonSerializer.DeserializeAsync<VaultDto>(await response.Content.ReadAsStreamAsync(ct), cancellationToken: ct)
                  ?? throw new SyncException("Server returned an empty vault response.");
        if (dto.blob is null) throw new SyncException("Server returned no blob.");
        var blob = Convert.FromBase64String(dto.blob);
        CheckBlob(blob);
        return new RemoteVault(dto.version, blob);
    }

    private static async Task EnsureSuccess(HttpResponseMessage response)
    {
        if (response.IsSuccessStatusCode) return;
        string detail = string.Empty;
        try
        {
            var text = await response.Content.ReadAsStringAsync();
            if (text.Length is > 0 and < 500) detail = ": " + text;
        }
        catch { /* best effort */ }
        throw new SyncException(response.StatusCode switch
        {
            HttpStatusCode.Unauthorized => "The server rejected the signature. Check the account key and the clock on this machine.",
            HttpStatusCode.Forbidden => "The server refused the request" + detail,
            HttpStatusCode.RequestEntityTooLarge => "The vault is too large for the server.",
            _ => $"Sync server error {(int)response.StatusCode}{detail}",
        }, response.StatusCode);
    }

    private static void CheckBlob(byte[] blob)
    {
        if (blob.Length > MaxBlobBytes) throw new SyncException("Encrypted vault exceeds the 1 MB sync limit.");
    }

    private sealed record VersionDto(long version);
    private sealed record VaultDto(long version, string? blob);
}
