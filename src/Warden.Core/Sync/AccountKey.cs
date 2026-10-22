using System.Security.Cryptography;
using System.Text;
using Sodium;

namespace Warden.Core.Sync;

/// <summary>
/// Mullvad-style identity: one random 160-bit key, no email, no password. Everything else is derived:
///   vault key   = HKDF(key, "warden/v1/vault-key")      encrypts the sync blob (server never sees it)
///   signing key = Ed25519 from HKDF(key, "warden/v1/sign-seed")  signs every request
///   account id  = SHA-256(public signing key)            the only identifier the server stores
/// Displayed as 7 groups of 5 Base32 characters: 32 chars of key + 3 chars of checksum (see HumanKey).
/// </summary>
public sealed class AccountKey : IDisposable
{
    public const int KeyBytes = HumanKey.Bytes;

    public byte[] Raw { get; private set; }
    public byte[] VaultKey { get; private set; }
    public byte[] SigningPrivateKey { get; private set; }
    public byte[] SigningPublicKey { get; }
    /// <summary>Lowercase hex SHA-256 of the signing public key.</summary>
    public string AccountId { get; }

    private AccountKey(byte[] raw)
    {
        if (raw.Length != KeyBytes) throw new ArgumentException($"Account key must be {KeyBytes} bytes.", nameof(raw));
        Raw = raw;
        VaultKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, raw, 32, salt: null, info: Encoding.ASCII.GetBytes("warden/v1/vault-key"));
        var seed = HKDF.DeriveKey(HashAlgorithmName.SHA256, raw, 32, salt: null, info: Encoding.ASCII.GetBytes("warden/v1/sign-seed"));
        try
        {
            using var pair = PublicKeyAuth.GenerateKeyPair(seed);
            SigningPrivateKey = (byte[])pair.PrivateKey.Clone();
            SigningPublicKey = (byte[])pair.PublicKey.Clone();
        }
        finally { CryptographicOperations.ZeroMemory(seed); }
        AccountId = Convert.ToHexString(SHA256.HashData(SigningPublicKey)).ToLowerInvariant();
    }

    public static AccountKey Generate() => new(HumanKey.Generate());

    public static AccountKey FromRaw(byte[] raw) => new((byte[])raw.Clone());

    public string Format() => HumanKey.Format(Raw);

    public static bool TryParse(string? text, out AccountKey? key, out string error)
    {
        key = null;
        if (!HumanKey.TryParse(text, out var raw, out error)) return false;
        key = new AccountKey(raw);
        return true;
    }

    /// <summary>Sign a request: Ed25519 over the canonical request string.</summary>
    public byte[] Sign(byte[] message) => PublicKeyAuth.SignDetached(message, SigningPrivateKey);

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(Raw);
        CryptographicOperations.ZeroMemory(VaultKey);
        CryptographicOperations.ZeroMemory(SigningPrivateKey);
        Raw = VaultKey = SigningPrivateKey = Array.Empty<byte>();
    }
}
