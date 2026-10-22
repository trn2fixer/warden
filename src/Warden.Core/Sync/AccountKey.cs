using System.Security.Cryptography;
using System.Text;
using Sodium;

namespace Warden.Core.Sync;

/// <summary>
/// Mullvad-style identity: one random 160-bit key, no email, no password. Everything else is derived:
///   vault key   = HKDF(key, "warden/v1/vault-key")      encrypts the sync blob (server never sees it)
///   signing key = Ed25519 from HKDF(key, "warden/v1/sign-seed")  signs every request
///   account id  = SHA-256(public signing key)            the only identifier the server stores
/// Displayed as 7 groups of 5 Base32 characters: 32 chars of key + 3 chars of checksum.
/// </summary>
public sealed class AccountKey : IDisposable
{
    public const int KeyBytes = 20;
    private const int CheckChars = 3;
    private const int KeyChars = 32;  // 20 bytes * 8 / 5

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

    public static AccountKey Generate() => new(RandomNumberGenerator.GetBytes(KeyBytes));

    public static AccountKey FromRaw(byte[] raw) => new((byte[])raw.Clone());

    /// <summary>XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX</summary>
    public string Format()
    {
        var text = Base32.Encode(Raw) + Checksum(Raw);
        var sb = new StringBuilder(text.Length + 6);
        for (int i = 0; i < text.Length; i++)
        {
            if (i > 0 && i % 5 == 0) sb.Append('-');
            sb.Append(text[i]);
        }
        return sb.ToString();
    }

    public static bool TryParse(string? text, out AccountKey? key, out string error)
    {
        key = null;
        error = string.Empty;
        if (string.IsNullOrWhiteSpace(text)) { error = "Enter an account key."; return false; }

        var clean = new string(text.Where(c => !char.IsWhiteSpace(c) && c != '-').Select(char.ToUpperInvariant).ToArray());
        if (clean.Length != KeyChars + CheckChars)
        {
            error = $"An account key is {KeyChars + CheckChars} characters (7 groups of 5). This one has {clean.Length}.";
            return false;
        }
        if (!Base32.TryDecode(clean[..KeyChars], out var raw) || raw.Length != KeyBytes)
        {
            error = "The key contains characters that are not valid.";
            return false;
        }
        if (!string.Equals(Checksum(raw), clean[KeyChars..], StringComparison.Ordinal))
        {
            error = "Checksum does not match. One or more characters are mistyped.";
            CryptographicOperations.ZeroMemory(raw);
            return false;
        }
        key = new AccountKey(raw);
        return true;
    }

    /// <summary>Sign a request: Ed25519 over the canonical request string.</summary>
    public byte[] Sign(byte[] message) => PublicKeyAuth.SignDetached(message, SigningPrivateKey);

    private static string Checksum(byte[] raw)
    {
        var hash = GenericHash.Hash(raw, null, 32);
        return Base32.Encode(hash)[..CheckChars];
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(Raw);
        CryptographicOperations.ZeroMemory(VaultKey);
        CryptographicOperations.ZeroMemory(SigningPrivateKey);
        Raw = VaultKey = SigningPrivateKey = Array.Empty<byte>();
    }
}
