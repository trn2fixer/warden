using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Sodium;

namespace Warden.Core;

/// <summary>Thrown when a vault cannot be decrypted: wrong passphrase, wrong key, or the data was altered.</summary>
public sealed class VaultDecryptException(string message) : Exception(message);

/// <summary>Argon2id parameters stored in the vault header so they can be raised later without breaking old vaults.</summary>
public sealed record KdfParams(string Kdf, long Ops, int Mem, byte[] Salt)
{
    public const string Argon2id13 = "argon2id13";
    public const int SaltBytes = 16;

    /// <summary>libsodium MODERATE: 3 passes over 256 MiB. About a second on a laptop, expensive on a GPU farm.</summary>
    public static KdfParams Fresh() => new(Argon2id13, 3, 256 * 1024 * 1024, RandomNumberGenerator.GetBytes(SaltBytes));
}

/// <summary>
/// Vault file envelope:
///   "WRDN" | version(1) | headerLen(u16 LE) | header JSON | nonce(24) | XChaCha20-Poly1305 ciphertext
/// The magic, version and header are bound into the AEAD as associated data, so tampering with the
/// KDF parameters or salt is detected, not silently honoured.
/// </summary>
public static class VaultCrypto
{
    public const int KeyBytes = 32;
    private static readonly byte[] Magic = "WRDN"u8.ToArray();
    private const byte FormatVersion = 1;

    public static byte[] DeriveKey(byte[] passphraseUtf8, KdfParams kdf)
    {
        if (kdf.Kdf != KdfParams.Argon2id13) throw new VaultDecryptException($"Unknown KDF '{kdf.Kdf}'.");
        if (kdf.Salt.Length != KdfParams.SaltBytes) throw new VaultDecryptException("Bad salt length.");
        // The header is read before it can be authenticated, so bound the work a hostile header can demand.
        if (kdf.Ops is < 3 or > 20) throw new VaultDecryptException("Vault header has an out-of-range Argon2 ops value.");
        if (kdf.Mem < 8 * 1024 * 1024 || kdf.Mem > 1024 * 1024 * 1024) throw new VaultDecryptException("Vault header has an out-of-range Argon2 memory value.");
        if (passphraseUtf8.Length == 0) throw new ArgumentException("Empty passphrase.", nameof(passphraseUtf8));
        return PasswordHash.ArgonHashBinary(passphraseUtf8, kdf.Salt, kdf.Ops, kdf.Mem, KeyBytes,
            PasswordHash.ArgonAlgorithm.Argon_2ID13);
    }

    public static byte[] Seal(byte[] plaintext, byte[] key, KdfParams kdf)
    {
        if (key.Length != KeyBytes) throw new ArgumentException("Key must be 32 bytes.", nameof(key));
        var header = JsonSerializer.SerializeToUtf8Bytes(new HeaderDto(kdf.Kdf, kdf.Ops, kdf.Mem, Convert.ToBase64String(kdf.Salt)));
        if (header.Length > ushort.MaxValue) throw new InvalidOperationException("Header too large.");

        var prefix = new byte[Magic.Length + 1 + 2 + header.Length];
        Magic.CopyTo(prefix, 0);
        prefix[Magic.Length] = FormatVersion;
        BinaryPrimitives.WriteUInt16LittleEndian(prefix.AsSpan(Magic.Length + 1), (ushort)header.Length);
        header.CopyTo(prefix, Magic.Length + 3);

        var nonce = SecretAeadXChaCha20Poly1305.GenerateNonce();
        var ciphertext = SecretAeadXChaCha20Poly1305.Encrypt(plaintext, nonce, key, prefix);

        var output = new byte[prefix.Length + nonce.Length + ciphertext.Length];
        prefix.CopyTo(output, 0);
        nonce.CopyTo(output, prefix.Length);
        ciphertext.CopyTo(output, prefix.Length + nonce.Length);
        return output;
    }

    /// <summary>Reads only the header, so the caller can derive the key before decrypting.</summary>
    public static KdfParams ReadHeader(byte[] file)
    {
        var (kdf, _) = ParsePrefix(file);
        return kdf;
    }

    public static byte[] Open(byte[] file, byte[] key)
    {
        var (_, prefixLen) = ParsePrefix(file);
        const int nonceLen = 24;
        if (file.Length < prefixLen + nonceLen + 16) throw new VaultDecryptException("Vault file is truncated.");

        var prefix = file[..prefixLen];
        var nonce = file[prefixLen..(prefixLen + nonceLen)];
        var ciphertext = file[(prefixLen + nonceLen)..];
        try
        {
            return SecretAeadXChaCha20Poly1305.Decrypt(ciphertext, nonce, key, prefix);
        }
        catch (CryptographicException)
        {
            throw new VaultDecryptException("Wrong passphrase, or the vault file has been altered.");
        }
    }

    private static (KdfParams Kdf, int PrefixLength) ParsePrefix(byte[] file)
    {
        if (file.Length < Magic.Length + 3 || !file.AsSpan(0, Magic.Length).SequenceEqual(Magic))
            throw new VaultDecryptException("Not a Warden vault file.");
        if (file[Magic.Length] != FormatVersion)
            throw new VaultDecryptException($"Unsupported vault format version {file[Magic.Length]}.");
        int headerLen = BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(Magic.Length + 1));
        int prefixLen = Magic.Length + 3 + headerLen;
        if (file.Length < prefixLen) throw new VaultDecryptException("Vault file is truncated.");

        HeaderDto dto;
        try
        {
            dto = JsonSerializer.Deserialize<HeaderDto>(file.AsSpan(Magic.Length + 3, headerLen))
                  ?? throw new VaultDecryptException("Empty vault header.");
        }
        catch (JsonException)
        {
            throw new VaultDecryptException("Corrupt vault header.");
        }
        return (new KdfParams(dto.kdf, dto.ops, dto.mem, Convert.FromBase64String(dto.salt)), prefixLen);
    }

    private sealed record HeaderDto(string kdf, long ops, int mem, string salt);

    // ---- Format 2: random master key + key slots in the header ----
    //   "WRDN" | 0x02 | headerLen(u32 LE) | VaultHeader JSON | nonce(24) | XChaCha20-Poly1305(body, key = VMK, AD = prefix)

    private const byte FormatVersion2 = 2;

    public static int FormatVersionOf(byte[] file)
    {
        if (file.Length < Magic.Length + 1 || !file.AsSpan(0, Magic.Length).SequenceEqual(Magic))
            throw new VaultDecryptException("Not a Warden vault file.");
        return file[Magic.Length];
    }

    public static byte[] SealV2(byte[] plaintext, byte[] vmk, VaultHeader header)
    {
        if (vmk.Length != KeyBytes) throw new ArgumentException("Master key must be 32 bytes.", nameof(vmk));
        var headerBytes = JsonSerializer.SerializeToUtf8Bytes(header, VaultData.JsonOptions);
        var prefix = new byte[Magic.Length + 1 + 4 + headerBytes.Length];
        Magic.CopyTo(prefix, 0);
        prefix[Magic.Length] = FormatVersion2;
        BinaryPrimitives.WriteUInt32LittleEndian(prefix.AsSpan(Magic.Length + 1), (uint)headerBytes.Length);
        headerBytes.CopyTo(prefix, Magic.Length + 5);

        var nonce = SecretAeadXChaCha20Poly1305.GenerateNonce();
        var ciphertext = SecretAeadXChaCha20Poly1305.Encrypt(plaintext, nonce, vmk, prefix);
        var output = new byte[prefix.Length + nonce.Length + ciphertext.Length];
        prefix.CopyTo(output, 0);
        nonce.CopyTo(output, prefix.Length);
        ciphertext.CopyTo(output, prefix.Length + nonce.Length);
        return output;
    }

    public static VaultHeader ReadHeaderV2(byte[] file)
    {
        var (header, _) = ParsePrefixV2(file);
        return header;
    }

    public static byte[] OpenV2(byte[] file, byte[] vmk)
    {
        var (_, prefixLen) = ParsePrefixV2(file);
        const int nonceLen = 24;
        if (file.Length < prefixLen + nonceLen + 16) throw new VaultDecryptException("Vault file is truncated.");
        try
        {
            return SecretAeadXChaCha20Poly1305.Decrypt(file[(prefixLen + nonceLen)..], file[prefixLen..(prefixLen + nonceLen)], vmk, file[..prefixLen]);
        }
        catch (CryptographicException)
        {
            throw new VaultDecryptException("The vault body could not be decrypted: wrong master key or the file has been altered.");
        }
    }

    private static (VaultHeader Header, int PrefixLength) ParsePrefixV2(byte[] file)
    {
        if (FormatVersionOf(file) != FormatVersion2) throw new VaultDecryptException("Not a format-2 vault.");
        if (file.Length < Magic.Length + 5) throw new VaultDecryptException("Vault file is truncated.");
        long headerLen = BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(Magic.Length + 1));
        if (headerLen > 4 * 1024 * 1024) throw new VaultDecryptException("Vault header is implausibly large.");
        int prefixLen = Magic.Length + 5 + (int)headerLen;
        if (file.Length < prefixLen) throw new VaultDecryptException("Vault file is truncated.");
        try
        {
            var header = JsonSerializer.Deserialize<VaultHeader>(file.AsSpan(Magic.Length + 5, (int)headerLen), VaultData.JsonOptions)
                         ?? throw new VaultDecryptException("Empty vault header.");
            if (header.Slots.Count == 0) throw new VaultDecryptException("Vault has no unlock methods.");
            return (header, prefixLen);
        }
        catch (JsonException)
        {
            throw new VaultDecryptException("Corrupt vault header.");
        }
    }

    // ---- Shared helpers used by the sync layer ----

    /// <summary>Authenticated encryption with a random 24-byte nonce prepended. AD is bound but not stored.</summary>
    public static byte[] SealRaw(byte[] plaintext, byte[] key, byte[] associatedData)
    {
        var nonce = SecretAeadXChaCha20Poly1305.GenerateNonce();
        var ct = SecretAeadXChaCha20Poly1305.Encrypt(plaintext, nonce, key, associatedData);
        var output = new byte[nonce.Length + ct.Length];
        nonce.CopyTo(output, 0);
        ct.CopyTo(output, nonce.Length);
        return output;
    }

    public static byte[] OpenRaw(byte[] sealed_, byte[] key, byte[] associatedData)
    {
        const int nonceLen = 24;
        if (sealed_.Length < nonceLen + 16) throw new VaultDecryptException("Encrypted blob is truncated.");
        try
        {
            return SecretAeadXChaCha20Poly1305.Decrypt(sealed_[nonceLen..], sealed_[..nonceLen], key, associatedData);
        }
        catch (CryptographicException)
        {
            throw new VaultDecryptException("Blob could not be decrypted: wrong key or altered data.");
        }
    }

    public static byte[] Utf8(string s) => Encoding.UTF8.GetBytes(s);
}
