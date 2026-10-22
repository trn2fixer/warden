using System.Security.Cryptography;

namespace Warden.Core;

/// <summary>The unlocked key material for a vault. Dispose (or Lock) zeroes the key.</summary>
public sealed class VaultKey : IDisposable
{
    public byte[] Key { get; private set; }
    public KdfParams Kdf { get; }

    public VaultKey(byte[] key, KdfParams kdf)
    {
        Key = key;
        Kdf = kdf;
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(Key);
        Key = Array.Empty<byte>();
    }
}

/// <summary>Reads and writes the vault file atomically, keeping the previous version as .bak.</summary>
public static class VaultFile
{
    public static string DefaultDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Warden");

    public static string DefaultPath => Path.Combine(DefaultDirectory, "vault.wrdn");

    public static bool Exists(string path) => File.Exists(path);

    /// <summary>Creates a new vault with a fresh salt. The passphrase buffer is zeroed before returning.</summary>
    public static VaultKey Create(string path, byte[] passphraseUtf8, VaultData data)
    {
        if (File.Exists(path)) throw new IOException("A vault already exists at that path.");
        var kdf = KdfParams.Fresh();
        var key = DeriveAndWipe(passphraseUtf8, kdf);
        var vaultKey = new VaultKey(key, kdf);
        Save(path, vaultKey, data);
        return vaultKey;
    }

    /// <summary>Opens and decrypts. Throws VaultDecryptException on a wrong passphrase. Passphrase buffer is zeroed.</summary>
    public static (VaultKey Key, VaultData Data) Open(string path, byte[] passphraseUtf8)
    {
        var bytes = File.ReadAllBytes(path);
        var kdf = VaultCrypto.ReadHeader(bytes);
        var key = DeriveAndWipe(passphraseUtf8, kdf);
        try
        {
            var plaintext = VaultCrypto.Open(bytes, key);
            var data = VaultData.FromJsonBytes(plaintext);
            CryptographicOperations.ZeroMemory(plaintext);
            return (new VaultKey(key, kdf), data);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
    }

    public static void Save(string path, VaultKey key, VaultData data)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        var plaintext = data.ToJsonBytes();
        byte[] sealedBytes;
        try { sealedBytes = VaultCrypto.Seal(plaintext, key.Key, key.Kdf); }
        finally { CryptographicOperations.ZeroMemory(plaintext); }

        var tmp = path + ".tmp";
        File.WriteAllBytes(tmp, sealedBytes);
        if (File.Exists(path)) File.Replace(tmp, path, path + ".bak");
        else File.Move(tmp, path);
    }

    /// <summary>Re-keys the vault with a new passphrase and salt. Returns the new key; the old one is disposed.</summary>
    public static VaultKey ChangePassphrase(string path, VaultKey oldKey, byte[] newPassphraseUtf8, VaultData data)
    {
        var kdf = KdfParams.Fresh();
        var newKey = new VaultKey(DeriveAndWipe(newPassphraseUtf8, kdf), kdf);
        Save(path, newKey, data);
        oldKey.Dispose();
        return newKey;
    }

    /// <summary>Encrypts a standalone backup with its own passphrase (same envelope format as the vault).</summary>
    public static void ExportBackup(string path, byte[] passphraseUtf8, VaultData data)
    {
        var kdf = KdfParams.Fresh();
        var key = DeriveAndWipe(passphraseUtf8, kdf);
        try
        {
            var plaintext = data.ToJsonBytes();
            try { File.WriteAllBytes(path, VaultCrypto.Seal(plaintext, key, kdf)); }
            finally { CryptographicOperations.ZeroMemory(plaintext); }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public static VaultData ImportBackup(string path, byte[] passphraseUtf8)
    {
        var bytes = File.ReadAllBytes(path);
        var kdf = VaultCrypto.ReadHeader(bytes);
        var key = DeriveAndWipe(passphraseUtf8, kdf);
        try
        {
            var plaintext = VaultCrypto.Open(bytes, key);
            try { return VaultData.FromJsonBytes(plaintext); }
            finally { CryptographicOperations.ZeroMemory(plaintext); }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private static byte[] DeriveAndWipe(byte[] passphraseUtf8, KdfParams kdf)
    {
        try { return VaultCrypto.DeriveKey(passphraseUtf8, kdf); }
        finally { CryptographicOperations.ZeroMemory(passphraseUtf8); }
    }
}
