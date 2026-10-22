using System.Security.Cryptography;

namespace Warden.Core;

/// <summary>The unlocked state of a vault: its master key plus the header (slots). Dispose zeroes the key.</summary>
public sealed class VaultKey : IDisposable
{
    public byte[] Vmk { get; private set; }
    public VaultHeader Header { get; }

    public VaultKey(byte[] vmk, VaultHeader header)
    {
        Vmk = vmk;
        Header = header;
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(Vmk);
        Vmk = Array.Empty<byte>();
    }
}

/// <summary>Reads and writes the vault file atomically, keeping the previous version as .bak.</summary>
public static class VaultFile
{
    public static string DefaultDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Warden");

    public static string DefaultPath => Path.Combine(DefaultDirectory, "vault.wrdn");

    public static bool Exists(string path) => File.Exists(path);

    /// <summary>Header of a format-2 vault, or null for a legacy (format-1, passphrase-only) vault.</summary>
    public static VaultHeader? ReadHeader(string path)
    {
        var bytes = File.ReadAllBytes(path);
        return VaultCrypto.FormatVersionOf(bytes) == 2 ? VaultCrypto.ReadHeaderV2(bytes) : null;
    }

    /// <summary>Creates a new format-2 vault. The caller has already wrapped <paramref name="vmk"/> into the header's slots.</summary>
    public static VaultKey Create(string path, byte[] vmk, VaultHeader header, VaultData data)
    {
        if (File.Exists(path)) throw new IOException("A vault already exists at that path.");
        if (header.Slots.Count == 0) throw new ArgumentException("At least one unlock method is required.", nameof(header));
        var key = new VaultKey(vmk, header);
        Save(path, key, data);
        return key;
    }

    /// <summary>Opens a format-2 vault whose master key was already recovered from a slot.</summary>
    public static (VaultKey Key, VaultData Data) Open(string path, byte[] vmk)
    {
        var bytes = File.ReadAllBytes(path);
        var header = VaultCrypto.ReadHeaderV2(bytes);
        var plaintext = VaultCrypto.OpenV2(bytes, vmk);
        try { return (new VaultKey(vmk, header), VaultData.FromJsonBytes(plaintext)); }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    /// <summary>
    /// Opens a legacy format-1 vault with its passphrase and migrates it in place to format 2
    /// (fresh master key, one passphrase slot with the same passphrase). The passphrase buffer is zeroed.
    /// </summary>
    public static (VaultKey Key, VaultData Data) OpenLegacyAndMigrate(string path, byte[] passphraseUtf8)
    {
        var bytes = File.ReadAllBytes(path);
        if (VaultCrypto.FormatVersionOf(bytes) != 1) throw new VaultDecryptException("Not a legacy vault.");
        var kdf = VaultCrypto.ReadHeader(bytes);
        var legacyKey = VaultCrypto.DeriveKey(passphraseUtf8, kdf);
        byte[] plaintext;
        try { plaintext = VaultCrypto.Open(bytes, legacyKey); }
        finally { CryptographicOperations.ZeroMemory(legacyKey); }

        VaultData data;
        try { data = VaultData.FromJsonBytes(plaintext); }
        finally { CryptographicOperations.ZeroMemory(plaintext); }

        var vmk = KeySlots.NewVmk();
        var header = new VaultHeader();
        try { header.Slots.Add(KeySlots.NewPassphrase(vmk, passphraseUtf8)); }
        finally { CryptographicOperations.ZeroMemory(passphraseUtf8); }
        var key = new VaultKey(vmk, header);
        Save(path, key, data);
        return (key, data);
    }

    public static void Save(string path, VaultKey key, VaultData data)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        var plaintext = data.ToJsonBytes();
        byte[] sealedBytes;
        try { sealedBytes = VaultCrypto.SealV2(plaintext, key.Vmk, key.Header); }
        finally { CryptographicOperations.ZeroMemory(plaintext); }

        var tmp = path + ".tmp";
        File.WriteAllBytes(tmp, sealedBytes);
        if (File.Exists(path)) File.Replace(tmp, path, path + ".bak");
        else File.Move(tmp, path);
    }

    /// <summary>Encrypts a standalone backup with its own passphrase (format 2, one passphrase slot).</summary>
    public static void ExportBackup(string path, byte[] passphraseUtf8, VaultData data)
    {
        var vmk = KeySlots.NewVmk();
        try
        {
            var header = new VaultHeader();
            try { header.Slots.Add(KeySlots.NewPassphrase(vmk, passphraseUtf8)); }
            finally { CryptographicOperations.ZeroMemory(passphraseUtf8); }
            var plaintext = data.ToJsonBytes();
            try { File.WriteAllBytes(path, VaultCrypto.SealV2(plaintext, vmk, header)); }
            finally { CryptographicOperations.ZeroMemory(plaintext); }
        }
        finally { CryptographicOperations.ZeroMemory(vmk); }
    }

    /// <summary>Opens a backup (format 2 with a passphrase slot, or a legacy format-1 file) with its passphrase.</summary>
    public static VaultData ImportBackup(string path, byte[] passphraseUtf8)
    {
        var bytes = File.ReadAllBytes(path);
        byte[] plaintext;
        if (VaultCrypto.FormatVersionOf(bytes) == 1)
        {
            var legacyKey = VaultCrypto.DeriveKey(passphraseUtf8, VaultCrypto.ReadHeader(bytes));
            try { plaintext = VaultCrypto.Open(bytes, legacyKey); }
            finally { CryptographicOperations.ZeroMemory(legacyKey); CryptographicOperations.ZeroMemory(passphraseUtf8); }
        }
        else
        {
            var header = VaultCrypto.ReadHeaderV2(bytes);
            var slot = header.Find(SlotType.Passphrase) ?? throw new VaultDecryptException("This file has no passphrase unlock method.");
            byte[] vmk;
            try { vmk = KeySlots.UnwrapPassphrase(slot, passphraseUtf8); }
            finally { CryptographicOperations.ZeroMemory(passphraseUtf8); }
            try { plaintext = VaultCrypto.OpenV2(bytes, vmk); }
            finally { CryptographicOperations.ZeroMemory(vmk); }
        }
        try { return VaultData.FromJsonBytes(plaintext); }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }
}
