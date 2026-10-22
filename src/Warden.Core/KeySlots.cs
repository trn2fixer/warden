using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

namespace Warden.Core;

/// <summary>
/// Vault format 2 header. The body is encrypted with a random 256-bit vault master key (VMK); the header
/// carries one "slot" per way of unlocking, each holding the VMK wrapped by that method. Add or remove a
/// method and only the header changes, never the body. (The same idea as LUKS key slots.)
/// </summary>
public sealed class VaultHeader
{
    public int Version { get; set; } = 2;
    public List<KeySlot> Slots { get; set; } = new();

    public KeySlot? Find(string type) => Slots.FirstOrDefault(s => s.Type == type);
    public IEnumerable<KeySlot> OfType(string type) => Slots.Where(s => s.Type == type);
    public bool Has(string type) => Slots.Any(s => s.Type == type);
}

public static class SlotType
{
    /// <summary>Argon2id-derived key from a passphrase.</summary>
    public const string Passphrase = "passphrase";
    /// <summary>VMK wrapped with RSA-OAEP under a PIN-protected key that lives in this PC's TPM (opaque to Core; see TpmKeyStore).</summary>
    public const string Tpm = "tpm";
    /// <summary>A 160-bit HumanKey written down once; the disaster fallback.</summary>
    public const string Recovery = "recovery";
    /// <summary>FIDO2 security key: KEK = hmac-secret(credential, salt).</summary>
    public const string Fido2 = "fido2";
}

public sealed class KeySlot
{
    public string Type { get; set; } = string.Empty;
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string? Label { get; set; }
    public long CreatedAt { get; set; } = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    /// <summary>The wrapped VMK. For KEK slots: nonce || XChaCha20-Poly1305 ciphertext. For TPM: RSA-OAEP ciphertext.</summary>
    public byte[] Wrap { get; set; } = Array.Empty<byte>();

    // passphrase
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Kdf { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public long? Ops { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public int? Mem { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public byte[]? Salt { get; set; }
    // tpm
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? KeyName { get; set; }
    // fido2
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public byte[]? CredentialId { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? RpId { get; set; }
    // recovery: public halves of the sync recovery identity derived from this key (so devices can wrap for it)
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public byte[]? SyncSignPub { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public byte[]? SyncBoxPub { get; set; }

    [JsonIgnore] public KdfParams KdfParams => new(Kdf ?? KdfParams.Argon2id13, Ops ?? 0, Mem ?? 0, Salt ?? Array.Empty<byte>());

    /// <summary>Associated data for this slot's wrap: binds the ciphertext to its slot type and id.</summary>
    [JsonIgnore] public byte[] AssociatedData => Encoding.UTF8.GetBytes($"warden/v2/slot|{Type}|{Id}");
}

/// <summary>Creates and opens key slots. Everything here is pure crypto; TPM and FIDO2 I/O live in the app layer.</summary>
public static class KeySlots
{
    public const int VmkBytes = 32;

    public static byte[] NewVmk() => RandomNumberGenerator.GetBytes(VmkBytes);

    // ----- generic KEK slots (passphrase, recovery, fido2) -----

    public static KeySlot WrapWithKek(string type, byte[] vmk, byte[] kek, string? label = null)
    {
        var slot = new KeySlot { Type = type, Label = label };
        slot.Wrap = VaultCrypto.SealRaw(vmk, kek, slot.AssociatedData);
        return slot;
    }

    public static byte[] UnwrapWithKek(KeySlot slot, byte[] kek)
    {
        try { return VaultCrypto.OpenRaw(slot.Wrap, kek, slot.AssociatedData); }
        catch (VaultDecryptException) { throw new VaultDecryptException(WrongSecretMessage(slot.Type)); }
    }

    // ----- passphrase -----

    public static KeySlot NewPassphrase(byte[] vmk, byte[] passphraseUtf8)
    {
        var kdf = KdfParams.Fresh();
        var kek = VaultCrypto.DeriveKey(passphraseUtf8, kdf);
        try
        {
            var slot = WrapWithKek(SlotType.Passphrase, vmk, kek);
            slot.Kdf = kdf.Kdf; slot.Ops = kdf.Ops; slot.Mem = kdf.Mem; slot.Salt = kdf.Salt;
            return slot;
        }
        finally { CryptographicOperations.ZeroMemory(kek); }
    }

    public static byte[] UnwrapPassphrase(KeySlot slot, byte[] passphraseUtf8)
    {
        var kek = VaultCrypto.DeriveKey(passphraseUtf8, slot.KdfParams);
        try { return UnwrapWithKek(slot, kek); }
        finally { CryptographicOperations.ZeroMemory(kek); }
    }

    // ----- recovery key -----

    public static (KeySlot Slot, byte[] RecoveryKey) NewRecovery(byte[] vmk)
    {
        var raw = HumanKey.Generate();
        var kek = RecoveryKek(raw);
        try
        {
            var slot = WrapWithKek(SlotType.Recovery, vmk, kek);
            var (signPub, boxPub) = Sync.DeviceIdentity.RecoveryPublicKeys(raw);
            slot.SyncSignPub = signPub;
            slot.SyncBoxPub = boxPub;
            return (slot, raw);
        }
        finally { CryptographicOperations.ZeroMemory(kek); }
    }

    public static byte[] UnwrapRecovery(KeySlot slot, byte[] recoveryKey)
    {
        var kek = RecoveryKek(recoveryKey);
        try { return UnwrapWithKek(slot, kek); }
        finally { CryptographicOperations.ZeroMemory(kek); }
    }

    private static byte[] RecoveryKek(byte[] raw)
        => HKDF.DeriveKey(HashAlgorithmName.SHA256, raw, 32, salt: null, info: Encoding.ASCII.GetBytes("warden/v2/recovery-kek"));

    // ----- fido2 (KEK is the authenticator's hmac-secret output for the stored salt) -----

    public static KeySlot NewFido2(byte[] vmk, byte[] credentialId, string rpId, byte[] salt, byte[] hmacSecretOutput, string? label)
    {
        var kek = HKDF.DeriveKey(HashAlgorithmName.SHA256, hmacSecretOutput, 32, salt: null, info: Encoding.ASCII.GetBytes("warden/v2/fido2-kek"));
        try
        {
            var slot = WrapWithKek(SlotType.Fido2, vmk, kek, label);
            slot.CredentialId = credentialId;
            slot.RpId = rpId;
            slot.Salt = salt;
            return slot;
        }
        finally { CryptographicOperations.ZeroMemory(kek); }
    }

    public static byte[] UnwrapFido2(KeySlot slot, byte[] hmacSecretOutput)
    {
        var kek = HKDF.DeriveKey(HashAlgorithmName.SHA256, hmacSecretOutput, 32, salt: null, info: Encoding.ASCII.GetBytes("warden/v2/fido2-kek"));
        try { return UnwrapWithKek(slot, kek); }
        finally { CryptographicOperations.ZeroMemory(kek); }
    }

    // ----- tpm (wrap produced/consumed by the platform layer) -----

    public static KeySlot NewOpaque(string type, byte[] wrap, string keyName, string? label = null)
        => new() { Type = type, Wrap = wrap, KeyName = keyName, Label = label };

    private static string WrongSecretMessage(string type) => type switch
    {
        SlotType.Passphrase => "Wrong passphrase.",
        SlotType.Recovery => "That recovery key does not open this vault.",
        SlotType.Fido2 => "This security key does not open this vault.",
        _ => "Could not unlock with that method.",
    };
}
