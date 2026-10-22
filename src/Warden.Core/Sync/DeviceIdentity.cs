using System.Security.Cryptography;
using System.Text;
using Sodium;

namespace Warden.Core.Sync;

/// <summary>
/// One device's keys for device-trust sync: an Ed25519 pair that signs requests and an X25519 pair that
/// receives the vault key (sealed boxes). The device id is SHA-256 of the signing public key.
/// </summary>
public sealed class DeviceIdentity : IDisposable
{
    public string Name { get; }
    public byte[] SignPrivateKey { get; private set; }
    public byte[] SignPublicKey { get; }
    public byte[] BoxPrivateKey { get; private set; }
    public byte[] BoxPublicKey { get; }
    public string DeviceId { get; }

    public DeviceIdentity(string name, byte[] signPriv, byte[] signPub, byte[] boxPriv, byte[] boxPub)
    {
        if (signPriv.Length != 64 || signPub.Length != 32 || boxPriv.Length != 32 || boxPub.Length != 32)
            throw new ArgumentException("Malformed device keys.");
        Name = name;
        SignPrivateKey = signPriv;
        SignPublicKey = signPub;
        BoxPrivateKey = boxPriv;
        BoxPublicKey = boxPub;
        DeviceId = Convert.ToHexString(SHA256.HashData(signPub)).ToLowerInvariant();
    }

    public static DeviceIdentity Generate(string name)
    {
        using var sign = PublicKeyAuth.GenerateKeyPair();
        using var box = PublicKeyBox.GenerateKeyPair();
        return new DeviceIdentity(name, (byte[])sign.PrivateKey.Clone(), (byte[])sign.PublicKey.Clone(),
            (byte[])box.PrivateKey.Clone(), (byte[])box.PublicKey.Clone());
    }

    /// <summary>
    /// The recovery identity is derived from the vault's paper recovery key, so the same 35 characters
    /// that open the local vault can also rejoin the sync account from a blank PC.
    /// </summary>
    public static DeviceIdentity FromRecoveryKey(byte[] recoveryKey)
    {
        var signSeed = HKDF.DeriveKey(HashAlgorithmName.SHA256, recoveryKey, 32, salt: null, info: Encoding.ASCII.GetBytes("warden/v2/sync-recovery/sign"));
        var boxPriv = HKDF.DeriveKey(HashAlgorithmName.SHA256, recoveryKey, 32, salt: null, info: Encoding.ASCII.GetBytes("warden/v2/sync-recovery/box"));
        try
        {
            using var sign = PublicKeyAuth.GenerateKeyPair(signSeed);
            using var box = PublicKeyBox.GenerateKeyPair(boxPriv);
            return new DeviceIdentity("recovery", (byte[])sign.PrivateKey.Clone(), (byte[])sign.PublicKey.Clone(),
                (byte[])box.PrivateKey.Clone(), (byte[])box.PublicKey.Clone());
        }
        finally { CryptographicOperations.ZeroMemory(signSeed); }
    }

    /// <summary>Public halves only (what gets stored in the vault header so other devices can wrap keys for recovery).</summary>
    public static (byte[] SignPub, byte[] BoxPub) RecoveryPublicKeys(byte[] recoveryKey)
    {
        using var id = FromRecoveryKey(recoveryKey);
        return ((byte[])id.SignPublicKey.Clone(), (byte[])id.BoxPublicKey.Clone());
    }

    public byte[] Sign(byte[] message) => PublicKeyAuth.SignDetached(message, SignPrivateKey);

    /// <summary>Encrypts a key for a recipient so that only its X25519 private key can open it (anonymous sender).</summary>
    public static byte[] Seal(byte[] plaintext, byte[] recipientBoxPub) => SealedPublicKeyBox.Create(plaintext, recipientBoxPub);

    public byte[] Unseal(byte[] sealedBox)
    {
        try { return SealedPublicKeyBox.Open(sealedBox, BoxPrivateKey, BoxPublicKey); }
        catch (CryptographicException) { throw new SyncException("The sealed key could not be opened with this device's key."); }
    }

    /// <summary>
    /// Short authentication string shared by two devices that each know the other's X25519 public key.
    /// Both compute X25519(my private, their public), which is the same secret, so a server that swapped a
    /// key would make the two screens disagree.
    /// </summary>
    public string Sas(byte[] peerBoxPub)
    {
        var shared = ScalarMult.Mult(BoxPrivateKey, peerBoxPub);
        try
        {
            var (a, b) = CompareBytes(BoxPublicKey, peerBoxPub) <= 0 ? (BoxPublicKey, peerBoxPub) : (peerBoxPub, BoxPublicKey);
            var info = new byte[14 + 64];
            Encoding.ASCII.GetBytes("warden/v2/sas|").CopyTo(info, 0);
            a.CopyTo(info, 14);
            b.CopyTo(info, 46);
            var digest = HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, 4, salt: null, info: info);
            uint n = ((uint)digest[0] << 24 | (uint)digest[1] << 16 | (uint)digest[2] << 8 | digest[3]) % 1_000_000u;
            var s = n.ToString("D6");
            return s[..3] + " " + s[3..];
        }
        finally { CryptographicOperations.ZeroMemory(shared); }
    }

    private static int CompareBytes(byte[] x, byte[] y)
    {
        for (int i = 0; i < Math.Min(x.Length, y.Length); i++)
            if (x[i] != y[i]) return x[i] - y[i];
        return x.Length - y.Length;
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(SignPrivateKey);
        CryptographicOperations.ZeroMemory(BoxPrivateKey);
        SignPrivateKey = BoxPrivateKey = Array.Empty<byte>();
    }
}
