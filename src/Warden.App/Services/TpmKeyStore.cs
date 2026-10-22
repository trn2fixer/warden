using System.Security.Cryptography;
using System.Text;
using Warden.Core;

namespace Warden.App.Services;

/// <summary>
/// "PIN for this PC": the vault master key is wrapped with RSA-OAEP under a non-exportable RSA-2048 key that lives
/// in this machine's TPM (Microsoft Platform Crypto Provider), protected by a PIN the TPM itself checks.
///
/// Why this is stronger than a passphrase of the same length: the key material never leaves the chip, the wrap is
/// useless on any other machine, and the TPM's dictionary-attack lockout (32 failures, then a long timeout) throttles
/// guessing in hardware, so a 6-digit PIN is not brute-forceable the way a 6-digit passphrase would be.
/// </summary>
public static class TpmKeyStore
{
    private static readonly CngProvider Pcp = new("Microsoft Platform Crypto Provider");
    private const int NtePerm = unchecked((int)0x80090010);            // wrong PIN
    private const int NteSilentContext = unchecked((int)0x80090022);   // PIN missing while silent
    private static readonly Lazy<bool> Available = new(Probe);

    public static bool IsAvailable => Available.Value;

    // In-process throttle so a typo storm cannot walk the TPM into its 24-hour lockout.
    private static int _failures;
    private static DateTime _cooldownUntil = DateTime.MinValue;
    public static TimeSpan CooldownRemaining => _cooldownUntil > DateTime.UtcNow ? _cooldownUntil - DateTime.UtcNow : TimeSpan.Zero;

    private static bool Probe()
    {
        try
        {
            // Existence check of a random name touches the provider without creating anything.
            CngKey.Exists("warden-probe-" + Guid.NewGuid().ToString("N"), Pcp, CngKeyOpenOptions.Silent);
            return true;
        }
        catch (CryptographicException) { return false; }
        catch (PlatformNotSupportedException) { return false; }
    }

    /// <summary>Creates a fresh TPM key with the PIN as its authorization value and wraps the VMK under it. Takes a few seconds.</summary>
    public static KeySlot CreateSlot(byte[] vmk, byte[] pinUtf16)
    {
        var keyName = "Warden-" + Guid.NewGuid().ToString("N");
        var parameters = new CngKeyCreationParameters
        {
            Provider = Pcp,
            ExportPolicy = CngExportPolicies.None,
            KeyUsage = CngKeyUsages.Decryption,
            KeyCreationOptions = CngKeyCreationOptions.None,
        };
        parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(2048), CngPropertyOptions.None));
        parameters.Parameters.Add(PinProperty(pinUtf16));

        using var key = CngKey.Create(CngAlgorithm.Rsa, keyName, parameters);
        using var rsa = new RSACng(key);
        var wrap = rsa.Encrypt(vmk, RSAEncryptionPadding.OaepSHA256);
        return KeySlots.NewOpaque(SlotType.Tpm, wrap, keyName, Environment.MachineName);
    }

    /// <summary>True when the slot's TPM key exists on this machine for this Windows user.</summary>
    public static bool UsableHere(KeySlot slot)
    {
        if (!IsAvailable || string.IsNullOrEmpty(slot.KeyName)) return false;
        try { return CngKey.Exists(slot.KeyName, Pcp, CngKeyOpenOptions.Silent); }
        catch (CryptographicException) { return false; }
    }

    public static byte[] Unwrap(KeySlot slot, byte[] pinUtf16)
    {
        if (CooldownRemaining > TimeSpan.Zero)
            throw new VaultDecryptException($"Too many wrong PINs. Try again in {Math.Ceiling(CooldownRemaining.TotalSeconds)} seconds, or use another method.");
        if (!UsableHere(slot))
            throw new VaultDecryptException("This PIN was set up on a different PC or Windows account. Use your recovery key or passphrase here.");

        try
        {
            using var key = CngKey.Open(slot.KeyName!, Pcp, CngKeyOpenOptions.Silent);
            key.SetProperty(PinProperty(pinUtf16));
            using var rsa = new RSACng(key);
            var vmk = rsa.Decrypt(slot.Wrap, RSAEncryptionPadding.OaepSHA256);
            _failures = 0;
            return vmk;
        }
        catch (CryptographicException ex) when (ex.HResult is NtePerm or NteSilentContext)
        {
            if (++_failures >= 5)
            {
                _failures = 0;
                _cooldownUntil = DateTime.UtcNow.AddSeconds(30);
            }
            throw new VaultDecryptException("Wrong PIN.");
        }
        catch (CryptographicException ex)
        {
            throw new VaultDecryptException("The TPM refused the request: " + ex.Message);
        }
    }

    /// <summary>Removes the TPM key behind a slot. Best effort: the wrap is useless without it anyway.</summary>
    public static void Delete(KeySlot slot)
    {
        if (string.IsNullOrEmpty(slot.KeyName)) return;
        try
        {
            if (CngKey.Exists(slot.KeyName, Pcp, CngKeyOpenOptions.Silent))
                CngKey.Open(slot.KeyName, Pcp, CngKeyOpenOptions.Silent).Delete();
        }
        catch (CryptographicException) { /* already gone or not ours */ }
    }

    private static CngProperty PinProperty(byte[] pinUtf16)
    {
        // NCRYPT_PIN_PROPERTY wants a NUL-terminated UTF-16 string.
        var buffer = new byte[pinUtf16.Length + 2];
        pinUtf16.CopyTo(buffer, 0);
        return new CngProperty("SmartCardPin", buffer, CngPropertyOptions.None);
    }

    public static byte[] PinBytes(System.Security.SecureString pin)
    {
        var utf8 = Passphrase.ToUtf8(pin);
        try { return Encoding.Convert(Encoding.UTF8, Encoding.Unicode, utf8); }
        finally { CryptographicOperations.ZeroMemory(utf8); }
    }

    public static string? PinWeakness(System.Security.SecureString pin)
        => pin.Length < 6 ? "Use at least 6 digits or characters." : null;
}
