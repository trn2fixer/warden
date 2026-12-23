using System.Security.Cryptography;

namespace Warden.Core;

public enum OtpAlgorithm { Sha1, Sha256, Sha512 }
/// <summary>Steam is TOTP (SHA-1, 30 s) with Steam Guard's own 5-character alphabet instead of digits.</summary>
public enum OtpType { Totp, Hotp, Steam }

/// <summary>RFC 4226 (HOTP) and RFC 6238 (TOTP) one-time passwords, plus Steam Guard's variant.</summary>
public static class Totp
{
    public const int DefaultDigits = 6;
    public const int DefaultPeriod = 30;
    public const int SteamDigits = 5;
    public const int SteamPeriod = 30;
    private const string SteamAlphabet = "23456789BCDFGHJKMNPQRTVWXY";

    /// <summary>Computes the TOTP code for the given Unix time (seconds).</summary>
    public static string Compute(ReadOnlySpan<byte> secret, long unixSeconds, int digits = DefaultDigits,
        int period = DefaultPeriod, OtpAlgorithm algorithm = OtpAlgorithm.Sha1)
    {
        if (period <= 0) throw new ArgumentOutOfRangeException(nameof(period));
        long counter = (long)Math.Floor(unixSeconds / (double)period);
        return Hotp(secret, counter, digits, algorithm);
    }

    public static string ComputeNow(ReadOnlySpan<byte> secret, int digits = DefaultDigits,
        int period = DefaultPeriod, OtpAlgorithm algorithm = OtpAlgorithm.Sha1)
        => Compute(secret, DateTimeOffset.UtcNow.ToUnixTimeSeconds(), digits, period, algorithm);

    /// <summary>Seconds until the current code rolls over.</summary>
    public static int SecondsRemaining(long unixSeconds, int period = DefaultPeriod)
        => period - (int)(((unixSeconds % period) + period) % period);

    /// <summary>RFC 4226 HOTP: HMAC over the big-endian counter, dynamic truncation, modulo 10^digits.</summary>
    public static string Hotp(ReadOnlySpan<byte> secret, long counter, int digits = DefaultDigits,
        OtpAlgorithm algorithm = OtpAlgorithm.Sha1)
    {
        if (digits is < 4 or > 10) throw new ArgumentOutOfRangeException(nameof(digits), "Digits must be 4..10.");

        long modulus = 1;
        for (int i = 0; i < digits; i++) modulus *= 10;
        long code = Truncate(secret, counter, algorithm) % modulus;
        return code.ToString().PadLeft(digits, '0');
    }

    /// <summary>
    /// Steam Guard code: the TOTP value (SHA-1, 30-second step) written as five characters of Steam's
    /// 26-letter alphabet, least significant first.
    /// </summary>
    public static string Steam(ReadOnlySpan<byte> secret, long unixSeconds)
    {
        long counter = (long)Math.Floor(unixSeconds / (double)SteamPeriod);
        int value = Truncate(secret, counter, OtpAlgorithm.Sha1);
        Span<char> chars = stackalloc char[SteamDigits];
        for (int i = 0; i < SteamDigits; i++)
        {
            chars[i] = SteamAlphabet[value % SteamAlphabet.Length];
            value /= SteamAlphabet.Length;
        }
        return new string(chars);
    }

    /// <summary>RFC 4226 section 5.3: HMAC over the big-endian counter, then the 31-bit dynamic truncation.</summary>
    private static int Truncate(ReadOnlySpan<byte> secret, long counter, OtpAlgorithm algorithm)
    {
        if (secret.IsEmpty) throw new ArgumentException("Secret is empty.", nameof(secret));

        Span<byte> counterBytes = stackalloc byte[8];
        for (int i = 7; i >= 0; i--)
        {
            counterBytes[i] = (byte)(counter & 0xFF);
            counter >>= 8;
        }

        Span<byte> mac = stackalloc byte[64];
        int macLen = algorithm switch
        {
            OtpAlgorithm.Sha1 => HMACSHA1.HashData(secret, counterBytes, mac),
            OtpAlgorithm.Sha256 => HMACSHA256.HashData(secret, counterBytes, mac),
            OtpAlgorithm.Sha512 => HMACSHA512.HashData(secret, counterBytes, mac),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
        };

        int offset = mac[macLen - 1] & 0x0F;
        int binary = ((mac[offset] & 0x7F) << 24)
                   | ((mac[offset + 1] & 0xFF) << 16)
                   | ((mac[offset + 2] & 0xFF) << 8)
                   | (mac[offset + 3] & 0xFF);

        CryptographicOperations.ZeroMemory(mac);
        return binary;
    }

    /// <summary>"123456" -> "123 456", "12345678" -> "1234 5678". Display only. Five-character codes stay whole.</summary>
    public static string Group(string code)
    {
        if (code.Length <= 5) return code;
        int half = code.Length / 2;
        return code[..half] + " " + code[half..];
    }
}
