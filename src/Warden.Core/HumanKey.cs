using System.Security.Cryptography;
using System.Text;
using Sodium;

namespace Warden.Core;

/// <summary>
/// A 160-bit random secret a person can write down: 7 groups of 5 Base32 characters, the last three of
/// which are a checksum (XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX). Used for recovery keys and sync account keys.
/// </summary>
public static class HumanKey
{
    public const int Bytes = 20;
    private const int KeyChars = 32;   // 20 bytes * 8 / 5
    private const int CheckChars = 3;
    public const int TotalChars = KeyChars + CheckChars;

    public static byte[] Generate() => RandomNumberGenerator.GetBytes(Bytes);

    public static string Format(byte[] raw)
    {
        if (raw.Length != Bytes) throw new ArgumentException($"Key must be {Bytes} bytes.", nameof(raw));
        var text = Base32.Encode(raw) + Checksum(raw);
        var sb = new StringBuilder(text.Length + 6);
        for (int i = 0; i < text.Length; i++)
        {
            if (i > 0 && i % 5 == 0) sb.Append('-');
            sb.Append(text[i]);
        }
        return sb.ToString();
    }

    public static bool TryParse(string? text, out byte[] raw, out string error)
    {
        raw = Array.Empty<byte>();
        error = string.Empty;
        if (string.IsNullOrWhiteSpace(text)) { error = "Enter the key."; return false; }

        var clean = new string(text.Where(c => !char.IsWhiteSpace(c) && c != '-').Select(char.ToUpperInvariant).ToArray());
        if (clean.Length != TotalChars)
        {
            error = $"A key is {TotalChars} characters (7 groups of 5). This one has {clean.Length}.";
            return false;
        }
        if (!Base32.TryDecode(clean[..KeyChars], out var decoded) || decoded.Length != Bytes)
        {
            error = "The key contains characters that are not valid.";
            return false;
        }
        if (!string.Equals(Checksum(decoded), clean[KeyChars..], StringComparison.Ordinal))
        {
            CryptographicOperations.ZeroMemory(decoded);
            error = "Checksum does not match. One or more characters are mistyped.";
            return false;
        }
        raw = decoded;
        return true;
    }

    private static string Checksum(byte[] raw) => Base32.Encode(GenericHash.Hash(raw, null, 32))[..CheckChars];
}
