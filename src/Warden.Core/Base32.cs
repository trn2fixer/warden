using System.Text;

namespace Warden.Core;

/// <summary>RFC 4648 Base32 (the alphabet every authenticator uses for shared secrets).</summary>
public static class Base32
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    /// <summary>Encodes bytes without padding.</summary>
    public static string Encode(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return string.Empty;
        var sb = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0, bits = 0;
        foreach (var b in data)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                bits -= 5;
                sb.Append(Alphabet[(buffer >> bits) & 0x1F]);
            }
        }
        if (bits > 0) sb.Append(Alphabet[(buffer << (5 - bits)) & 0x1F]);
        return sb.ToString();
    }

    /// <summary>
    /// Decodes Base32. Tolerates lowercase, whitespace, hyphens and trailing '=' padding,
    /// because secrets are copy-pasted from every kind of setup page.
    /// </summary>
    public static byte[] Decode(string text)
    {
        if (!TryDecode(text, out var result)) throw new FormatException("Invalid Base32 text.");
        return result;
    }

    public static bool TryDecode(string? text, out byte[] result)
    {
        result = Array.Empty<byte>();
        if (text is null) return false;

        var clean = new StringBuilder(text.Length);
        foreach (var ch in text)
        {
            if (ch == ' ' || ch == '-' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '=') continue;
            clean.Append(char.ToUpperInvariant(ch));
        }
        if (clean.Length == 0) return true;

        var output = new List<byte>(clean.Length * 5 / 8);
        int buffer = 0, bits = 0;
        foreach (var ch in clean.ToString())
        {
            int value = ch switch
            {
                >= 'A' and <= 'Z' => ch - 'A',
                >= '2' and <= '7' => ch - '2' + 26,
                // Common typos: people read 0/1/8 off a screen where O/I/B was meant.
                '0' => 'O' - 'A',
                '1' => 'I' - 'A',
                '8' => 'B' - 'A',
                _ => -1,
            };
            if (value < 0) return false;
            buffer = (buffer << 5) | value;
            bits += 5;
            if (bits >= 8)
            {
                bits -= 8;
                output.Add((byte)((buffer >> bits) & 0xFF));
            }
        }
        result = output.ToArray();
        return true;
    }
}
