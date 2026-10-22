using System.Runtime.InteropServices;
using System.Security;
using System.Text;

namespace Warden.App.Services;

public static class Passphrase
{
    public const int MinimumLength = 12;

    /// <summary>SecureString → UTF-8 bytes without an intermediate managed string. Caller zeroes the result.</summary>
    public static byte[] ToUtf8(SecureString secure)
    {
        if (secure.Length == 0) return Array.Empty<byte>();
        var bstr = Marshal.SecureStringToBSTR(secure);
        try
        {
            var chars = new char[secure.Length];
            Marshal.Copy(bstr, chars, 0, chars.Length);
            try { return Encoding.UTF8.GetBytes(chars); }
            finally { Array.Clear(chars); }
        }
        finally
        {
            Marshal.ZeroFreeBSTR(bstr);
        }
    }

    public static bool Equal(SecureString a, SecureString b)
    {
        var x = ToUtf8(a);
        var y = ToUtf8(b);
        try { return System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(x, y); }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(x);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(y);
        }
    }

    /// <summary>Returns null when acceptable, otherwise a short reason.</summary>
    public static string? Weakness(SecureString secure)
    {
        if (secure.Length < MinimumLength) return $"Use at least {MinimumLength} characters. A few unrelated words works well.";
        return null;
    }
}
