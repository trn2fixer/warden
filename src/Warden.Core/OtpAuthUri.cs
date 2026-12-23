using System.Web;

namespace Warden.Core;

/// <summary>
/// Parses and builds otpauth:// URIs, the format inside every "scan this QR code" setup page.
/// otpauth://totp/Issuer:account?secret=BASE32&amp;issuer=Issuer&amp;algorithm=SHA1&amp;digits=6&amp;period=30
/// </summary>
public static class OtpAuthUri
{
    public static bool TryParse(string? text, out OtpEntry entry, out string error)
    {
        entry = new OtpEntry();
        error = string.Empty;
        if (string.IsNullOrWhiteSpace(text)) { error = "Empty URI."; return false; }
        text = text.Trim();

        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) ||
            !uri.Scheme.Equals("otpauth", StringComparison.OrdinalIgnoreCase))
        {
            error = "Not an otpauth:// URI.";
            return false;
        }

        var type = uri.Host.ToLowerInvariant();
        if (type == "totp") entry.Type = OtpType.Totp;
        else if (type == "hotp") entry.Type = OtpType.Hotp;
        else if (type == "steam") entry.Type = OtpType.Steam;
        else { error = $"Unsupported type '{uri.Host}'. Only totp, hotp and steam are supported."; return false; }

        // Path is "/Issuer:account" or "/account". Decode %xx and '+' is NOT a space here, so use UnescapeDataString.
        var label = Uri.UnescapeDataString(uri.AbsolutePath.TrimStart('/'));
        var query = HttpUtility.ParseQueryString(uri.Query);

        // Some apps write Steam Guard entries as totp with an encoder hint.
        if (entry.Type == OtpType.Totp && string.Equals(query["encoder"], "steam", StringComparison.OrdinalIgnoreCase))
            entry.Type = OtpType.Steam;

        var secretText = query["secret"];
        if (!Base32.TryDecode(secretText, out var secret) || secret.Length == 0)
        {
            error = "Missing or invalid secret.";
            return false;
        }
        entry.Secret = secret;

        var colon = label.IndexOf(':');
        if (colon >= 0)
        {
            entry.Issuer = label[..colon].Trim();
            entry.Label = label[(colon + 1)..].Trim();
        }
        else
        {
            entry.Label = label.Trim();
        }
        var issuerParam = query["issuer"];
        if (!string.IsNullOrWhiteSpace(issuerParam)) entry.Issuer = issuerParam.Trim();

        var algo = query["algorithm"]?.ToUpperInvariant().Replace("-", "");
        entry.Algorithm = algo switch
        {
            null or "" or "SHA1" => OtpAlgorithm.Sha1,
            "SHA256" => OtpAlgorithm.Sha256,
            "SHA512" => OtpAlgorithm.Sha512,
            _ => OtpAlgorithm.Sha1,
        };
        if (algo is not (null or "" or "SHA1" or "SHA256" or "SHA512"))
        {
            error = $"Unsupported algorithm '{query["algorithm"]}'.";
            return false;
        }

        if (query["digits"] is { } d)
        {
            if (!int.TryParse(d, out var digits) || digits is < 4 or > 10) { error = "Invalid digits."; return false; }
            entry.Digits = digits;
        }
        if (query["period"] is { } p)
        {
            if (!int.TryParse(p, out var period) || period is < 5 or > 300) { error = "Invalid period."; return false; }
            entry.Period = period;
        }
        if (entry.Type == OtpType.Hotp)
        {
            if (!long.TryParse(query["counter"] ?? "0", out var counter) || counter < 0) { error = "Invalid counter."; return false; }
            entry.Counter = counter;
        }
        if (entry.Type == OtpType.Steam)
        {
            // Steam Guard has one fixed shape; whatever the link says about digits or period does not apply.
            entry.Algorithm = OtpAlgorithm.Sha1;
            entry.Digits = Totp.SteamDigits;
            entry.Period = Totp.SteamPeriod;
        }

        try { entry.Validate(); }
        catch (InvalidOperationException ex) { error = ex.Message; return false; }
        return true;
    }

    public static string Build(OtpEntry e)
    {
        var type = e.Type switch { OtpType.Hotp => "hotp", OtpType.Steam => "steam", _ => "totp" };
        var label = string.IsNullOrWhiteSpace(e.Issuer)
            ? Uri.EscapeDataString(e.Label)
            : Uri.EscapeDataString(e.Issuer) + ":" + Uri.EscapeDataString(e.Label);

        var q = new List<string> { "secret=" + Base32.Encode(e.Secret) };
        if (!string.IsNullOrWhiteSpace(e.Issuer)) q.Add("issuer=" + Uri.EscapeDataString(e.Issuer));
        q.Add("algorithm=" + e.Algorithm switch
        {
            OtpAlgorithm.Sha256 => "SHA256",
            OtpAlgorithm.Sha512 => "SHA512",
            _ => "SHA1",
        });
        q.Add("digits=" + e.Digits);
        if (e.Type == OtpType.Hotp) q.Add("counter=" + e.Counter);
        else q.Add("period=" + e.Period);

        return $"otpauth://{type}/{label}?{string.Join("&", q)}";
    }
}
