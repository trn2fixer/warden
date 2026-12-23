using System.Text.Json;
using System.Text.RegularExpressions;

namespace Warden.Core.Import;

/// <summary>What an import found. Problems lists accounts that were skipped and why (never a secret).</summary>
public sealed record ImportResult(string Source, List<OtpEntry> Entries, List<string> Problems)
{
    /// <summary>Extra guidance for the user, e.g. "this is part 1 of 3".</summary>
    public string? Note { get; init; }
}

/// <summary>
/// Reads accounts exported by other authenticators. The format is detected from the content:
/// Google Authenticator export links, plain otpauth:// links (Ente Auth, Aegis "URI" export and most others),
/// and the unencrypted JSON exports of Aegis, 2FAS, Bitwarden, FreeOTP+, andOTP and Raivo.
/// Encrypted exports are recognised and refused with a message that says how to export without a password.
/// </summary>
public static partial class OtpImport
{
    /// <summary>Largest text we are willing to parse. A real export of hundreds of accounts is well under 1 MB.</summary>
    public const int MaxChars = 8 * 1024 * 1024;
    private const int MaxEntries = 5000;

    [GeneratedRegex(@"otpauth(?:-migration)?://[^\s""'<>]+", RegexOptions.IgnoreCase)]
    private static partial Regex UriPattern();

    public static bool TryParse(string? text, out ImportResult result, out string error)
    {
        result = new ImportResult(string.Empty, new List<OtpEntry>(), new List<string>());
        error = string.Empty;
        if (string.IsNullOrWhiteSpace(text)) { error = "The file is empty."; return false; }
        if (text.Length > MaxChars) { error = "The file is too large to be an authenticator export."; return false; }
        text = text.Trim().TrimStart('\uFEFF').TrimStart();
        if (text.Length == 0) { error = "The file is empty."; return false; }

        if (text[0] is '{' or '[')
        {
            JsonDocument doc;
            try { doc = JsonDocument.Parse(text, new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip }); }
            catch (JsonException) { error = "The file looks like JSON but could not be read. It may be cut off or encrypted."; return false; }
            using (doc)
            {
                if (!TryParseJson(doc.RootElement, out result, out error)) return false;
            }
        }
        else
        {
            result = ParseLines(text.Split('\n'));
        }

        if (result.Entries.Count > MaxEntries) { error = "The file holds more accounts than Warden will import at once."; return false; }
        if (result.Entries.Count == 0)
        {
            error = result.Problems.Count > 0
                ? "No account could be imported. " + result.Problems[0]
                : "No accounts found. Warden reads Google Authenticator export codes, otpauth:// links, and unencrypted exports from Aegis, 2FAS, Bitwarden, FreeOTP+, andOTP and Raivo.";
            return false;
        }
        return true;
    }

    /// <summary>
    /// Reads otpauth:// and otpauth-migration:// links, one per line or embedded in other text.
    /// Also used for the texts of QR codes found on screen or in a picture.
    /// </summary>
    public static ImportResult ParseLines(IEnumerable<string> lines)
    {
        var entries = new List<OtpEntry>();
        var problems = new List<string>();
        bool google = false, plain = false;
        int batchSize = 1;
        var batchesSeen = new SortedSet<int>();

        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim().Trim('"', '\'', ',', ';');
            if (line.Length == 0 || line[0] == '#') continue;

            IEnumerable<string> candidates =
                line.StartsWith("otpauth", StringComparison.OrdinalIgnoreCase) && line.Contains("://", StringComparison.Ordinal)
                    ? new[] { line }
                    : UriPattern().Matches(line).Select(m => m.Value);

            foreach (var candidate in candidates)
            {
                if (GoogleMigration.IsMigrationUri(candidate))
                {
                    if (GoogleMigration.TryParse(candidate, out var batch, out var migrationError))
                    {
                        google = true;
                        entries.AddRange(batch.Entries);
                        problems.AddRange(batch.Problems);
                        batchSize = Math.Max(batchSize, batch.BatchSize);
                        batchesSeen.Add(batch.BatchIndex);
                    }
                    else problems.Add(migrationError);
                }
                else if (OtpAuthUri.TryParse(candidate, out var entry, out var uriError))
                {
                    plain = true;
                    entries.Add(entry);
                }
                else problems.Add("A link was skipped: " + uriError);
            }
        }

        var source = google && !plain ? "Google Authenticator" : google ? "Google Authenticator and otpauth links" : "otpauth links";
        string? note = null;
        if (google && batchSize > 1 && batchesSeen.Count < batchSize)
        {
            var missing = Enumerable.Range(0, batchSize).Where(i => !batchesSeen.Contains(i)).Select(i => (i + 1).ToString());
            note = $"Google Authenticator split this export over {batchSize} QR codes. Still to import: code {string.Join(", ", missing)}.";
        }
        return new ImportResult(source, entries, problems) { Note = note };
    }

    /// <summary>
    /// Splits <paramref name="incoming"/> into accounts that are new and ones the vault already has
    /// (same secret and same kind of code), so importing twice does not double every row.
    /// </summary>
    public static (List<OtpEntry> New, int Duplicates) WithoutDuplicates(IEnumerable<OtpEntry> existing, IEnumerable<OtpEntry> incoming)
    {
        var known = existing.Where(e => !e.Deleted && e.Secret.Length > 0).ToList();
        var fresh = new List<OtpEntry>();
        int duplicates = 0;
        foreach (var candidate in incoming)
        {
            if (known.Any(candidate.SameCodesAs) || fresh.Any(candidate.SameCodesAs)) duplicates++;
            else fresh.Add(candidate);
        }
        return (fresh, duplicates);
    }

    // ---------------- JSON formats ----------------

    private static bool TryParseJson(JsonElement root, out ImportResult result, out string error)
    {
        result = new ImportResult(string.Empty, new List<OtpEntry>(), new List<string>());
        error = string.Empty;
        var entries = new List<OtpEntry>();
        var problems = new List<string>();

        if (root.ValueKind == JsonValueKind.Array)
        {
            ReadGenericList(root, entries, problems);
            result = new ImportResult("JSON list", entries, problems);
            return true;
        }
        if (root.ValueKind != JsonValueKind.Object) { error = "Unrecognised JSON file."; return false; }

        // Aegis: { "version":1, "header":{...}, "db": { "entries":[...] } }; an encrypted vault has "db" as a string.
        if (root.TryGetProperty("db", out var db) && root.TryGetProperty("header", out _))
        {
            if (db.ValueKind == JsonValueKind.String)
            {
                error = "This Aegis export is encrypted. In Aegis choose Settings, Import & Export, Export, turn off \"Encrypt the vault\", then import that file here and delete it afterwards.";
                return false;
            }
            if (db.ValueKind == JsonValueKind.Object && db.TryGetProperty("entries", out var aegisEntries) && aegisEntries.ValueKind == JsonValueKind.Array)
            {
                foreach (var e in aegisEntries.EnumerateArray())
                {
                    if (e.ValueKind != JsonValueKind.Object) continue;
                    var info = e.TryGetProperty("info", out var i) && i.ValueKind == JsonValueKind.Object ? i : default;
                    Add(entries, problems, Str(e, "issuer"), Str(e, "name"), Secret32(info, "secret"), Str(e, "type"),
                        Str(info, "algo"), Int(info, "digits"), Int(info, "period"), Int(info, "counter"), Bool(e, "favorite"));
                }
                result = new ImportResult("Aegis", entries, problems);
                return true;
            }
        }

        // 2FAS: { "services":[ { "name", "secret", "otp": {...} } ], "schemaVersion": n }; encrypted has "servicesEncrypted".
        if (root.TryGetProperty("servicesEncrypted", out var enc) && enc.ValueKind == JsonValueKind.String && enc.GetString()!.Length > 0)
        {
            error = "This 2FAS backup is protected with a password. In 2FAS choose Settings, 2FAS Backup, Export, leave the password off, then import that file here and delete it afterwards.";
            return false;
        }
        if (root.TryGetProperty("services", out var services) && services.ValueKind == JsonValueKind.Array)
        {
            foreach (var s in services.EnumerateArray())
            {
                if (s.ValueKind != JsonValueKind.Object) continue;
                var otp = s.TryGetProperty("otp", out var o) && o.ValueKind == JsonValueKind.Object ? o : default;
                var issuer = FirstNonEmpty(Str(otp, "issuer"), Str(s, "name"));
                var label = StripIssuerPrefix(FirstNonEmpty(Str(otp, "account"), Str(otp, "label")), issuer);
                Add(entries, problems, issuer, label, Secret32(s, "secret"), Str(otp, "tokenType"),
                    Str(otp, "algorithm"), Int(otp, "digits"), Int(otp, "period"), Int(otp, "counter"));
            }
            result = new ImportResult("2FAS", entries, problems);
            return true;
        }

        // Bitwarden: { "encrypted": false, "items":[ { "name", "login": { "username", "totp" } } ] }
        if (root.TryGetProperty("items", out var items) && items.ValueKind == JsonValueKind.Array)
        {
            if (Bool(root, "encrypted"))
            {
                error = "This Bitwarden export is encrypted. Export again from Bitwarden with file format \".json\" (not \".json (Encrypted)\"), import that file here and delete it afterwards.";
                return false;
            }
            foreach (var item in items.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object) continue;
                var login = item.TryGetProperty("login", out var l) && l.ValueKind == JsonValueKind.Object ? l : default;
                var totp = Str(login, "totp")?.Trim();
                if (string.IsNullOrEmpty(totp)) continue;   // most vault items have no authenticator key
                var name = Str(item, "name");
                var user = Str(login, "username");
                if (totp.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase))
                {
                    if (OtpAuthUri.TryParse(totp, out var parsed, out var uriError))
                    {
                        if (string.IsNullOrWhiteSpace(parsed.Issuer)) parsed.Issuer = name?.Trim() ?? string.Empty;
                        if (string.IsNullOrWhiteSpace(parsed.Label)) parsed.Label = user?.Trim() ?? string.Empty;
                        entries.Add(parsed);
                    }
                    else problems.Add($"{name ?? "An item"}: {uriError}");
                }
                else if (totp.StartsWith("steam://", StringComparison.OrdinalIgnoreCase))
                    Add(entries, problems, name, user, Decode32(totp[8..]), "steam", null, null, null, null);
                else
                    Add(entries, problems, name, user, Decode32(totp), "totp", null, null, null, null);
            }
            result = new ImportResult("Bitwarden", entries, problems);
            return true;
        }

        // FreeOTP+: { "tokens":[ { "algo","counter","digits","issuerExt","label","period","secret":[signed bytes],"type" } ] }
        if (root.TryGetProperty("tokens", out var tokens) && tokens.ValueKind == JsonValueKind.Array)
        {
            foreach (var t in tokens.EnumerateArray())
            {
                if (t.ValueKind != JsonValueKind.Object) continue;
                byte[]? secret = null;
                if (t.TryGetProperty("secret", out var sec))
                {
                    if (sec.ValueKind == JsonValueKind.Array)
                    {
                        var bytes = new List<byte>();
                        foreach (var b in sec.EnumerateArray())
                            if (b.ValueKind == JsonValueKind.Number && b.TryGetInt32(out var v) && v is >= -128 and <= 255) bytes.Add(unchecked((byte)v));
                        secret = bytes.ToArray();
                    }
                    else if (sec.ValueKind == JsonValueKind.String) secret = Decode32(sec.GetString());
                }
                Add(entries, problems, FirstNonEmpty(Str(t, "issuerExt"), Str(t, "issuerInt")), Str(t, "label"), secret, Str(t, "type"),
                    Str(t, "algo"), Int(t, "digits"), Int(t, "period"), Int(t, "counter"));
            }
            result = new ImportResult("FreeOTP+", entries, problems);
            return true;
        }

        error = "Unrecognised JSON file. Warden reads unencrypted exports from Aegis, 2FAS, Bitwarden, FreeOTP+, andOTP and Raivo.";
        return false;
    }

    /// <summary>andOTP, Raivo and the community Authy exporters all write a flat list of objects with a Base32 "secret".</summary>
    private static void ReadGenericList(JsonElement array, List<OtpEntry> entries, List<string> problems)
    {
        foreach (var e in array.EnumerateArray())
        {
            if (e.ValueKind != JsonValueKind.Object) continue;
            var issuer = Str(e, "issuer");
            var label = StripIssuerPrefix(FirstNonEmpty(Str(e, "label"), Str(e, "account"), Str(e, "name")), issuer);
            Add(entries, problems, issuer, label, Secret32(e, "secret"), FirstNonEmpty(Str(e, "type"), Str(e, "kind")),
                FirstNonEmpty(Str(e, "algorithm"), Str(e, "algo")), Int(e, "digits"), Int(e, "period") ?? Int(e, "timer"), Int(e, "counter"));
        }
    }

    // ---------------- shared ----------------

    private static void Add(List<OtpEntry> entries, List<string> problems, string? issuer, string? label, byte[]? secret,
        string? type, string? algorithm, long? digits, long? period, long? counter, bool pinned = false)
    {
        issuer = issuer?.Trim() ?? string.Empty;
        label = label?.Trim() ?? string.Empty;
        var shown = issuer.Length > 0 ? issuer : label.Length > 0 ? label : "An account";

        if (secret is null || secret.Length == 0) { problems.Add($"{shown}: skipped, no usable secret key."); return; }

        OtpType otpType;
        switch ((type ?? string.Empty).Trim().ToLowerInvariant())
        {
            case "" or "totp": otpType = OtpType.Totp; break;
            case "hotp": otpType = OtpType.Hotp; break;
            case "steam": otpType = OtpType.Steam; break;
            default: problems.Add($"{shown}: skipped, code type \"{type}\" is not supported."); return;
        }

        OtpAlgorithm algo;
        switch ((algorithm ?? string.Empty).Trim().ToUpperInvariant().Replace("-", string.Empty).Replace("HMAC", string.Empty))
        {
            case "" or "SHA1": algo = OtpAlgorithm.Sha1; break;
            case "SHA256": algo = OtpAlgorithm.Sha256; break;
            case "SHA512": algo = OtpAlgorithm.Sha512; break;
            default: problems.Add($"{shown}: skipped, hash \"{algorithm}\" is not supported."); return;
        }

        var entry = new OtpEntry
        {
            Issuer = issuer,
            Label = label,
            Secret = secret,
            Type = otpType,
            Algorithm = algo,
            Digits = (int)Math.Clamp(digits ?? Totp.DefaultDigits, 0, 99),
            Period = (int)Math.Clamp(period is null or 0 ? Totp.DefaultPeriod : period.Value, 0, 99999),
            Counter = otpType == OtpType.Hotp ? Math.Max(0, counter ?? 0) : 0,
            Pinned = pinned,
        };
        if (otpType == OtpType.Steam)
        {
            entry.Algorithm = OtpAlgorithm.Sha1;
            entry.Digits = Totp.SteamDigits;
            entry.Period = Totp.SteamPeriod;
        }
        if (otpType == OtpType.Hotp) entry.Period = Totp.DefaultPeriod;
        if (issuer.Length == 0 && label.Length == 0) entry.Label = "Imported account";

        try { entry.Validate(); }
        catch (InvalidOperationException ex) { problems.Add($"{shown}: skipped. {ex.Message}"); return; }
        entries.Add(entry);
    }

    private static string? Str(JsonElement obj, string name)
        => obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    /// <summary>A whole number that may be written as a number or as text ("6").</summary>
    private static long? Int(JsonElement obj, string name)
    {
        if (obj.ValueKind != JsonValueKind.Object || !obj.TryGetProperty(name, out var v)) return null;
        if (v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n)) return n;
        if (v.ValueKind == JsonValueKind.String && long.TryParse(v.GetString(), out var s)) return s;
        return null;
    }

    private static bool Bool(JsonElement obj, string name)
        => obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;

    private static byte[]? Secret32(JsonElement obj, string name) => Decode32(Str(obj, name));

    private static byte[]? Decode32(string? text)
        => Base32.TryDecode(text, out var bytes) && bytes.Length > 0 ? bytes : null;

    private static string? FirstNonEmpty(params string?[] values) => values.FirstOrDefault(v => !string.IsNullOrWhiteSpace(v));

    /// <summary>"GitHub:alice" with issuer "GitHub" becomes "alice".</summary>
    private static string? StripIssuerPrefix(string? label, string? issuer)
    {
        if (string.IsNullOrWhiteSpace(label) || string.IsNullOrWhiteSpace(issuer)) return label;
        label = label.Trim();
        issuer = issuer.Trim();
        return label.StartsWith(issuer + ":", StringComparison.OrdinalIgnoreCase) ? label[(issuer.Length + 1)..].Trim() : label;
    }
}
