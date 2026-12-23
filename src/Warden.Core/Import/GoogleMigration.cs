using System.Text;

namespace Warden.Core.Import;

/// <summary>One "Transfer accounts" QR code from Google Authenticator. Large exports are split over several codes.</summary>
public sealed record MigrationBatch(List<OtpEntry> Entries, int BatchIndex, int BatchSize, List<string> Problems);

/// <summary>
/// Reads Google Authenticator's export QR codes: otpauth-migration://offline?data=BASE64, where the data
/// is a small protobuf message (MigrationPayload). Decoded by hand so no protobuf library is needed.
/// </summary>
public static class GoogleMigration
{
    private const string Prefix = "otpauth-migration://";

    public static bool IsMigrationUri(string? text)
        => text is not null && text.TrimStart().StartsWith(Prefix, StringComparison.OrdinalIgnoreCase);

    public static bool TryParse(string? text, out MigrationBatch batch, out string error)
    {
        batch = new MigrationBatch(new List<OtpEntry>(), 0, 1, new List<string>());
        error = string.Empty;
        if (!IsMigrationUri(text)) { error = "Not a Google Authenticator export link."; return false; }
        text = text!.Trim();

        // Take the data parameter by hand: a query parser would turn the '+' of Base64 into a space.
        int at = text.IndexOf("data=", StringComparison.OrdinalIgnoreCase);
        if (at < 0) { error = "The export link has no data."; return false; }
        var raw = text[(at + 5)..];
        int amp = raw.IndexOf('&');
        if (amp >= 0) raw = raw[..amp];

        byte[] payload;
        try
        {
            var b64 = Uri.UnescapeDataString(raw).Replace(' ', '+').Replace('-', '+').Replace('_', '/').TrimEnd('=');
            b64 = b64.PadRight(b64.Length + (4 - b64.Length % 4) % 4, '=');
            payload = Convert.FromBase64String(b64);
        }
        catch (FormatException) { error = "The export link is damaged (not valid Base64)."; return false; }

        var entries = new List<OtpEntry>();
        var problems = new List<string>();
        int batchSize = 1, batchIndex = 0;
        try
        {
            var reader = new ProtoReader(payload);
            while (reader.TryReadTag(out int field, out int wire))
            {
                if (field == 1 && wire == 2) ReadParameters(reader.ReadBytes(), entries, problems);
                else if (field == 3 && wire == 0) batchSize = (int)reader.ReadVarint();
                else if (field == 4 && wire == 0) batchIndex = (int)reader.ReadVarint();
                else reader.Skip(wire);
            }
        }
        catch (FormatException) { error = "The export link is damaged (could not read the account list)."; return false; }
        finally { Array.Clear(payload); }

        if (entries.Count == 0 && problems.Count == 0) { error = "The export link holds no accounts."; return false; }
        batch = new MigrationBatch(entries, Math.Max(0, batchIndex), Math.Max(1, batchSize), problems);
        return true;
    }

    private static void ReadParameters(ReadOnlySpan<byte> message, List<OtpEntry> entries, List<string> problems)
    {
        byte[] secret = Array.Empty<byte>();
        string name = string.Empty, issuer = string.Empty;
        ulong algorithm = 0, digits = 0, type = 0, counter = 0;

        var reader = new ProtoReader(message);
        while (reader.TryReadTag(out int field, out int wire))
        {
            switch (field, wire)
            {
                case (1, 2): secret = reader.ReadBytes().ToArray(); break;
                case (2, 2): name = Encoding.UTF8.GetString(reader.ReadBytes()); break;
                case (3, 2): issuer = Encoding.UTF8.GetString(reader.ReadBytes()); break;
                case (4, 0): algorithm = reader.ReadVarint(); break;
                case (5, 0): digits = reader.ReadVarint(); break;
                case (6, 0): type = reader.ReadVarint(); break;
                case (7, 0): counter = reader.ReadVarint(); break;
                default: reader.Skip(wire); break;
            }
        }

        issuer = issuer.Trim();
        var label = name.Trim();
        // The name is usually "Issuer:account". Keep only the account part when the prefix repeats the issuer.
        int colon = label.IndexOf(':');
        if (colon > 0)
        {
            var prefix = label[..colon].Trim();
            if (issuer.Length == 0) { issuer = prefix; label = label[(colon + 1)..].Trim(); }
            else if (prefix.Equals(issuer, StringComparison.OrdinalIgnoreCase)) label = label[(colon + 1)..].Trim();
        }
        var shown = issuer.Length > 0 ? issuer : label.Length > 0 ? label : "An account";

        if (secret.Length == 0) { problems.Add($"{shown}: no secret in the export."); return; }
        OtpAlgorithm algo;
        switch (algorithm)
        {
            case 0 or 1: algo = OtpAlgorithm.Sha1; break;
            case 2: algo = OtpAlgorithm.Sha256; break;
            case 3: algo = OtpAlgorithm.Sha512; break;
            default: problems.Add($"{shown}: uses a hash Warden does not support."); return;
        }

        var entry = new OtpEntry
        {
            Issuer = issuer,
            Label = label,
            Secret = secret,
            Algorithm = algo,
            // DigitCount enum: 1 = six, 2 = eight. Older exports wrote the number itself.
            Digits = digits switch { 2 or 8 => 8, 7 => 7, _ => 6 },
            Type = type == 1 ? OtpType.Hotp : OtpType.Totp,
            Counter = type == 1 ? (long)Math.Min(counter, (ulong)long.MaxValue) : 0,
        };
        if (issuer.Length == 0 && label.Length == 0) entry.Label = "Imported account";
        entries.Add(entry);
    }

    /// <summary>Just enough protobuf wire format: varints and length-delimited fields; everything else is skipped.</summary>
    private ref struct ProtoReader
    {
        private readonly ReadOnlySpan<byte> _data;
        private int _pos;

        public ProtoReader(ReadOnlySpan<byte> data) { _data = data; _pos = 0; }

        public bool TryReadTag(out int field, out int wire)
        {
            field = wire = 0;
            if (_pos >= _data.Length) return false;
            ulong tag = ReadVarint();
            field = (int)(tag >> 3);
            wire = (int)(tag & 7);
            if (field == 0) throw new FormatException();
            return true;
        }

        public ulong ReadVarint()
        {
            ulong value = 0;
            for (int shift = 0; shift < 70; shift += 7)
            {
                if (_pos >= _data.Length) throw new FormatException();
                byte b = _data[_pos++];
                if (shift < 64) value |= (ulong)(b & 0x7F) << shift;
                if ((b & 0x80) == 0) return value;
            }
            throw new FormatException();
        }

        public ReadOnlySpan<byte> ReadBytes()
        {
            ulong length = ReadVarint();
            if (length > (ulong)(_data.Length - _pos)) throw new FormatException();
            var slice = _data.Slice(_pos, (int)length);
            _pos += (int)length;
            return slice;
        }

        public void Skip(int wire)
        {
            switch (wire)
            {
                case 0: ReadVarint(); break;
                case 1: Advance(8); break;
                case 2: ReadBytes(); break;
                case 5: Advance(4); break;
                default: throw new FormatException();
            }
        }

        private void Advance(int count)
        {
            if (count > _data.Length - _pos) throw new FormatException();
            _pos += count;
        }
    }
}
