using System.Text;
using System.Text.Json;
using Warden.Core;
using Warden.Core.Import;
using Warden.Core.Sync;
using Xunit;

namespace Warden.Core.Tests;

public class SteamTests
{
    // Expected values come from an independent Node.js implementation of Steam Guard's encoding.
    [Theory]
    [InlineData(0L, "VH8YJ")]
    [InlineData(59L, "2YXGV")]
    [InlineData(1111111109L, "CWDGV")]
    [InlineData(1700000000L, "2KM2P")]
    [InlineData(2000000000L, "HNCVQ")]
    public void Steam_Codes_Match_Reference(long time, string expected)
        => Assert.Equal(expected, Totp.Steam(Base32.Decode("JBSWY3DPEHPK3PXP"), time));

    [Theory]
    [InlineData(59L, "PV9M4")]
    [InlineData(1111111109L, "PY4YB")]
    [InlineData(1234567890L, "VHHQY")]
    public void Steam_Codes_Match_Reference_Rfc_Seed(long time, string expected)
        => Assert.Equal(expected, Totp.Steam(Encoding.ASCII.GetBytes("12345678901234567890"), time));

    [Fact]
    public void Steam_Entry_Ignores_Stored_Digits_And_Period()
    {
        var e = new OtpEntry { Issuer = "Steam", Secret = Base32.Decode("JBSWY3DPEHPK3PXP"), Type = OtpType.Steam, Digits = 8, Period = 60 };
        Assert.Equal("2KM2P", e.CurrentCode(1700000000));
        Assert.Equal(30, e.EffectivePeriod);
        Assert.True(e.IsTimeBased);
        Assert.Equal("2KM2P", Totp.Group("2KM2P"));
    }

    [Fact]
    public void Steam_Uri_RoundTrips_And_Encoder_Hint_Is_Understood()
    {
        var e = new OtpEntry { Issuer = "Steam", Label = "gamer", Secret = Base32.Decode("JBSWY3DPEHPK3PXP"), Type = OtpType.Steam, Digits = 5 };
        var uri = OtpAuthUri.Build(e);
        Assert.StartsWith("otpauth://steam/", uri);
        Assert.True(OtpAuthUri.TryParse(uri, out var back, out var err), err);
        Assert.Equal(OtpType.Steam, back.Type);
        Assert.Equal(5, back.Digits);
        Assert.Equal(e.Secret, back.Secret);

        Assert.True(OtpAuthUri.TryParse("otpauth://totp/Steam:gamer?secret=JBSWY3DPEHPK3PXP&issuer=Steam&encoder=steam", out var hinted, out err), err);
        Assert.Equal(OtpType.Steam, hinted.Type);
        Assert.Equal(30, hinted.Period);
    }
}

public class GoogleMigrationTests
{
    // Real export links published with the extract_otp_secrets project (example_export.txt).
    private const string WithIssuer = "otpauth-migration://offline?data=CjUKEPqlBekzoNEukL7qlsjBCDYSDnBpQHJhc3BiZXJyeXBpGgtyYXNwYmVycnlwaSABKAEwAhABGAEgACjr4JKK%2B%2F%2F%2F%2F%2F8B";
    private const string TwoAccounts = "otpauth-migration://offline?data=CigKEPqlBekzoNEukL7qlsjBCDYSDnBpQHJhc3BiZXJyeXBpIAEoATACCjUKEPqlBekzoNEukL7qlsjBCDYSDnBpQHJhc3BiZXJyeXBpGgtyYXNwYmVycnlwaSABKAEwAhABGAEgACiQ7OOa%2Bf%2F%2F%2F%2F8B";
    private const string HotpDemo = "otpauth-migration://offline?data=CiUKEPqlBekzoNEukL7qlsjBCDYSCWhvdHAgZGVtbyABKAEwATgEEAEYASAAKNuv15j6%2F%2F%2F%2F%2FwE%3D";
    private const string Unicode = "otpauth-migration://offline?data=CjYKEPqlBekzoNEukL7qlsjBCDYSHGVuY29kaW5nOiDCv8Okw4TDqcOJPyAoZGVtbykgASgBMAIQARgBIAAorfCurv%2F%2F%2F%2F%2F%2FAQ%3D%3D";
    private static readonly byte[] PiSecret = Base32.Decode("7KSQL2JTUDIS5EF65KLMRQIIGY");

    [Fact]
    public void Reads_Single_Totp_Account()
    {
        Assert.True(GoogleMigration.TryParse(WithIssuer, out var batch, out var err), err);
        var e = Assert.Single(batch.Entries);
        Assert.Equal("raspberrypi", e.Issuer);
        Assert.Equal("pi@raspberrypi", e.Label);
        Assert.Equal(PiSecret, e.Secret);
        Assert.Equal(OtpType.Totp, e.Type);
        Assert.Equal(OtpAlgorithm.Sha1, e.Algorithm);
        Assert.Equal(6, e.Digits);
        Assert.Equal(30, e.Period);
        Assert.Equal(1, batch.BatchSize);
        Assert.Equal(0, batch.BatchIndex);
        Assert.Empty(batch.Problems);
        e.Validate();
    }

    [Fact]
    public void Reads_Several_Accounts_From_One_Code()
    {
        Assert.True(GoogleMigration.TryParse(TwoAccounts, out var batch, out var err), err);
        Assert.Equal(2, batch.Entries.Count);
        Assert.Equal(string.Empty, batch.Entries[0].Issuer);
        Assert.Equal("pi@raspberrypi", batch.Entries[0].Label);
        Assert.Equal("raspberrypi", batch.Entries[1].Issuer);
        Assert.All(batch.Entries, e => Assert.Equal(PiSecret, e.Secret));
    }

    [Fact]
    public void Reads_Hotp_With_Counter()
    {
        Assert.True(GoogleMigration.TryParse(HotpDemo, out var batch, out var err), err);
        var e = Assert.Single(batch.Entries);
        Assert.Equal(OtpType.Hotp, e.Type);
        Assert.Equal(4, e.Counter);
        Assert.Equal("hotp demo", e.Label);
    }

    [Fact]
    public void Splits_Issuer_From_Name_And_Keeps_Unicode()
    {
        Assert.True(GoogleMigration.TryParse(Unicode, out var batch, out var err), err);
        var e = Assert.Single(batch.Entries);
        // The name is "encoding: ¿äÄéÉ? (demo)" with no issuer field: the part before the colon becomes the issuer.
        Assert.Equal("encoding", e.Issuer);
        Assert.Equal("¿äÄéÉ? (demo)", e.Label);
    }

    [Fact]
    public void Accepts_Unescaped_Base64_And_Rejects_Damage()
    {
        var unescaped = Uri.UnescapeDataString(WithIssuer);
        Assert.Contains("+", unescaped);
        Assert.True(GoogleMigration.TryParse(unescaped, out var batch, out var err), err);
        Assert.Single(batch.Entries);

        Assert.False(GoogleMigration.TryParse("otpauth-migration://offline?data=%%%", out _, out _));
        Assert.False(GoogleMigration.TryParse("otpauth-migration://offline?data=CjUKEPqlBekzoNEu", out _, out _));   // cut off mid-message
        Assert.False(GoogleMigration.TryParse("otpauth-migration://offline", out _, out _));
        Assert.False(GoogleMigration.TryParse("otpauth://totp/x?secret=JBSWY3DP", out _, out _));
    }

    [Fact]
    public void Reports_Missing_Parts_Of_A_Split_Export()
    {
        // Hand-built payload: one account, batch_size 3, batch_index 1.
        var secret = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
        var inner = new List<byte> { 0x0A, (byte)secret.Length };
        inner.AddRange(secret);
        inner.AddRange(new byte[] { 0x12, 0x03, (byte)'a', (byte)'b', (byte)'c', 0x28, 0x02, 0x30, 0x02 });   // name "abc", eight digits, TOTP
        var outer = new List<byte> { 0x0A, (byte)inner.Count };
        outer.AddRange(inner);
        outer.AddRange(new byte[] { 0x10, 0x01, 0x18, 0x03, 0x20, 0x01 });
        var link = "otpauth-migration://offline?data=" + Uri.EscapeDataString(Convert.ToBase64String(outer.ToArray()));

        var result = OtpImport.ParseLines(new[] { link });
        var e = Assert.Single(result.Entries);
        Assert.Equal(8, e.Digits);
        Assert.Equal("abc", e.Label);
        Assert.Equal("Google Authenticator", result.Source);
        Assert.NotNull(result.Note);
        Assert.Contains("3 QR codes", result.Note);
        Assert.Contains("code 1, 3", result.Note);
    }
}

public class OtpImportTests
{
    private static readonly byte[] Hello = Base32.Decode("JBSWY3DPEHPK3PXP");

    [Fact]
    public void Reads_Otpauth_Links_One_Per_Line_And_Embedded()
    {
        var text = "# my export\r\n" +
                   "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub\r\n" +
                   "\r\n" +
                   "Name,Link\r\n" +
                   "Proton,\"otpauth://totp/Proton:bob%40pm.me?secret=GEZDGNBVGY3TQOJQ&issuer=Proton&digits=8\"\r\n" +
                   "otpauth://ocra/nope?secret=JBSWY3DP\r\n";
        Assert.True(OtpImport.TryParse(text, out var result, out var err), err);
        Assert.Equal(2, result.Entries.Count);
        Assert.Equal("GitHub", result.Entries[0].Issuer);
        Assert.Equal("bob@pm.me", result.Entries[1].Label);
        Assert.Equal(8, result.Entries[1].Digits);
        Assert.Single(result.Problems);
        Assert.Equal("otpauth links", result.Source);
    }

    [Fact]
    public void Reads_Aegis_Plain_Export_And_Refuses_Encrypted()
    {
        var json = """
        {
          "version": 1,
          "header": { "slots": null, "params": null },
          "db": {
            "version": 3,
            "entries": [
              { "type": "totp", "uuid": "01234567-89ab-cdef-0123-456789abcdef", "name": "Bob", "issuer": "Google", "favorite": true,
                "info": { "secret": "JBSWY3DPEHPK3PXP", "algo": "SHA256", "digits": 8, "period": 60 } },
              { "type": "hotp", "name": "counter", "issuer": "Legacy", "info": { "secret": "JBSWY3DPEHPK3PXP", "algo": "SHA1", "digits": 6, "counter": 7 } },
              { "type": "steam", "name": "gamer", "issuer": "Steam", "info": { "secret": "JBSWY3DPEHPK3PXP", "algo": "SHA1", "digits": 5, "period": 30 } },
              { "type": "motp", "name": "old", "issuer": "mOTP", "info": { "secret": "JBSWY3DPEHPK3PXP", "algo": "MD5", "digits": 6, "period": 10, "pin": "1234" } }
            ]
          }
        }
        """;
        Assert.True(OtpImport.TryParse(json, out var result, out var err), err);
        Assert.Equal("Aegis", result.Source);
        Assert.Equal(3, result.Entries.Count);
        var google = result.Entries[0];
        Assert.Equal(("Google", "Bob", 8, 60, OtpAlgorithm.Sha256, true), (google.Issuer, google.Label, google.Digits, google.Period, google.Algorithm, google.Pinned));
        Assert.Equal(Hello, google.Secret);
        Assert.Equal((OtpType.Hotp, 7L), (result.Entries[1].Type, result.Entries[1].Counter));
        Assert.Equal(OtpType.Steam, result.Entries[2].Type);
        var problem = Assert.Single(result.Problems);
        Assert.Contains("motp", problem);
        Assert.DoesNotContain("JBSWY", problem);

        var encrypted = """{ "version": 1, "header": { "slots": [], "params": {} }, "db": "c29tZSBjaXBoZXJ0ZXh0" }""";
        Assert.False(OtpImport.TryParse(encrypted, out _, out err));
        Assert.Contains("encrypted", err);
    }

    [Fact]
    public void Reads_2Fas_Backup_And_Refuses_Password_Protected()
    {
        var json = """
        {
          "services": [
            { "name": "GitHub", "secret": "JBSWY3DPEHPK3PXP",
              "otp": { "label": "GitHub:alice", "account": "alice", "issuer": "GitHub", "digits": 6, "period": 30, "algorithm": "SHA1", "tokenType": "TOTP", "link": "otpauth://totp/x?secret=[hidden]" } },
            { "name": "Bank", "secret": "GEZDGNBVGY3TQOJQ", "otp": { "tokenType": "HOTP", "counter": 12, "digits": 8, "algorithm": "SHA512" } },
            { "name": "Steam", "secret": "JBSWY3DPEHPK3PXP", "otp": { "account": "gamer", "tokenType": "STEAM" } },
            { "name": "Broken", "secret": null, "otp": { "tokenType": "TOTP" } }
          ],
          "groups": [], "schemaVersion": 4, "appOrigin": "android"
        }
        """;
        Assert.True(OtpImport.TryParse(json, out var result, out var err), err);
        Assert.Equal("2FAS", result.Source);
        Assert.Equal(3, result.Entries.Count);
        Assert.Equal(("GitHub", "alice"), (result.Entries[0].Issuer, result.Entries[0].Label));
        Assert.Equal(("Bank", OtpType.Hotp, 12L, 8, OtpAlgorithm.Sha512), (result.Entries[1].Issuer, result.Entries[1].Type, result.Entries[1].Counter, result.Entries[1].Digits, result.Entries[1].Algorithm));
        Assert.Equal(OtpType.Steam, result.Entries[2].Type);
        Assert.Single(result.Problems);

        Assert.False(OtpImport.TryParse("""{ "services": [], "servicesEncrypted": "abc:def:ghi", "schemaVersion": 4 }""", out _, out err));
        Assert.Contains("password", err);
    }

    [Fact]
    public void Reads_Bitwarden_Export_In_All_Three_Totp_Shapes()
    {
        var json = """
        {
          "encrypted": false,
          "folders": [],
          "items": [
            { "type": 1, "name": "No 2FA here", "login": { "username": "x", "password": "hunter2", "totp": null } },
            { "type": 1, "name": "Mail", "login": { "username": "me@mail.com", "totp": "jbsw y3dp ehpk 3pxp" } },
            { "type": 1, "name": "Shop", "login": { "username": "shopper", "totp": "otpauth://totp/Shop%20Inc:shopper?secret=GEZDGNBVGY3TQOJQ&issuer=Shop%20Inc&period=60" } },
            { "type": 1, "name": "Steam", "login": { "username": "gamer", "totp": "steam://JBSWY3DPEHPK3PXP" } },
            { "type": 2, "name": "A note", "notes": "nothing" }
          ]
        }
        """;
        Assert.True(OtpImport.TryParse(json, out var result, out var err), err);
        Assert.Equal("Bitwarden", result.Source);
        Assert.Equal(3, result.Entries.Count);
        Assert.Equal(("Mail", "me@mail.com", OtpType.Totp), (result.Entries[0].Issuer, result.Entries[0].Label, result.Entries[0].Type));
        Assert.Equal(Hello, result.Entries[0].Secret);
        Assert.Equal(("Shop Inc", "shopper", 60), (result.Entries[1].Issuer, result.Entries[1].Label, result.Entries[1].Period));
        Assert.Equal(OtpType.Steam, result.Entries[2].Type);
        Assert.Empty(result.Problems);

        Assert.False(OtpImport.TryParse("""{ "encrypted": true, "items": [] }""", out _, out err));
        Assert.Contains("encrypted", err);
    }

    [Fact]
    public void Reads_FreeOtpPlus_Signed_Byte_Secrets()
    {
        // "Hello!" + DE AD BE EF as signed bytes, the way FreeOTP+ writes them.
        var json = """
        { "tokenOrder": ["Example:alice"], "tokens": [
            { "algo": "SHA1", "counter": 0, "digits": 6, "issuerExt": "Example", "label": "alice", "period": 30,
              "secret": [72, 101, 108, 108, 111, 33, -34, -83, -66, -17], "type": "TOTP" } ] }
        """;
        Assert.True(OtpImport.TryParse(json, out var result, out var err), err);
        Assert.Equal("FreeOTP+", result.Source);
        var e = Assert.Single(result.Entries);
        Assert.Equal(Hello, e.Secret);
        Assert.Equal(("Example", "alice"), (e.Issuer, e.Label));
    }

    [Fact]
    public void Reads_Flat_Lists_From_AndOtp_And_Raivo()
    {
        var json = """
        [
          { "secret": "JBSWY3DPEHPK3PXP", "issuer": "GitHub", "label": "GitHub:alice", "digits": 6, "type": "TOTP", "algorithm": "SHA1", "period": 30, "tags": [] },
          { "issuer": "Raivo Corp", "account": "bob", "secret": "GEZDGNBVGY3TQOJQ", "algorithm": "SHA256", "digits": "8", "kind": "TOTP", "timer": "45", "counter": "0" },
          { "note": "not an account" }
        ]
        """;
        Assert.True(OtpImport.TryParse(json, out var result, out var err), err);
        Assert.Equal(2, result.Entries.Count);
        Assert.Equal("alice", result.Entries[0].Label);
        Assert.Equal(("Raivo Corp", "bob", 8, 45, OtpAlgorithm.Sha256), (result.Entries[1].Issuer, result.Entries[1].Label, result.Entries[1].Digits, result.Entries[1].Period, result.Entries[1].Algorithm));
        Assert.Single(result.Problems);
    }

    [Fact]
    public void Rejects_Things_That_Are_Not_Exports()
    {
        Assert.False(OtpImport.TryParse("", out _, out _));
        Assert.False(OtpImport.TryParse("just some notes\nwith no links", out _, out var err));
        Assert.Contains("No accounts found", err);
        Assert.False(OtpImport.TryParse("{ \"hello\": \"world\" }", out _, out _));
        Assert.False(OtpImport.TryParse("{ \"services\": [ { \"name\": \"x\" ", out _, out err));
        Assert.Contains("could not be read", err);
        Assert.False(OtpImport.TryParse("[1, 2, 3]", out _, out _));
        Assert.False(OtpImport.TryParse(new string('a', OtpImport.MaxChars + 1), out _, out _));
    }

    [Fact]
    public void Out_Of_Range_Values_Are_Reported_Not_Imported()
    {
        var json = """[ { "secret": "JBSWY3DPEHPK3PXP", "issuer": "Odd", "digits": 12 }, { "secret": "JBSWY3DPEHPK3PXP", "issuer": "Odd2", "period": 100000 } ]""";
        Assert.False(OtpImport.TryParse(json, out _, out var err));
        Assert.Contains("Odd", err);
    }

    [Fact]
    public void Duplicates_Are_Recognised_By_Secret_Not_By_Name()
    {
        var existing = new List<OtpEntry>
        {
            new() { Issuer = "GitHub", Label = "alice", Secret = (byte[])Hello.Clone() },
            new() { Issuer = "Gone", Label = "deleted", Secret = Base32.Decode("GEZDGNBVGY3TQOJQ"), Deleted = true },
        };
        var incoming = new List<OtpEntry>
        {
            new() { Issuer = "GitHub (renamed)", Label = "alice", Secret = (byte[])Hello.Clone() },                 // same account
            new() { Issuer = "Gone", Label = "back again", Secret = Base32.Decode("GEZDGNBVGY3TQOJQ") },            // was deleted: import it
            new() { Issuer = "Gone", Label = "twice in the file", Secret = Base32.Decode("GEZDGNBVGY3TQOJQ") },     // duplicate within the file
            new() { Issuer = "GitHub", Label = "eight digits", Secret = (byte[])Hello.Clone(), Digits = 8 },        // same secret, different codes
        };
        var (fresh, duplicates) = OtpImport.WithoutDuplicates(existing, incoming);
        Assert.Equal(2, duplicates);
        Assert.Equal(new[] { "back again", "eight digits" }, fresh.Select(e => e.Label).ToArray());
    }
}

public class EntryCompatibilityTests
{
    [Fact]
    public void Fields_From_A_Newer_Version_Survive_A_Round_Trip()
    {
        var json = """{"Id":"11111111-2222-3333-4444-555555555555","Issuer":"X","Label":"y","Secret":"AQID","Type":"Totp","Algorithm":"Sha1","Digits":6,"Period":30,"Counter":0,"CreatedAt":1,"UpdatedAt":2,"Deleted":false,"Pinned":true,"Notes":"from the future","Tags":["a","b"]}""";
        var entry = JsonSerializer.Deserialize<OtpEntry>(json, VaultData.JsonOptions)!;
        Assert.True(entry.Pinned);
        Assert.NotNull(entry.Extra);
        Assert.Equal(2, entry.Extra!.Count);

        var again = JsonSerializer.Serialize(entry, VaultData.JsonOptions);
        Assert.Contains("\"Notes\":\"from the future\"", again);
        Assert.Contains("\"Tags\":[\"a\",\"b\"]", again);

        var clone = entry.Clone();
        Assert.True(clone.Pinned);
        Assert.Equal(2, clone.Extra!.Count);
    }

    [Fact]
    public void Vault_Written_By_The_Previous_Version_Loads_With_New_Defaults()
    {
        // What 0.3.0 wrote: no Pinned on entries, no HideCodes/BlockScreenCapture in settings.
        var json = """{"Schema":1,"Entries":[{"Id":"11111111-2222-3333-4444-555555555555","Issuer":"X","Label":"y","Secret":"AQID","Type":"Hotp","Algorithm":"Sha256","Digits":8,"Period":30,"Counter":5,"CreatedAt":1,"UpdatedAt":2,"Deleted":false}],"Settings":{"AutoLockMinutes":9,"ClipboardClearSeconds":7,"LockOnWindowsLock":false}}""";
        var data = VaultData.FromJsonBytes(Encoding.UTF8.GetBytes(json));
        var e = Assert.Single(data.Entries);
        Assert.False(e.Pinned);
        Assert.Null(e.Extra);
        Assert.Equal((OtpType.Hotp, 5L, 8), (e.Type, e.Counter, e.Digits));
        Assert.Equal((9, 7, false), (data.Settings.AutoLockMinutes, data.Settings.ClipboardClearSeconds, data.Settings.LockOnWindowsLock));
        Assert.False(data.Settings.HideCodes);
        Assert.True(data.Settings.BlockScreenCapture);

        var back = VaultData.FromJsonBytes(data.ToJsonBytes());
        Assert.Equal(e.Secret, back.Entries[0].Secret);
    }

    [Fact]
    public void Pinning_Counts_As_A_Change_For_Sync()
    {
        var id = Guid.NewGuid();
        OtpEntry Make(bool pinned) => new() { Id = id, Issuer = "x", Label = "y", Secret = new byte[] { 1 }, UpdatedAt = 5, CreatedAt = 1, Pinned = pinned };
        Assert.Equal(0, SyncMerge.CountDifferences(new[] { Make(false) }, new[] { Make(false) }));
        Assert.Equal(1, SyncMerge.CountDifferences(new[] { Make(false) }, new[] { Make(true) }));
    }

    [Fact]
    public void SameCodesAs_Compares_What_Decides_The_Code()
    {
        var a = new OtpEntry { Issuer = "a", Secret = new byte[] { 1, 2, 3 } };
        Assert.True(a.SameCodesAs(new OtpEntry { Issuer = "b", Secret = new byte[] { 1, 2, 3 } }));
        Assert.False(a.SameCodesAs(new OtpEntry { Issuer = "a", Secret = new byte[] { 1, 2, 4 } }));
        Assert.False(a.SameCodesAs(new OtpEntry { Issuer = "a", Secret = new byte[] { 1, 2, 3 }, Period = 60 }));
        Assert.False(a.SameCodesAs(new OtpEntry { Issuer = "a", Secret = new byte[] { 1, 2, 3 }, Type = OtpType.Hotp }));
        Assert.False(a.SameCodesAs(new OtpEntry { Issuer = "a", Secret = Array.Empty<byte>() }));
    }
}
