using System.Text;
using Warden.Core;
using Warden.Core.Sync;
using Xunit;

namespace Warden.Core.Tests;

public class VaultCryptoTests
{
    // Minimum Argon2 parameters libsodium accepts (3 passes, 8 MiB) so the suite stays fast; production uses KdfParams.Fresh().
    private static KdfParams TestKdf() => new(KdfParams.Argon2id13, 3, 8 * 1024 * 1024, new byte[16]);

    [Fact]
    public void Seal_Open_RoundTrip()
    {
        var kdf = TestKdf();
        var key = VaultCrypto.DeriveKey(Encoding.UTF8.GetBytes("correct horse"), kdf);
        var plaintext = Encoding.UTF8.GetBytes("{\"hello\":\"world\"}");

        var sealedBytes = VaultCrypto.Seal(plaintext, key, kdf);
        Assert.Equal(kdf, VaultCrypto.ReadHeader(sealedBytes) with { Salt = kdf.Salt });
        Assert.Equal(plaintext, VaultCrypto.Open(sealedBytes, key));
    }

    [Fact]
    public void Wrong_Passphrase_Fails()
    {
        var kdf = TestKdf();
        var sealedBytes = VaultCrypto.Seal(new byte[] { 1, 2, 3 }, VaultCrypto.DeriveKey(Encoding.UTF8.GetBytes("right"), kdf), kdf);
        var wrong = VaultCrypto.DeriveKey(Encoding.UTF8.GetBytes("wrong"), kdf);
        Assert.Throws<VaultDecryptException>(() => VaultCrypto.Open(sealedBytes, wrong));
    }

    [Fact]
    public void Tampered_Header_Or_Body_Is_Detected()
    {
        var kdf = TestKdf();
        var key = VaultCrypto.DeriveKey(Encoding.UTF8.GetBytes("pw"), kdf);
        var sealedBytes = VaultCrypto.Seal(new byte[] { 9, 9, 9 }, key, kdf);

        var bodyFlip = (byte[])sealedBytes.Clone();
        bodyFlip[^1] ^= 0x01;
        Assert.Throws<VaultDecryptException>(() => VaultCrypto.Open(bodyFlip, key));

        // Flip a byte inside the JSON header (raise the ops count). Must fail, not silently accept.
        var headerFlip = (byte[])sealedBytes.Clone();
        int idx = Encoding.ASCII.GetString(headerFlip).IndexOf("\"ops\":3", StringComparison.Ordinal) + "\"ops\":".Length;
        headerFlip[idx] = (byte)'4';
        Assert.Throws<VaultDecryptException>(() => VaultCrypto.Open(headerFlip, key));
    }

    [Fact]
    public void Hostile_Header_Cannot_Demand_Huge_Work()
    {
        var huge = new KdfParams(KdfParams.Argon2id13, 3, int.MaxValue, new byte[16]);
        Assert.Throws<VaultDecryptException>(() => VaultCrypto.DeriveKey(Encoding.UTF8.GetBytes("pw"), huge));
        var slow = new KdfParams(KdfParams.Argon2id13, 1000, 8 * 1024 * 1024, new byte[16]);
        Assert.Throws<VaultDecryptException>(() => VaultCrypto.DeriveKey(Encoding.UTF8.GetBytes("pw"), slow));
    }

    [Fact]
    public void Each_Seal_Uses_A_Fresh_Nonce()
    {
        var kdf = TestKdf();
        var key = VaultCrypto.DeriveKey(Encoding.UTF8.GetBytes("pw"), kdf);
        var a = VaultCrypto.Seal(new byte[] { 1 }, key, kdf);
        var b = VaultCrypto.Seal(new byte[] { 1 }, key, kdf);
        Assert.NotEqual(a, b);
    }

    [Fact]
    public void Rejects_Foreign_Files()
    {
        Assert.Throws<VaultDecryptException>(() => VaultCrypto.ReadHeader(Encoding.ASCII.GetBytes("PK\x03\x04 not a vault")));
        Assert.Throws<VaultDecryptException>(() => VaultCrypto.ReadHeader(new byte[] { (byte)'W', (byte)'R' }));
    }
}

public class VaultFileTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "warden-tests-" + Guid.NewGuid().ToString("N"));
    public VaultFileTests() => Directory.CreateDirectory(_dir);
    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Fact]
    public void Create_Open_Save_Keeps_Backup()
    {
        var path = Path.Combine(_dir, "v.wrdn");
        var data = new VaultData();
        data.Entries.Add(new OtpEntry { Issuer = "GitHub", Label = "me", Secret = Base32.Decode("JBSWY3DPEHPK3PXP") });

        // Production-strength Argon2 here on purpose: this is the real unlock path.
        using var key = VaultFile.Create(path, Encoding.UTF8.GetBytes("passphrase"), data);
        Assert.True(File.Exists(path));
        Assert.False(File.Exists(path + ".tmp"));

        data.Entries.Add(new OtpEntry { Issuer = "AWS", Label = "root", Secret = Base32.Decode("GEZDGNBVGY3TQOJQ") });
        VaultFile.Save(path, key, data);
        Assert.True(File.Exists(path + ".bak"));

        var (key2, reopened) = VaultFile.Open(path, Encoding.UTF8.GetBytes("passphrase"));
        using (key2)
        {
            Assert.Equal(2, reopened.Entries.Count);
            Assert.Equal("AWS", reopened.Entries[1].Issuer);
            Assert.Equal(Base32.Decode("GEZDGNBVGY3TQOJQ"), reopened.Entries[1].Secret);
            Assert.Equal(OtpAlgorithm.Sha1, reopened.Entries[1].Algorithm);
        }

        Assert.Throws<VaultDecryptException>(() => VaultFile.Open(path, Encoding.UTF8.GetBytes("Passphrase")));
    }

    [Fact]
    public void Passphrase_Buffer_Is_Zeroed_After_Use()
    {
        var path = Path.Combine(_dir, "z.wrdn");
        var pw = Encoding.UTF8.GetBytes("secret words");
        using var key = VaultFile.Create(path, pw, new VaultData());
        Assert.All(pw, b => Assert.Equal(0, b));
    }
}

public class AccountKeyTests
{
    [Fact]
    public void Format_Parse_RoundTrip()
    {
        using var key = AccountKey.Generate();
        var text = key.Format();
        Assert.Matches("^([A-Z2-7]{5}-){6}[A-Z2-7]{5}$", text);

        Assert.True(AccountKey.TryParse(text.ToLowerInvariant().Replace("-", " "), out var parsed, out var err), err);
        Assert.NotNull(parsed);
        using (parsed)
        {
            Assert.Equal(key.Raw, parsed.Raw);
            Assert.Equal(key.AccountId, parsed.AccountId);
            Assert.Equal(key.SigningPublicKey, parsed.SigningPublicKey);
            Assert.Equal(key.VaultKey, parsed.VaultKey);
        }
    }

    [Fact]
    public void Typo_Is_Caught_By_Checksum()
    {
        using var key = AccountKey.Generate();
        var chars = key.Format().ToCharArray();
        chars[0] = chars[0] == 'A' ? 'B' : 'A';
        Assert.False(AccountKey.TryParse(new string(chars), out _, out var err));
        Assert.Contains("Checksum", err);
    }

    [Fact]
    public void Derived_Material_Is_Independent()
    {
        using var key = AccountKey.Generate();
        Assert.NotEqual(key.Raw, key.VaultKey.Take(20).ToArray());
        Assert.Equal(64, key.AccountId.Length);
        Assert.Equal(32, key.SigningPublicKey.Length);
        Assert.Equal(64, key.SigningPrivateKey.Length);
        Assert.Equal(64, key.Sign(new byte[] { 1, 2, 3 }).Length);
    }
}

public class SyncMergeTests
{
    private static OtpEntry E(Guid id, string issuer, long updated, bool deleted = false)
        => new() { Id = id, Issuer = issuer, Label = "x", Secret = new byte[] { 1 }, UpdatedAt = updated, CreatedAt = 1, Deleted = deleted };

    [Fact]
    public void Newer_Wins_And_Union_Is_Kept()
    {
        var a = Guid.NewGuid(); var b = Guid.NewGuid(); var c = Guid.NewGuid();
        var local = new[] { E(a, "local-old", 10), E(b, "only-local", 5) };
        var remote = new[] { E(a, "remote-new", 20), E(c, "only-remote", 7) };

        var merged = SyncMerge.Merge(local, remote);
        Assert.Equal(3, merged.Count);
        Assert.Equal("remote-new", merged.Single(e => e.Id == a).Issuer);
        Assert.Contains(merged, e => e.Id == b);
        Assert.Contains(merged, e => e.Id == c);
    }

    [Fact]
    public void Tombstone_Beats_Stale_Edit_And_Ties()
    {
        var a = Guid.NewGuid();
        var merged = SyncMerge.Merge(new[] { E(a, "edited", 10) }, new[] { E(a, "gone", 10, deleted: true) });
        Assert.True(merged.Single().Deleted);

        var merged2 = SyncMerge.Merge(new[] { E(a, "gone", 10, deleted: true) }, new[] { E(a, "edited-later", 11) });
        Assert.False(merged2.Single().Deleted);
    }

    [Fact]
    public void CountDifferences_Zero_When_Identical()
    {
        var a = Guid.NewGuid();
        var list = new[] { E(a, "x", 1) };
        Assert.Equal(0, SyncMerge.CountDifferences(list, list));
        Assert.Equal(1, SyncMerge.CountDifferences(list, new[] { E(a, "y", 2) }));
    }
}
