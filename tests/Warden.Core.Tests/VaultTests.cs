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

    private static byte[] Pw(string s) => Encoding.UTF8.GetBytes(s);

    [Fact]
    public void Create_Open_Save_Keeps_Backup()
    {
        var path = Path.Combine(_dir, "v.wrdn");
        var data = new VaultData();
        data.Entries.Add(new OtpEntry { Issuer = "GitHub", Label = "me", Secret = Base32.Decode("JBSWY3DPEHPK3PXP") });

        // Production-strength Argon2 here on purpose: this is the real unlock path.
        var vmk = KeySlots.NewVmk();
        var header = new VaultHeader { Slots = { KeySlots.NewPassphrase(vmk, Pw("passphrase")) } };
        using var key = VaultFile.Create(path, vmk, header, data);
        Assert.True(File.Exists(path));
        Assert.False(File.Exists(path + ".tmp"));

        data.Entries.Add(new OtpEntry { Issuer = "AWS", Label = "root", Secret = Base32.Decode("GEZDGNBVGY3TQOJQ") });
        VaultFile.Save(path, key, data);
        Assert.True(File.Exists(path + ".bak"));

        var readHeader = VaultFile.ReadHeader(path)!;
        var slot = readHeader.Find(SlotType.Passphrase)!;
        var vmk2 = KeySlots.UnwrapPassphrase(slot, Pw("passphrase"));
        var (key2, reopened) = VaultFile.Open(path, vmk2);
        using (key2)
        {
            Assert.Equal(2, reopened.Entries.Count);
            Assert.Equal("AWS", reopened.Entries[1].Issuer);
            Assert.Equal(Base32.Decode("GEZDGNBVGY3TQOJQ"), reopened.Entries[1].Secret);
        }

        Assert.Throws<VaultDecryptException>(() => KeySlots.UnwrapPassphrase(slot, Pw("Passphrase")));
    }

    [Fact]
    public void Multiple_Slots_Open_The_Same_Vault_And_Removal_Works()
    {
        var path = Path.Combine(_dir, "slots.wrdn");
        var vmk = KeySlots.NewVmk();
        var (recoverySlot, recoveryKey) = KeySlots.NewRecovery(vmk);
        var header = new VaultHeader { Slots = { KeySlots.NewPassphrase(vmk, Pw("first passphrase")), recoverySlot } };
        var data = new VaultData();
        data.Entries.Add(new OtpEntry { Issuer = "X", Label = "y", Secret = new byte[] { 1, 2, 3 } });
        using var key = VaultFile.Create(path, vmk, header, data);

        // Recovery key opens it.
        var h = VaultFile.ReadHeader(path)!;
        var viaRecovery = KeySlots.UnwrapRecovery(h.Find(SlotType.Recovery)!, recoveryKey);
        Assert.Equal(vmk, viaRecovery);
        Assert.Throws<VaultDecryptException>(() => KeySlots.UnwrapRecovery(h.Find(SlotType.Recovery)!, HumanKey.Generate()));

        // Remove the passphrase slot: header-only change, body untouched, recovery still works.
        key.Header.Slots.RemoveAll(s => s.Type == SlotType.Passphrase);
        VaultFile.Save(path, key, data);
        var h2 = VaultFile.ReadHeader(path)!;
        Assert.Null(h2.Find(SlotType.Passphrase));
        var (k3, d3) = VaultFile.Open(path, KeySlots.UnwrapRecovery(h2.Find(SlotType.Recovery)!, recoveryKey));
        using (k3) Assert.Single(d3.Entries);
    }

    [Fact]
    public void Slot_Wrap_Is_Bound_To_Its_Slot()
    {
        var vmk = KeySlots.NewVmk();
        var kek = new byte[32];
        var a = KeySlots.WrapWithKek(SlotType.Recovery, vmk, kek);
        var b = KeySlots.WrapWithKek(SlotType.Recovery, vmk, kek);
        // Moving a wrap between slots (different id) must fail even with the right KEK.
        b.Wrap = a.Wrap;
        Assert.Throws<VaultDecryptException>(() => KeySlots.UnwrapWithKek(b, kek));
        Assert.Equal(vmk, KeySlots.UnwrapWithKek(a, kek));
    }

    [Fact]
    public void Legacy_Format1_Vault_Migrates_To_Format2()
    {
        var path = Path.Combine(_dir, "legacy.wrdn");
        var kdf = new KdfParams(KdfParams.Argon2id13, 3, 8 * 1024 * 1024, new byte[16]);
        var legacyKey = VaultCrypto.DeriveKey(Pw("old pw"), kdf);
        var data = new VaultData();
        data.Entries.Add(new OtpEntry { Issuer = "Legacy", Label = "l", Secret = new byte[] { 9 } });
        File.WriteAllBytes(path, VaultCrypto.Seal(data.ToJsonBytes(), legacyKey, kdf));
        Assert.Null(VaultFile.ReadHeader(path));

        var (key, migrated) = VaultFile.OpenLegacyAndMigrate(path, Pw("old pw"));
        using (key)
        {
            Assert.Single(migrated.Entries);
            Assert.Equal("Legacy", migrated.Entries[0].Issuer);
        }
        var header = VaultFile.ReadHeader(path);
        Assert.NotNull(header);
        var vmk = KeySlots.UnwrapPassphrase(header!.Find(SlotType.Passphrase)!, Pw("old pw"));
        var (k2, d2) = VaultFile.Open(path, vmk);
        using (k2) Assert.Equal("Legacy", d2.Entries[0].Issuer);
    }

    [Fact]
    public void Backup_Export_Import_RoundTrip()
    {
        var path = Path.Combine(_dir, "b.wrdn");
        var data = new VaultData();
        data.Entries.Add(new OtpEntry { Issuer = "B", Label = "b", Secret = new byte[] { 4, 5 } });
        VaultFile.ExportBackup(path, Pw("backup pw"), data);
        var back = VaultFile.ImportBackup(path, Pw("backup pw"));
        Assert.Equal("B", back.Entries[0].Issuer);
        Assert.Throws<VaultDecryptException>(() => VaultFile.ImportBackup(path, Pw("nope nope nope")));
    }

    [Fact]
    public void Passphrase_Buffer_Is_Zeroed_After_Use()
    {
        var pw = Pw("secret words");
        var vmk = KeySlots.NewVmk();
        var slot = KeySlots.NewPassphrase(vmk, pw);
        Assert.NotEmpty(slot.Wrap);
        // KeySlots does not own the buffer; the app layer zeroes it. Make sure the slot does not reference it.
        Array.Clear(pw);
        Assert.Throws<VaultDecryptException>(() => KeySlots.UnwrapPassphrase(slot, pw));
    }
}

public class HumanKeyTests
{
    [Fact]
    public void Format_Parse_RoundTrip_And_Checksum()
    {
        var raw = HumanKey.Generate();
        var text = HumanKey.Format(raw);
        Assert.Matches("^([A-Z2-7]{5}-){6}[A-Z2-7]{5}$", text);
        Assert.True(HumanKey.TryParse(text.ToLowerInvariant().Replace("-", " "), out var parsed, out var err), err);
        Assert.Equal(raw, parsed);

        var chars = text.ToCharArray();
        chars[3] = chars[3] == 'A' ? 'B' : 'A';
        Assert.False(HumanKey.TryParse(new string(chars), out _, out var err2));
        Assert.Contains("Checksum", err2);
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
