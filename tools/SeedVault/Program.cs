// Dev helper: creates a vault with sample entries for UI testing.
// Usage: dotnet run --project tools/SeedVault -- <path.wrdn> <passphrase> [syncServerUrl]
// The vault gets a passphrase slot and a recovery slot (recovery key printed). With a server URL, it also
// generates a sync account key, uploads the entries as version 1, and stores the sync settings in the vault.
using System.Text;
using Warden.Core;
using Warden.Core.Sync;

if (args.Length < 2) { Console.Error.WriteLine("usage: SeedVault <path.wrdn> <passphrase> [syncServerUrl]"); return 2; }
var path = args[0];
if (File.Exists(path)) File.Delete(path);

var data = new VaultData();
data.Entries.Add(new OtpEntry { Issuer = "GitHub", Label = "trn2fixer", Secret = Base32.Decode("JBSWY3DPEHPK3PXP") });
data.Entries.Add(new OtpEntry { Issuer = "Cloudflare", Label = "me@example.com", Secret = Base32.Decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), Algorithm = OtpAlgorithm.Sha256, Digits = 8 });
data.Entries.Add(new OtpEntry { Issuer = "Proton", Label = "warden-test", Secret = Base32.Decode("KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TFOQ") });
data.Entries.Add(new OtpEntry { Issuer = "", Label = "legacy-hotp-token", Secret = Base32.Decode("JBSWY3DPEHPK3PXP"), Type = OtpType.Hotp, Counter = 3 });

if (args.Length >= 3)
{
    using var key = AccountKey.Generate();
    data.Sync = new SyncSettings { AccountKey = (byte[])key.Raw.Clone(), ServerUrl = args[2] };
    var result = await SyncEngine.CreateRemoteAsync(data);
    Console.WriteLine($"Remote vault created at {args[2]} (version {result.RemoteVersion}); account key {key.Format()}");
}

var vmk = KeySlots.NewVmk();
var header = new VaultHeader();
header.Slots.Add(KeySlots.NewPassphrase(vmk, Encoding.UTF8.GetBytes(args[1])));
var (recoverySlot, recoveryKey) = KeySlots.NewRecovery(vmk);
header.Slots.Add(recoverySlot);
using var vaultKey = VaultFile.Create(path, vmk, header, data);
Console.WriteLine($"Seeded {data.Entries.Count} entries into {path}; recovery key {HumanKey.Format(recoveryKey)}");
return 0;
