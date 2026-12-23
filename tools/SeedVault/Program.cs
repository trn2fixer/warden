// Dev helper: creates a vault with sample entries for UI testing.
// Usage: dotnet run --project tools/SeedVault -- <path.wrdn> <passphrase> [syncServerUrl]
// The vault gets a passphrase slot and a recovery slot (recovery key printed). With a server URL, it also
// creates a device-trust sync account with this vault as the first device and uploads the entries.
using System.Text;
using Warden.Core;
using Warden.Core.Sync;

if (args.Length < 2) { Console.Error.WriteLine("usage: SeedVault <path.wrdn> <passphrase> [syncServerUrl]"); return 2; }
var path = args[0];
if (File.Exists(path)) File.Delete(path);

var data = new VaultData();
data.Entries.Add(new OtpEntry { Issuer = "GitHub", Label = "trn2fixer", Secret = Base32.Decode("JBSWY3DPEHPK3PXP") });
data.Entries.Add(new OtpEntry { Issuer = "Cloudflare", Label = "me@example.com", Secret = Base32.Decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), Algorithm = OtpAlgorithm.Sha256, Digits = 8 });
data.Entries.Add(new OtpEntry { Issuer = "Proton", Label = "warden-test", Secret = Base32.Decode("KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TFOQ"), Pinned = true });
data.Entries.Add(new OtpEntry { Issuer = "", Label = "legacy-hotp-token", Secret = Base32.Decode("JBSWY3DPEHPK3PXP"), Type = OtpType.Hotp, Counter = 3 });
data.Entries.Add(new OtpEntry { Issuer = "Steam", Label = "gamer", Secret = Base32.Decode("ONSWG4TFOQQGM33SEBZXIZLBNU"), Type = OtpType.Steam, Digits = Totp.SteamDigits });

var vmk = KeySlots.NewVmk();
var header = new VaultHeader();
header.Slots.Add(KeySlots.NewPassphrase(vmk, Encoding.UTF8.GetBytes(args[1])));
var (recoverySlot, recoveryKey) = KeySlots.NewRecovery(vmk);
header.Slots.Add(recoverySlot);

if (args.Length >= 3)
{
    var result = await DeviceSyncEngine.CreateAccountAsync(data, args[2], "Seed-PC", recoverySlot.SyncSignPub!, recoverySlot.SyncBoxPub!);
    Console.WriteLine($"Sync account created at {args[2]} (version {result.RemoteVersion}); this vault is device \"Seed-PC\"");
}

using var vaultKey = VaultFile.Create(path, vmk, header, data);
Console.WriteLine($"Seeded {data.Entries.Count} entries into {path}; recovery key {HumanKey.Format(recoveryKey)}");
return 0;
