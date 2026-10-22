// Dev helper: acts as a brand-new PC pairing into an account, for testing the approval UI on the other side.
// Usage: dotnet run --project tools/PairProbe -- <serverUrl> [deviceName]
// Prints the pairing code, waits for approval, prints the SAS it computed, accepts, and lists what it pulled.
using Warden.Core;
using Warden.Core.Sync;

if (args.Length < 1) { Console.Error.WriteLine("usage: PairProbe <serverUrl> [deviceName]"); return 2; }
var serverUrl = args[0];
var name = args.Length > 1 ? args[1] : "Probe-PC";

using var session = await DeviceSyncEngine.StartPairingAsync(serverUrl, name);
Console.WriteLine($"CODE {session.Ticket.Code}");
Console.Out.Flush();

PairingOffer? offer = null;
var deadline = DateTime.UtcNow.AddMinutes(3);
while (offer is null && DateTime.UtcNow < deadline)
{
    await Task.Delay(1500);
    offer = await DeviceSyncEngine.PollPairingAsync(session);
}
if (offer is null) { Console.WriteLine("TIMEOUT"); return 1; }

Console.WriteLine($"SAS {offer.Sas}");
Console.WriteLine($"APPROVER {offer.ApproverName}");
var data = new VaultData();
var result = await DeviceSyncEngine.AcceptPairingAsync(data, session, offer);
Console.WriteLine($"RESULT {result.Outcome} entries={data.LiveEntries.Count()} epoch={data.DeviceSync!.Epoch}");
foreach (var e in data.LiveEntries) Console.WriteLine($"  - {e.DisplayName}");
return 0;
