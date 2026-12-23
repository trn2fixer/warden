# Warden

A Windows two-factor authenticator (TOTP/HOTP) with an encrypted local vault, a login that lives in your
PC's security chip instead of in your head, and sync between your PCs that works like a web of trust:
**a new PC gets in when a PC you already trust approves it.** No email, no password, no account.

Status: v0.4, personal use. Audited by nobody yet. Keep your important accounts' 2FA on a second device
until this has had time and eyes on it.

## What it does

- Stores TOTP/HOTP secrets in a vault file encrypted with a random master key. Steam Guard codes too.
- Shows live codes with a countdown ring; click a code to copy it. The clipboard entry is kept out of
  Windows clipboard history and cloud clipboard, and cleared after 20 s (configurable).
- Add accounts by scanning the QR code on your screen, pasting an `otpauth://` link, or typing the key.
- **Bring everything over from another authenticator in one go** (see below).
- Pin the accounts you use most to the top. Delete has an Undo.
- Show an account's setup QR code to move it to a phone.
- Auto-locks after idle time and when Windows locks (Win+L). Locking wipes keys and secrets from memory.
- Privacy: Warden's windows are left out of screenshots, recordings and screen sharing, and codes can be
  shown as dots until you click a row.
- Encrypted backups (export/import).
- Optional sync between your PCs through a tiny server that cannot read anything. After each sync Warden
  compares this PC's clock with the server's and warns when it is off, because time-based codes depend on it.

## Moving from another authenticator

Settings, Backup, **Import a file or picture** (or Ctrl+I, or the button on the empty list). Warden works
out the format from the content:

| From | What to give Warden |
|---|---|
| Google Authenticator | A picture of the "Transfer accounts" QR code, or scan it on screen (Settings, **Scan export QR on screen**; "Scan QR on screen" in the Add dialog reads it too). Large exports are split over several codes; Warden says which ones are still missing. |
| Aegis | Export with "Encrypt the vault" turned off (`.json`). |
| 2FAS | Backup exported without a password (`.2fas`). |
| Bitwarden | Export as `.json` (not the encrypted kind). Items with an authenticator key are imported. |
| FreeOTP+, andOTP, Raivo | Their plain JSON export. |
| Ente Auth and anything else | A text file with one `otpauth://` link per line. |

Accounts already in the vault (same secret) are skipped, so importing twice is harmless. Encrypted exports
are recognised and refused with a note on how to export without a password. An unencrypted export holds
every secret in plain text: Warden offers to delete the file right after the import.

The readers for Aegis, 2FAS, Bitwarden, FreeOTP+, andOTP and Raivo were written from those apps'
documented formats and tested against sample files, not against exports from real installs. The Google
Authenticator reader is tested against the export links published with the extract_otp_secrets project.

## Privacy switches

- **Keep Warden out of screenshots, recordings and screen sharing** (on by default). Windows leaves
  Warden's windows out of anything that captures the screen: Snipping Tool, Teams or Zoom sharing,
  recorders, remote-support tools that copy the screen. The unlock screen is always protected, because no
  setting can be read before the vault is open. Start `Warden.exe --allow-capture` to turn it off for one
  run. It stops accidental leaks; it does not stop a camera pointed at the monitor, or malware that
  already runs with your rights.
- **Hide codes until I click a row** (off by default). Rows show dots; clicking copies the code and shows
  it for 10 seconds.

## The login

The vault is encrypted with a random 256-bit master key. That key is never typed; it is wrapped by one
or more **unlock methods**, each stored as a slot in the vault header (the same idea as LUKS key slots).
Any slot opens the vault; adding or removing one rewrites only the header.

| Method | How it works | When to use it |
|---|---|---|
| **PIN · this PC** (default) | An RSA-2048 key is created *inside this PC's TPM* (Microsoft Platform Crypto Provider), non-exportable, with your PIN as its authorization value. The master key is RSA-OAEP-wrapped under it. The TPM checks the PIN itself and applies its dictionary-attack lockout (32 failures, then hours), so a 6-digit PIN is not brute-forceable the way a 6-digit password would be. The wrap is useless on any other machine or Windows account. Warden adds its own 5-strikes/30-second pause so a typo storm cannot walk the TPM into its lockout. | Daily use. |
| **Recovery key** | 35 characters (160 bits + checksum) created with every vault and shown once. HKDF → KEK → wraps the master key. Also derives the sync recovery identity (below). | Paper, in a drawer. The PC dies, Windows is reinstalled, you forget the PIN. |
| **Passphrase** | Argon2id (3 passes, 256 MiB) → KEK. Optional. | If you want something that works on any PC without paper. |
| Security key | FIDO2 hmac-secret slot type is defined but switched off until it can be tested on real hardware. | Later. |

At least one portable method (passphrase or recovery key) must always remain.

Older passphrase-only vaults (format 1) are migrated on first unlock and offered a PIN.

## Sync between your PCs (device trust)

```
account                     recovery identity  = Ed25519 + X25519 keys derived from the paper recovery key
 ├─ devices[]               each PC: Ed25519 (signs requests) + X25519 (receives keys), id = SHA-256(sign pub)
 ├─ epoch, wrapped{}        the vault key, sealed (crypto_box_seal) once per device and once for recovery
 └─ version, blob           entries encrypted with the vault key; AD = account | epoch | version
```

- **Start syncing** on the first PC: it generates a vault key, seals it to itself and to the recovery
  identity, and uploads the encrypted entries. The account id is SHA-256 of the recovery signing key.
- **Pair a new PC**: the new PC generates its keys and gets an 8-character rendezvous code from the server.
  On a trusted PC you type the code, see the new PC's name and **six check digits**, and approve. The
  trusted PC seals the vault key to the new PC's X25519 key and sends it through the server in a
  `crypto_box` only the new PC can open. The new PC shows the same six digits (both sides compute them
  from their X25519 shared secret); if the server swapped a key, the digits differ. Codes expire in 10 minutes.
- **Remove a PC**: a trusted PC generates a *new* vault key, re-encrypts the vault, seals the new key to every
  remaining PC and to recovery, and uploads all of it in one transaction. The removed PC's signature is
  no longer accepted and it holds no wrap for the new epoch: blind from then on.
- **Recover**: on a blank PC, type the paper recovery key. It derives the recovery identity, finds the
  account (the server keeps an index readable only with a signature from that key), unseals the vault key,
  registers the PC as a device, and pulls everything.
- **New recovery key**: generating one in Settings re-points the sync account's recovery identity at it.
- Every request is signed over `METHOD\npath\ntimestamp\nsha256(body)`; stale timestamps, unknown keys,
  stale versions and stale epochs are rejected. Clients refuse version or epoch rollbacks.
- The Worker has observability (request logging) turned off in `wrangler.toml`. Keep it off.

The server stores per account: public keys, sealed vault keys, a version counter and ciphertext. Nothing else.

### What this does **not** protect against

- Malware or an administrator on the machine while the vault is unlocked. Any desktop authenticator has
  the same limit. Phone-based 2FA or hardware keys are stronger for high-value accounts.
- Someone who has your paper recovery key. It opens the vault and rejoins sync; treat it like a bank card.
- Losing the PC *and* the recovery key *and* every other trusted PC. There is no recovery by design.
- Approving a pairing without comparing the six digits.
- .NET's garbage collector copying secrets before they are zeroed. Zeroing is best effort in managed code.
- Bugs. Nobody has audited this. The crypto primitives are libsodium's, Windows CNG's and .NET's; the glue is mine.

## Layout

```
src/Warden.Core       TOTP/HOTP (RFC 6238/4226), Base32, otpauth URIs, vault format + key slots, device-trust sync
src/Warden.App        WPF app (.NET 8, Windows): custom chrome, TPM key store, pairing dialogs
server/               Cloudflare Worker + Durable Objects sync server (TypeScript)
tests/                xUnit: RFC vectors, vault/slot tamper tests, merge, and live protocol round-trips
tools/SeedVault       Dev helper: sample vault (optionally with a sync account)
tools/PairProbe       Dev helper: plays a "new PC" pairing in, for testing the approval UI
tools/QrShow          Dev helper: shows a QR code in a window, or writes one to a PNG
tools/ui-check.ps1    UI check that never types (UI Automation): unlock, list, settings, imports, QR, undo, pin, lock, capture blocking
tools/ui-full.ps1     Keystroke walkthrough of the whole app with assertions (creates a vault with a TPM PIN)
tools/ui-pair.ps1     Keystroke walkthrough of approving a new PC
tools/build-release.ps1  Publishes the app and compiles the installer
```

## Build and run

Requires .NET 8 SDK (and Node 20+ only for the server).

```powershell
dotnet build Warden.sln
dotnet run --project src/Warden.App
```

Release build (installer in `dist\`):

```powershell
powershell -File tools\build-release.ps1                      # self-contained: runs on a PC without .NET
powershell -File tools\build-release.ps1 -FrameworkDependent  # 2 MB variant, needs the .NET 8 Desktop Runtime
powershell -File tools\build-release.ps1 -Install             # build, then install for this user
```

The installer is not code-signed, so Windows SmartScreen warns on download. Sign `Warden.exe` and the
installer before handing it to other people.

Tests (all offline except the sync ones, which skip unless a server is running):

```powershell
dotnet test
# with the local server:
cd server; npm install; powershell -File dev-start.ps1; cd ..
$env:WARDEN_SYNC_URL = "http://localhost:8787"; dotnet test
# the UI, without typing anything (safe while you use the PC; throwaway vault):
powershell -File tools\ui-check.ps1
```

When several PCs sync, update Warden on all of them. An older version cannot read account types that a
newer one added (Steam Guard) and reports a sync error until it is updated.

## Deploying the sync server (free)

Cloudflare Workers + SQLite-backed Durable Objects, both in the free plan.

```powershell
cd server
npm install
npx wrangler login          # opens a browser; create a free Cloudflare account if needed
npm run deploy              # prints https://warden-sync.<your-subdomain>.workers.dev
```

Then in Warden: Settings → Sync → Server URL → **Start syncing from this PC**. On another PC: same URL,
**Pair with another PC**, and approve it from the first one (Ctrl+P).

Only `https://` server URLs are accepted; `http://` works for `localhost` only.

## Keyboard

| Key | Action |
|---|---|
| Ctrl+F | Search |
| Enter (in search) | Copy the first match |
| Ctrl+N | Add account |
| Ctrl+I | Import from another authenticator |
| Ctrl+S | Sync now |
| Ctrl+P | Approve a new PC |
| Ctrl+, | Settings |
| Ctrl+L | Lock |
| F2 / Delete | Edit / delete the selected row |

## Not yet

FIDO2 security keys as an unlock method (needs hardware to test), Windows Hello (not available on this
machine's policy), a system tray mode with a global hotkey, a phone app, automatic updates, code signing.
