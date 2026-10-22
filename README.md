# Warden

A Windows two-factor authenticator (TOTP/HOTP) with an encrypted local vault and optional
zero-knowledge sync, built on the Mullvad idea: **one random key is your whole account.**
No email, no password on the server, nothing to log.

Status: v0.1, personal use. Audited by nobody yet. Keep your important accounts' 2FA on a
second device until this has had time and eyes on it.

## What it does

- Stores TOTP/HOTP secrets in a vault file encrypted with your passphrase.
- Shows live codes with a countdown; click a code to copy it. The clipboard entry is kept out of
  Windows clipboard history and cloud clipboard, and cleared after 20 s (configurable).
- Add accounts by scanning the QR code on your screen, pasting an `otpauth://` link, or typing the key.
- Auto-locks after idle time and when Windows locks (Win+L). Locking wipes keys and secrets from memory.
- Encrypted backups (export/import).
- Optional sync between your machines through a tiny server that cannot read anything.

## Security model

### Local vault (`%LOCALAPPDATA%\Warden\vault.wrdn`)

| Layer | Choice |
|---|---|
| Key derivation | Argon2id, 3 passes, 256 MiB (libsodium "moderate"), 16-byte random salt |
| Encryption | XChaCha20-Poly1305 (AEAD) via libsodium |
| Header binding | Magic, version and KDF parameters are authenticated as associated data; a tampered header fails, it is not honoured |
| Header bounds | Argon2 parameters from the file are range-checked before use so a hostile file cannot demand 2 GB of RAM |
| Writes | Atomic: temp file then replace; previous version kept as `vault.wrdn.bak` |
| Passphrase handling | `PasswordBox.SecurePassword` → UTF-8 bytes → zeroed after key derivation; never a managed `string` |
| Memory | Derived key and each secret are zeroed on lock; HMAC buffers are zeroed after each code |

### Sync (optional)

```
account key (160 random bits, shown as 7×5 Base32 chars + checksum)
 ├─ HKDF("warden/v1/vault-key")  → 256-bit key that encrypts the sync blob   (never leaves the client)
 ├─ HKDF("warden/v1/sign-seed")  → Ed25519 keypair that signs every request (private half never leaves)
 └─ account id = SHA-256(Ed25519 public key)                                 (the only identifier the server knows)
```

- The server stores per account: public key, a version counter, one ciphertext blob. Nothing else.
  It cannot decrypt the blob, and it cannot be convinced to accept a write without the signing key.
- Every request is signed over `METHOD\npath\ntimestamp\nsha256(body)`; the server rejects
  timestamps more than 5 minutes off, bad signatures, and writes whose base version is stale (409
  carrying the current blob, so the client merges and retries).
- The blob's version is bound into the AEAD associated data, and the client refuses to accept a
  version lower than one it has already seen, so a server cannot roll you back or swap blobs.
- Account squatting is impossible: the account id must equal the hash of the public key presented at
  creation, and only the holder of the private key can ever write to it.
- Merge is per-entry, last write wins, with tombstones so a deletion is not resurrected by a stale device.
- The Worker has observability (request logging) turned off in `wrangler.toml`. Keep it off.

### What this does **not** protect against

- Malware or an administrator on the machine while the vault is unlocked. Any desktop authenticator,
  Proton's included, has the same limit. Phone-based 2FA (2FAS, hardware keys) is stronger for high-value accounts.
- Someone who gets your account key. It is the whole account; treat it like a bank password written on paper.
- Losing both the passphrase and the account key. There is no recovery by design.
- .NET's garbage collector copying secrets before they are zeroed. Zeroing is best effort in managed code.
- Bugs. Nobody has audited this. The crypto primitives are libsodium's and .NET's; the glue is mine.

## Layout

```
src/Warden.Core       TOTP/HOTP (RFC 6238/4226), Base32, otpauth URIs, vault format, sync client + merge
src/Warden.App        WPF app (.NET 8, Windows)
server/               Cloudflare Worker + Durable Object sync server (TypeScript, ~250 lines)
tests/                xUnit: RFC test vectors, vault tamper tests, key format, merge, and a live server round-trip
tools/SeedVault       Dev helper that creates a sample vault (and optionally a remote one)
tools/ui-smoke.ps1    Launches the app against the sample vault and screenshots it
```

## Build and run

Requires .NET 8 SDK (and Node 20+ only for the server).

```powershell
dotnet build Warden.sln
dotnet run --project src/Warden.App
```

Single-file release build:

```powershell
dotnet publish src/Warden.App -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true -o publish
publish\Warden.exe
```

Tests (all offline except the sync ones, which skip unless a server is running):

```powershell
dotnet test
# with the local server:
cd server; npm install; powershell -File dev-start.ps1; cd ..
$env:WARDEN_SYNC_URL = "http://localhost:8787"; dotnet test
```

## Deploying the sync server (free)

The server runs on Cloudflare Workers with a SQLite-backed Durable Object. Both are included in the
free plan; a personal vault is a few KB and a few requests a day, nowhere near the limits.

```powershell
cd server
npm install
npx wrangler login          # opens a browser; create a free Cloudflare account if needed
npm run deploy              # prints https://warden-sync.<your-subdomain>.workers.dev
```

Then in Warden: Settings → Server URL → paste that address → **Create new sync account**. Write the
35-character key down. On another machine: install Warden, same URL, **Connect with an existing key**.

Only `https://` server URLs are accepted; `http://` works for `localhost` only.

## Keyboard

| Key | Action |
|---|---|
| Ctrl+F | Search |
| Enter (in search) | Copy the first match |
| Ctrl+N | Add account |
| Ctrl+S | Sync now |
| Ctrl+, | Settings |
| Ctrl+L | Lock |
| F2 / Delete | Edit / delete the selected row |

## Not yet

Google Authenticator bulk import (`otpauth-migration://`), Windows Hello quick unlock, a system tray
mode, QR display for moving an account to a phone, code signing. Ideas welcome; this is a private
project for now.
