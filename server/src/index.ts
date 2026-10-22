/**
 * Warden sync server: a zero-knowledge blob store on Cloudflare Workers + Durable Objects.
 *
 * The server never sees a vault key. It stores, per account: a version counter, one opaque encrypted
 * blob, the public keys of the devices allowed to touch it, and the vault key *sealed to each device*
 * (ciphertext only the device can open). No email, no password, no IP log.
 *
 * Every authenticated request carries
 *   Authorization: Warden ts=<unix seconds>,kid=<key id>,sig=<base64 Ed25519>
 * over   METHOD \n path \n ts \n sha256hex(body)
 *
 * ---- v1 (single shared account key; kid omitted) ----
 *   POST   /v1/accounts              { accountId, publicKey, blob }  -> 201 { version: 1 } | 409
 *   GET    /v1/vault/:accountId                                      -> 200 { version, blob } | 404
 *   PUT    /v1/vault/:accountId      { baseVersion, blob }           -> 200 { version } | 409 { version, blob }
 *   DELETE /v1/accounts/:accountId                                   -> 204
 *
 * ---- v2 (per-device keys, pairing, revocation with key rotation) ----
 *   POST   /v2/accounts                 { accountId, recovery{signPub, boxPub}, device{signPub, boxPub, name}, wrapped{<deviceId>, recovery}, blob }
 *                                       signed by the new device (kid = deviceId)              -> 201 { epoch: 1, version: 1 } | 409
 *   GET    /v2/accounts/:id             signed by a device or by recovery (kid = "recovery")   -> 200 { epoch, version, blob, devices[], wrapped, recoveryBoxPub }
 *   PUT    /v2/accounts/:id/blob        { baseVersion, blob }                                  -> 200 { version } | 409 { version, blob }
 *   POST   /v2/accounts/:id/devices     { device, wrapped, pairCode?, bundle? }  signed by device or recovery -> 201
 *   POST   /v2/accounts/:id/rotate      { removeDeviceId, epoch, wrapped{...all remaining, recovery}, blob, baseVersion } -> 200 { epoch, version } | 409
 *   POST   /v2/accounts/:id/recovery    { recovery{signPub, boxPub}, wrapped }  signed by device -> 200
 *   GET    /v2/accounts/:id/pair/:code  signed by device                                       -> 200 { device{signPub, boxPub, name} } | 404
 *   DELETE /v2/accounts/:id             signed by device or recovery                           -> 204
 *
 *   POST   /v2/pair                     { signPub, boxPub, name }   (no auth)  -> 201 { code, pollToken }
 *   GET    /v2/pair/:code/result?token=<pollToken>                  (no auth)  -> 200 { pending: true } | 200 { bundle, accountId } | 404
 *
 * Pairing sessions live 10 minutes. The code is only a rendezvous: the bundle it carries is encrypted
 * to the new device's key, and both sides show a short authentication string so a swapped key is noticed.
 */
import { DurableObject } from "cloudflare:workers";

export interface Env {
  VAULTS: DurableObjectNamespace<VaultObject>;
  PAIRINGS: DurableObjectNamespace<PairingObject>;
  INDEX: DurableObjectNamespace<IndexObject>;
}

const MAX_BODY_BYTES = 1_500_000;
const MAX_BLOB_BYTES = 1_048_576;
const MAX_CLOCK_SKEW_SECONDS = 300;
const PAIRING_TTL_MS = 10 * 60 * 1000;
const MAX_DEVICES = 20;
const HEX64 = /^[0-9a-f]{64}$/;
const PAIR_CODE = /^[A-Z2-7]{8}$/;

const JSON_HEADERS = { "content-type": "application/json", "cache-control": "no-store" };
function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: JSON_HEADERS });
}
function error(status: number, message: string): Response {
  return json(status, { error: message });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const parts = url.pathname.split("/").filter(Boolean);
    const len = Number(request.headers.get("content-length") ?? "0");
    if (len > MAX_BODY_BYTES) return error(413, "Body too large.");

    // ---- v1 ----
    if (parts[0] === "v1") {
      let accountId: string | undefined;
      if (request.method === "POST" && parts.length === 2 && parts[1] === "accounts") {
        const bodyText = await request.clone().text();
        if (bodyText.length > MAX_BODY_BYTES) return error(413, "Body too large.");
        try { accountId = (JSON.parse(bodyText) as { accountId?: unknown }).accountId as string | undefined; }
        catch { return error(400, "Body is not JSON."); }
      } else if (parts.length === 3 && ((parts[1] === "vault" && (request.method === "GET" || request.method === "PUT")) ||
                                         (parts[1] === "accounts" && request.method === "DELETE"))) {
        accountId = parts[2];
      } else {
        return error(404, "Not found.");
      }
      if (typeof accountId !== "string" || !HEX64.test(accountId)) return error(400, "Invalid account id.");
      return env.VAULTS.get(env.VAULTS.idFromName("v1:" + accountId)).fetch(request);
    }

    // ---- v2 ----
    if (parts[0] === "v2") {
      if (parts[1] === "recover" && parts[2] === "lookup" && request.method === "GET") {
        return env.INDEX.get(env.INDEX.idFromName("index")).fetch(request);
      }
      if (parts[1] === "pair") {
        if (request.method === "POST" && parts.length === 2) {
          // Mint a code here so the DO name is the code itself.
          const code = randomCode();
          const headers = new Headers(request.headers);
          headers.set("x-warden-pair-code", code);
          return env.PAIRINGS.get(env.PAIRINGS.idFromName(code)).fetch(new Request(request.url, { method: "POST", headers, body: request.body }));
        }
        if (request.method === "GET" && parts.length === 4 && parts[3] === "result" && PAIR_CODE.test(parts[2])) {
          return env.PAIRINGS.get(env.PAIRINGS.idFromName(parts[2])).fetch(request);
        }
        return error(404, "Not found.");
      }
      if (parts[1] === "accounts") {
        let accountId: string | undefined;
        if (request.method === "POST" && parts.length === 2) {
          const bodyText = await request.clone().text();
          if (bodyText.length > MAX_BODY_BYTES) return error(413, "Body too large.");
          try { accountId = (JSON.parse(bodyText) as { accountId?: unknown }).accountId as string | undefined; }
          catch { return error(400, "Body is not JSON."); }
        } else if (parts.length >= 3) {
          accountId = parts[2];
        }
        if (typeof accountId !== "string" || !HEX64.test(accountId)) return error(400, "Invalid account id.");
        return env.VAULTS.get(env.VAULTS.idFromName("v2:" + accountId)).fetch(request);
      }
    }
    return error(404, "Not found.");
  },
} satisfies ExportedHandler<Env>;

// =====================================================================================================
// Vault / account object. Handles both v1 (single key) and v2 (device registry) records.
// =====================================================================================================

type V1Row = Record<string, SqlStorageValue> & { pubkey: ArrayBuffer; version: number; blob: ArrayBuffer };

interface DeviceRecord { signPub: string; boxPub: string; name: string; addedAt: number; }
interface V2Account {
  recovery: { signPub: string; boxPub: string };
  devices: Record<string, DeviceRecord>;        // deviceId -> record
  epoch: number;
  wrapped: Record<string, string>;              // deviceId | "recovery" -> sealed VK (base64)
  version: number;
  blob: string;                                 // base64
  updatedAt: number;
}

export class VaultObject extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ensureSchema();
  }

  private ensureSchema(): void {
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS vault (
        id         INTEGER PRIMARY KEY CHECK (id = 1),
        pubkey     BLOB    NOT NULL,
        version    INTEGER NOT NULL,
        blob       BLOB    NOT NULL,
        updated_at INTEGER NOT NULL
      )`);
  }

  async fetch(request: Request): Promise<Response> {
    this.ensureSchema();
    const url = new URL(request.url);
    const parts = url.pathname.split("/").filter(Boolean);
    const body = new Uint8Array(await request.arrayBuffer());
    if (body.byteLength > MAX_BODY_BYTES) return error(413, "Body too large.");

    const auth = parseAuth(request.headers.get("authorization"));
    if (!auth) return error(401, "Missing or malformed Authorization header.");
    const now = Math.floor(Date.now() / 1000);
    if (Math.abs(now - auth.ts) > MAX_CLOCK_SKEW_SECONDS) return error(401, "Request timestamp is too far from server time.");

    return parts[0] === "v2" ? this.handleV2(request, url, parts, body, auth) : this.handleV1(request, url, parts, body, auth);
  }

  // ---------------------------------------------------------------- v1

  private async handleV1(request: Request, url: URL, parts: string[], body: Uint8Array, auth: Auth): Promise<Response> {
    const row = this.loadV1();

    if (request.method === "POST") {
      let parsed: { accountId?: string; publicKey?: string; blob?: string };
      try { parsed = JSON.parse(new TextDecoder().decode(body)); } catch { return error(400, "Body is not JSON."); }
      const publicKey = decodeBase64(parsed.publicKey, 32);
      const blob = decodeBase64(parsed.blob);
      if (!publicKey) return error(400, "publicKey must be 32 bytes, base64.");
      if (!blob || blob.byteLength === 0 || blob.byteLength > MAX_BLOB_BYTES) return error(400, "blob missing or too large.");
      if (typeof parsed.accountId !== "string" || parsed.accountId !== await sha256Hex(publicKey)) return error(400, "accountId must be SHA-256 of publicKey.");
      if (!(await verify(publicKey, request.method, url.pathname, auth, body))) return error(401, "Bad signature.");
      if (row) return error(409, "Account already exists.");
      this.ctx.storage.sql.exec("INSERT INTO vault (id, pubkey, version, blob, updated_at) VALUES (1, ?, 1, ?, ?)", publicKey, blob, Date.now());
      return json(201, { version: 1 });
    }

    if (!row) return error(404, "No vault for this account.");
    if (!(await verify(new Uint8Array(row.pubkey), request.method, url.pathname, auth, body))) return error(401, "Bad signature.");

    if (request.method === "GET") return json(200, { version: row.version, blob: encodeBase64(new Uint8Array(row.blob)) });

    if (request.method === "PUT") {
      let parsed: { baseVersion?: unknown; blob?: string };
      try { parsed = JSON.parse(new TextDecoder().decode(body)); } catch { return error(400, "Body is not JSON."); }
      const blob = decodeBase64(parsed.blob);
      if (!blob || blob.byteLength === 0 || blob.byteLength > MAX_BLOB_BYTES) return error(400, "blob missing or too large.");
      if (typeof parsed.baseVersion !== "number" || !Number.isInteger(parsed.baseVersion)) return error(400, "baseVersion must be an integer.");
      if (parsed.baseVersion !== row.version) return json(409, { version: row.version, blob: encodeBase64(new Uint8Array(row.blob)) });
      const next = row.version + 1;
      this.ctx.storage.sql.exec("UPDATE vault SET version = ?, blob = ?, updated_at = ? WHERE id = 1", next, blob, Date.now());
      return json(200, { version: next });
    }

    if (request.method === "DELETE") {
      await this.ctx.storage.deleteAll();
      return new Response(null, { status: 204, headers: { "cache-control": "no-store" } });
    }
    return error(405, "Method not allowed.");
  }

  private loadV1(): V1Row | null {
    const rows = this.ctx.storage.sql.exec<V1Row>("SELECT pubkey, version, blob FROM vault WHERE id = 1").toArray();
    return rows.length ? rows[0] : null;
  }

  // ---------------------------------------------------------------- v2

  private async loadV2(): Promise<V2Account | undefined> {
    return await this.ctx.storage.get<V2Account>("account");
  }

  private async handleV2(request: Request, url: URL, parts: string[], body: Uint8Array, auth: Auth): Promise<Response> {
    // parts: ["v2", "accounts", id?, sub?, arg?]
    const sub = parts[3];
    const account = await this.loadV2();
    const text = () => new TextDecoder().decode(body);

    // ---- create ----
    if (request.method === "POST" && parts.length === 2) {
      let p: { accountId?: string; recovery?: { signPub?: string; boxPub?: string }; device?: DeviceIn; wrapped?: Record<string, string>; blob?: string };
      try { p = JSON.parse(text()); } catch { return error(400, "Body is not JSON."); }
      const recovery = checkKeys(p.recovery);
      const device = checkDevice(p.device);
      const blob = decodeBase64(p.blob);
      if (!recovery) return error(400, "recovery must carry 32-byte signPub and boxPub.");
      if (!device) return error(400, "device must carry 32-byte signPub, boxPub and a name.");
      if (!blob || blob.byteLength === 0 || blob.byteLength > MAX_BLOB_BYTES) return error(400, "blob missing or too large.");
      if (typeof p.accountId !== "string" || !HEX64.test(p.accountId)) return error(400, "Invalid account id.");
      const deviceId = await sha256Hex(decodeBase64(device.signPub, 32)!);
      if (auth.kid !== deviceId) return error(401, "kid must be the new device's id.");
      if (!(await verify(decodeBase64(device.signPub, 32)!, request.method, url.pathname, auth, body))) return error(401, "Bad signature.");
      const wrapped = checkWrapped(p.wrapped, [deviceId, "recovery"]);
      if (!wrapped) return error(400, "wrapped must contain sealed keys for the device and for recovery.");
      if (account) return error(409, "Account already exists.");
      const created: V2Account = {
        recovery, devices: { [deviceId]: { ...device, addedAt: Date.now() } }, epoch: 1, wrapped,
        version: 1, blob: p.blob!, updatedAt: Date.now(),
      };
      await this.ctx.storage.put("account", created);
      await this.indexRecovery(recovery.signPub, p.accountId);
      return json(201, { epoch: 1, version: 1 });
    }

    if (!account) return error(404, "No account.");

    // ---- authenticate: a registered device or the recovery identity ----
    const signer = auth.kid === "recovery" ? account.recovery.signPub : account.devices[auth.kid]?.signPub;
    if (!signer) return error(401, "Unknown key id.");
    if (!(await verify(decodeBase64(signer, 32)!, request.method, url.pathname, auth, body))) return error(401, "Bad signature.");
    const isDevice = auth.kid !== "recovery";

    // ---- read ----
    if (request.method === "GET" && parts.length === 3) {
      return json(200, {
        epoch: account.epoch,
        version: account.version,
        blob: account.blob,
        devices: Object.entries(account.devices).map(([id, d]) => ({ id, name: d.name, boxPub: d.boxPub, addedAt: d.addedAt })),
        wrapped: account.wrapped[auth.kid] ?? null,
        recoveryBoxPub: account.recovery.boxPub,
      });
    }

    // ---- blob write ----
    if (request.method === "PUT" && sub === "blob" && isDevice) {
      let p: { baseVersion?: unknown; blob?: string };
      try { p = JSON.parse(text()); } catch { return error(400, "Body is not JSON."); }
      const blob = decodeBase64(p.blob);
      if (!blob || blob.byteLength === 0 || blob.byteLength > MAX_BLOB_BYTES) return error(400, "blob missing or too large.");
      if (typeof p.baseVersion !== "number" || !Number.isInteger(p.baseVersion)) return error(400, "baseVersion must be an integer.");
      if (p.baseVersion !== account.version) return json(409, { version: account.version, blob: account.blob });
      account.version += 1;
      account.blob = p.blob!;
      account.updatedAt = Date.now();
      await this.ctx.storage.put("account", account);
      return json(200, { version: account.version });
    }

    // ---- add device (pairing approval or recovery re-join) ----
    if (request.method === "POST" && sub === "devices" && parts.length === 4) {
      let p: { device?: DeviceIn; wrapped?: string; pairCode?: string; bundle?: string };
      try { p = JSON.parse(text()); } catch { return error(400, "Body is not JSON."); }
      const device = checkDevice(p.device);
      if (!device) return error(400, "device must carry 32-byte signPub, boxPub and a name.");
      if (!decodeBase64(p.wrapped) || p.wrapped!.length > 400) return error(400, "wrapped must be the sealed key for the device.");
      if (Object.keys(account.devices).length >= MAX_DEVICES) return error(409, "Too many devices.");
      const deviceId = await sha256Hex(decodeBase64(device.signPub, 32)!);
      account.devices[deviceId] = { ...device, addedAt: Date.now() };
      account.wrapped[deviceId] = p.wrapped!;
      account.updatedAt = Date.now();
      if (p.pairCode !== undefined) {
        if (typeof p.pairCode !== "string" || !PAIR_CODE.test(p.pairCode) || !decodeBase64(p.bundle) || p.bundle!.length > 4096)
          return error(400, "pairCode and bundle are required together.");
        const stub = this.env.PAIRINGS.get(this.env.PAIRINGS.idFromName(p.pairCode));
        const res = await stub.fetch(new Request("https://pairing/internal/complete", {
          method: "POST", headers: JSON_HEADERS, body: JSON.stringify({ accountId: parts[2], bundle: p.bundle, deviceId }),
        }));
        if (!res.ok) return error(res.status === 404 ? 404 : 502, "Pairing session not found or expired.");
      }
      await this.ctx.storage.put("account", account);
      return json(201, { deviceId });
    }

    // ---- pairing lookup: fetch the new device's public keys ----
    if (request.method === "GET" && sub === "pair" && parts.length === 5 && isDevice) {
      const code = parts[4];
      if (!PAIR_CODE.test(code)) return error(400, "Bad code.");
      const stub = this.env.PAIRINGS.get(this.env.PAIRINGS.idFromName(code));
      const res = await stub.fetch(new Request("https://pairing/internal/peek", { method: "GET" }));
      if (!res.ok) return error(404, "No pairing request with that code (it may have expired).");
      return new Response(res.body, { status: 200, headers: JSON_HEADERS });
    }

    // ---- rotate: remove a device and move everyone to a new vault key ----
    if (request.method === "POST" && sub === "rotate" && isDevice) {
      let p: { removeDeviceId?: string; epoch?: unknown; wrapped?: Record<string, string>; blob?: string; baseVersion?: unknown };
      try { p = JSON.parse(text()); } catch { return error(400, "Body is not JSON."); }
      if (typeof p.removeDeviceId !== "string" || !account.devices[p.removeDeviceId]) return error(400, "removeDeviceId is not a device of this account.");
      if (p.removeDeviceId === auth.kid) return error(400, "A device cannot remove itself; use another device.");
      if (p.epoch !== account.epoch + 1) return json(409, { epoch: account.epoch, version: account.version, blob: account.blob });
      if (p.baseVersion !== account.version) return json(409, { epoch: account.epoch, version: account.version, blob: account.blob });
      const blob = decodeBase64(p.blob);
      if (!blob || blob.byteLength === 0 || blob.byteLength > MAX_BLOB_BYTES) return error(400, "blob missing or too large.");
      const remaining = Object.keys(account.devices).filter((id) => id !== p.removeDeviceId);
      const wrapped = checkWrapped(p.wrapped, [...remaining, "recovery"]);
      if (!wrapped) return error(400, "wrapped must contain sealed keys for every remaining device and for recovery.");
      delete account.devices[p.removeDeviceId];
      account.epoch += 1;
      account.wrapped = wrapped;
      account.version += 1;
      account.blob = p.blob!;
      account.updatedAt = Date.now();
      await this.ctx.storage.put("account", account);
      return json(200, { epoch: account.epoch, version: account.version });
    }

    // ---- replace recovery identity (after the user generated a new recovery key) ----
    if (request.method === "POST" && sub === "recovery" && isDevice) {
      let p: { recovery?: { signPub?: string; boxPub?: string }; wrapped?: string };
      try { p = JSON.parse(text()); } catch { return error(400, "Body is not JSON."); }
      const recovery = checkKeys(p.recovery);
      if (!recovery || !decodeBase64(p.wrapped) || p.wrapped!.length > 400) return error(400, "recovery keys and wrapped are required.");
      account.recovery = recovery;
      account.wrapped["recovery"] = p.wrapped!;
      account.updatedAt = Date.now();
      await this.ctx.storage.put("account", account);
      await this.indexRecovery(recovery.signPub, parts[2]);
      return json(200, { ok: true });
    }

    if (request.method === "DELETE" && parts.length === 3) {
      await this.ctx.storage.deleteAll();
      return new Response(null, { status: 204, headers: { "cache-control": "no-store" } });
    }

    return error(404, "Not found.");
  }

  /** Lets a recovery key find its account later: index[sha256(recovery signPub)] = accountId. */
  private async indexRecovery(signPubB64: string, accountId: string): Promise<void> {
    const key = await sha256Hex(decodeBase64(signPubB64, 32)!);
    const stub = this.env.INDEX.get(this.env.INDEX.idFromName("index"));
    await stub.fetch(new Request("https://index/internal/put", {
      method: "POST", headers: JSON_HEADERS, body: JSON.stringify({ key, accountId }),
    }));
  }
}

// =====================================================================================================
// Recovery index: maps a recovery public key to its account id, so a paper key alone can find the account.
// Reading requires a signature from that very key, so the index leaks nothing to anyone else.
// =====================================================================================================

export class IndexObject extends DurableObject<Env> {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.hostname === "index" && url.pathname === "/internal/put" && request.method === "POST") {
      const p = (await request.json()) as { key: string; accountId: string };
      if (!HEX64.test(p.key) || !HEX64.test(p.accountId)) return error(400, "Bad index entry.");
      await this.ctx.storage.put("k:" + p.key, p.accountId);
      return json(200, { ok: true });
    }

    // GET /v2/recover/lookup?signPub=<base64>   Authorization: Warden ts=..,kid=recovery,sig=..
    if (request.method === "GET") {
      const auth = parseAuth(request.headers.get("authorization"));
      if (!auth || auth.kid !== "recovery") return error(401, "Missing or malformed Authorization header.");
      const now = Math.floor(Date.now() / 1000);
      if (Math.abs(now - auth.ts) > MAX_CLOCK_SKEW_SECONDS) return error(401, "Request timestamp is too far from server time.");
      const signPub = decodeBase64(url.searchParams.get("signPub"), 32);
      if (!signPub) return error(400, "signPub (32 bytes, base64) is required.");
      if (!(await verify(signPub, request.method, url.pathname, auth, new Uint8Array(0)))) return error(401, "Bad signature.");
      const accountId = await this.ctx.storage.get<string>("k:" + await sha256Hex(signPub));
      if (!accountId) return error(404, "No account for this recovery key.");
      return json(200, { accountId });
    }
    return error(405, "Method not allowed.");
  }
}

// =====================================================================================================
// Pairing rendezvous object: one per code, lives 10 minutes.
// =====================================================================================================

interface PairingRecord { device: DeviceIn; pollToken: string; createdAt: number; bundle?: string; accountId?: string; deviceId?: string; }

export class PairingObject extends DurableObject<Env> {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const record = await this.ctx.storage.get<PairingRecord>("pairing");
    const fresh = record && Date.now() - record.createdAt < PAIRING_TTL_MS ? record : undefined;
    if (record && !fresh) await this.ctx.storage.deleteAll();

    // Internal routes are only reachable through the Vault object's stub (the Worker router never forwards them).
    if (url.hostname === "pairing" && url.pathname === "/internal/peek") {
      if (!fresh) return error(404, "No pairing.");
      return json(200, { device: fresh.device });
    }
    if (url.hostname === "pairing" && url.pathname === "/internal/complete") {
      if (!fresh) return error(404, "No pairing.");
      if (fresh.bundle) return error(409, "Already completed.");
      const p = (await request.json()) as { accountId: string; bundle: string; deviceId: string };
      fresh.bundle = p.bundle;
      fresh.accountId = p.accountId;
      fresh.deviceId = p.deviceId;
      await this.ctx.storage.put("pairing", fresh);
      return json(200, { ok: true });
    }

    if (request.method === "POST") {
      const code = request.headers.get("x-warden-pair-code");
      if (!code || !PAIR_CODE.test(code)) return error(400, "Bad code.");
      if (fresh) return error(409, "Code collision; try again.");
      let p: DeviceIn | undefined;
      try { p = (await request.json()) as DeviceIn; } catch { return error(400, "Body is not JSON."); }
      const device = checkDevice(p);
      if (!device) return error(400, "signPub, boxPub (32 bytes, base64) and name are required.");
      const pollToken = toHex(crypto.getRandomValues(new Uint8Array(32)));
      await this.ctx.storage.put("pairing", { device, pollToken, createdAt: Date.now() } satisfies PairingRecord);
      await this.ctx.storage.setAlarm(Date.now() + PAIRING_TTL_MS);
      return json(201, { code, pollToken, expiresInSeconds: PAIRING_TTL_MS / 1000 });
    }

    if (request.method === "GET") {
      if (!fresh) return error(404, "No pairing request with that code (it may have expired).");
      const token = url.searchParams.get("token") ?? "";
      if (!constantTimeEqual(token, fresh.pollToken)) return error(401, "Bad token.");
      if (!fresh.bundle) return json(200, { pending: true });
      await this.ctx.storage.deleteAll();   // one-shot delivery
      return json(200, { pending: false, accountId: fresh.accountId, bundle: fresh.bundle, deviceId: fresh.deviceId });
    }
    return error(405, "Method not allowed.");
  }

  async alarm(): Promise<void> {
    await this.ctx.storage.deleteAll();
  }
}

// =====================================================================================================
// helpers
// =====================================================================================================

interface Auth { ts: number; kid: string; sig: Uint8Array; }
interface DeviceIn { signPub: string; boxPub: string; name: string; }

function parseAuth(header: string | null): Auth | null {
  if (!header || !header.startsWith("Warden ")) return null;
  const fields = new Map<string, string>();
  for (const part of header.slice(7).split(",")) {
    const eq = part.indexOf("=");
    if (eq < 0) return null;
    fields.set(part.slice(0, eq).trim(), part.slice(eq + 1).trim());
  }
  const ts = Number(fields.get("ts"));
  const sig = decodeBase64(fields.get("sig"), 64);
  const kid = fields.get("kid") ?? "";
  if (!Number.isInteger(ts) || !sig) return null;
  if (kid !== "" && kid !== "recovery" && !HEX64.test(kid)) return null;
  return { ts, kid, sig };
}

function checkKeys(k: { signPub?: string; boxPub?: string } | undefined): { signPub: string; boxPub: string } | null {
  if (!k || !decodeBase64(k.signPub, 32) || !decodeBase64(k.boxPub, 32)) return null;
  return { signPub: k.signPub!, boxPub: k.boxPub! };
}

function checkDevice(d: DeviceIn | undefined): DeviceIn | null {
  const keys = checkKeys(d);
  if (!keys || !d || typeof d.name !== "string" || d.name.length === 0 || d.name.length > 64) return null;
  return { signPub: keys.signPub, boxPub: keys.boxPub, name: d.name };
}

function checkWrapped(w: Record<string, string> | undefined, required: string[]): Record<string, string> | null {
  if (!w || typeof w !== "object") return null;
  const out: Record<string, string> = {};
  for (const key of required) {
    const v = w[key];
    if (typeof v !== "string" || v.length > 400 || !decodeBase64(v)) return null;
    out[key] = v;
  }
  return out;
}

async function verify(pubkey: Uint8Array, method: string, path: string, auth: Auth, body: Uint8Array): Promise<boolean> {
  const canonical = `${method}\n${path}\n${auth.ts}\n${await sha256Hex(body)}`;
  try {
    const key = await crypto.subtle.importKey("raw", pubkey, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", key, auth.sig, new TextEncoder().encode(canonical));
  } catch {
    return false;
  }
}

async function sha256Hex(data: Uint8Array): Promise<string> {
  return toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", data)));
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function randomCode(): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  return Array.from(bytes, (b) => alphabet[b % 32]).join("");
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function decodeBase64(text: unknown, expectedLength?: number): Uint8Array | null {
  if (typeof text !== "string" || text.length === 0) return null;
  try {
    const bin = atob(text);
    if (expectedLength !== undefined && bin.length !== expectedLength) return null;
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function encodeBase64(bytes: Uint8Array): string {
  let s = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) s += String.fromCharCode.apply(null, Array.from(bytes.subarray(i, i + chunk)));
  return btoa(s);
}
