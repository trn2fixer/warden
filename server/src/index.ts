/**
 * Warden sync server: a zero-knowledge blob store on Cloudflare Workers + Durable Objects.
 *
 * What the server stores per account: the account id (SHA-256 of an Ed25519 public key),
 * that public key, a version counter, and one opaque encrypted blob. Nothing else. No email,
 * no password, no IP log. It cannot read the blob; the key never leaves the client.
 *
 * Every request carries:  Authorization: Warden ts=<unix seconds>,sig=<base64 Ed25519>
 * over the canonical string  METHOD \n path \n ts \n sha256hex(body)
 *
 *   POST   /v1/accounts              { accountId, publicKey, blob }   -> 201 { version: 1 } | 409
 *   GET    /v1/vault/:accountId                                       -> 200 { version, blob } | 404
 *   PUT    /v1/vault/:accountId      { baseVersion, blob }            -> 200 { version } | 409 { version, blob } | 404
 *   DELETE /v1/accounts/:accountId                                    -> 204 | 404
 */
import { DurableObject } from "cloudflare:workers";

export interface Env {
  VAULTS: DurableObjectNamespace<VaultObject>;
}

const MAX_BODY_BYTES = 1_500_000;      // base64 of a 1 MiB blob plus JSON
const MAX_BLOB_BYTES = 1_048_576;      // 1 MiB decoded
const MAX_CLOCK_SKEW_SECONDS = 300;
const ACCOUNT_ID = /^[0-9a-f]{64}$/;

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
    const parts = url.pathname.split("/").filter(Boolean); // ["v1", "vault", id]

    if (parts[0] !== "v1") return error(404, "Not found.");

    let accountId: string | undefined;
    if (request.method === "POST" && parts.length === 2 && parts[1] === "accounts") {
      // Account id comes from the body; peek at it without consuming the request the DO will read.
      const len = Number(request.headers.get("content-length") ?? "0");
      if (len > MAX_BODY_BYTES) return error(413, "Body too large.");
      const bodyText = await request.clone().text();
      if (bodyText.length > MAX_BODY_BYTES) return error(413, "Body too large.");
      try {
        accountId = (JSON.parse(bodyText) as { accountId?: unknown }).accountId as string | undefined;
      } catch {
        return error(400, "Body is not JSON.");
      }
    } else if (parts.length === 3 && ((parts[1] === "vault" && (request.method === "GET" || request.method === "PUT")) ||
                                       (parts[1] === "accounts" && request.method === "DELETE"))) {
      accountId = parts[2];
    } else {
      return error(404, "Not found.");
    }

    if (typeof accountId !== "string" || !ACCOUNT_ID.test(accountId)) return error(400, "Invalid account id.");

    const stub = env.VAULTS.get(env.VAULTS.idFromName(accountId));
    return stub.fetch(request);
  },
} satisfies ExportedHandler<Env>;

type VaultRow = Record<string, SqlStorageValue> & {
  pubkey: ArrayBuffer;
  version: number;
  blob: ArrayBuffer;
};

export class VaultObject extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ensureSchema();
  }

  /** Runs on construction and after deleteAll() wipes the tables away. */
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

    const row = this.load();

    // ---- POST /v1/accounts : create ----
    if (request.method === "POST") {
      let parsed: { accountId?: string; publicKey?: string; blob?: string };
      try { parsed = JSON.parse(new TextDecoder().decode(body)); } catch { return error(400, "Body is not JSON."); }
      const accountId = parts[2] ?? parsed.accountId;
      const publicKey = decodeBase64(parsed.publicKey, 32);
      const blob = decodeBase64(parsed.blob);
      if (!publicKey) return error(400, "publicKey must be 32 bytes, base64.");
      if (!blob || blob.byteLength === 0 || blob.byteLength > MAX_BLOB_BYTES) return error(400, "blob missing or too large.");
      if (typeof accountId !== "string" || accountId !== await sha256Hex(publicKey)) return error(400, "accountId must be SHA-256 of publicKey.");
      if (!(await verify(publicKey, request.method, url.pathname, auth, body))) return error(401, "Bad signature.");
      if (row) return error(409, "Account already exists.");

      this.ctx.storage.sql.exec(
        "INSERT INTO vault (id, pubkey, version, blob, updated_at) VALUES (1, ?, 1, ?, ?)",
        publicKey, blob, Date.now());
      return json(201, { version: 1 });
    }

    if (!row) return error(404, "No vault for this account.");
    const pubkey = new Uint8Array(row.pubkey);
    if (!(await verify(pubkey, request.method, url.pathname, auth, body))) return error(401, "Bad signature.");

    // ---- GET /v1/vault/:id ----
    if (request.method === "GET") {
      return json(200, { version: row.version, blob: encodeBase64(new Uint8Array(row.blob)) });
    }

    // ---- PUT /v1/vault/:id : conditional replace ----
    if (request.method === "PUT") {
      let parsed: { baseVersion?: unknown; blob?: string };
      try { parsed = JSON.parse(new TextDecoder().decode(body)); } catch { return error(400, "Body is not JSON."); }
      const blob = decodeBase64(parsed.blob);
      if (!blob || blob.byteLength === 0 || blob.byteLength > MAX_BLOB_BYTES) return error(400, "blob missing or too large.");
      if (typeof parsed.baseVersion !== "number" || !Number.isInteger(parsed.baseVersion)) return error(400, "baseVersion must be an integer.");
      if (parsed.baseVersion !== row.version) {
        return json(409, { version: row.version, blob: encodeBase64(new Uint8Array(row.blob)) });
      }
      const next = row.version + 1;
      this.ctx.storage.sql.exec("UPDATE vault SET version = ?, blob = ?, updated_at = ? WHERE id = 1", next, blob, Date.now());
      return json(200, { version: next });
    }

    // ---- DELETE /v1/accounts/:id ----
    if (request.method === "DELETE") {
      this.ctx.storage.sql.exec("DELETE FROM vault WHERE id = 1");
      await this.ctx.storage.deleteAll();
      return new Response(null, { status: 204, headers: { "cache-control": "no-store" } });
    }

    return error(405, "Method not allowed.");
  }

  private load(): VaultRow | null {
    const cursor = this.ctx.storage.sql.exec<VaultRow>("SELECT pubkey, version, blob FROM vault WHERE id = 1");
    const rows = cursor.toArray();
    return rows.length ? rows[0] : null;
  }
}

// ---- helpers ----

interface Auth { ts: number; sig: Uint8Array; }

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
  if (!Number.isInteger(ts) || !sig) return null;
  return { ts, sig };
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
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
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
  for (let i = 0; i < bytes.length; i += chunk) {
    s += String.fromCharCode.apply(null, Array.from(bytes.subarray(i, i + chunk)));
  }
  return btoa(s);
}
