// Pure code of the function hub: the signed blobs (CONTRACT.md "Encoding" and "Payloads"), the rule a caller orders
// under, the checks of names, kinds and the hub URL, and the function's configuration. No I/O, no clock, no
// randomness: callers pass time and random bytes in. testdata/vectors.json holds blobs made here; lib.test.ts makes
// them again, so the file cannot drift.

export const VERSION = 4; // the field `v` of every signed payload
export const KINDS = ["echo", "sleep", "info", "exec"];
export const NAME_PATTERN = /^[A-Za-z0-9_-]{1,64}$/; // device, member and agent names
export const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
export const ALL_DEVICES = "*";
export const OWNER_SUB = "owner";
export const ORDER_LIFE_S = 300;
export const INVITE_LIFE_S = 3600;
// PKCS#8 wrapping of a raw Ed25519 seed (RFC 8410): WebCrypto imports a private key only in pkcs8 or jwk.
const PKCS8_ED25519_PREFIX = Uint8Array.of(
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
);

// ---- bytes and text

/** A JSON object: not null, not an array. */
export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function utf8(text: string) {
  return new TextEncoder().encode(text);
}

export function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** base64url without padding. */
export function b64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

/** The bytes of base64url without padding; null for any other text. */
export function unb64(text: string) {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) return null;
  const padded = text.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - (text.length % 4)) % 4);
  return Uint8Array.from(atob(padded), (char) => char.charCodeAt(0));
}

/** The text is the canonical b64 of exactly 32 bytes (a public key, a seed, an invite token). */
export function isKey32(text: unknown): text is string {
  if (typeof text !== "string") return false;
  const raw = unb64(text);
  return raw !== null && raw.length === 32 && b64(raw) === text;
}

export async function sha256Hex(text: string): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8(text))));
}

/**
 * JSON as Go's encoding/json writes it: JSON.stringify gives the same text (keys in insertion order, integers as
 * digits) except that Go escapes <, >, & and U+2028, U+2029, so a Go reader that marshals the payload again gets the
 * same bytes.
 */
export function goJSON(value: unknown): string {
  return JSON.stringify(value).replace(
    /[<>&\u2028\u2029]/g,
    (char) => "\\u" + char.charCodeAt(0).toString(16).padStart(4, "0"),
  );
}

// ---- Ed25519 through WebCrypto

export type OwnerKey = { privateKey: CryptoKey; publicKeyB64: string };

export async function importSeed(seedB64: string): Promise<OwnerKey> {
  const seed = unb64(seedB64.trim());
  if (seed === null || seed.length !== 32) throw new Error("not b64 of a 32-byte seed");
  const pkcs8 = new Uint8Array(PKCS8_ED25519_PREFIX.length + 32);
  pkcs8.set(PKCS8_ED25519_PREFIX);
  pkcs8.set(seed, PKCS8_ED25519_PREFIX.length);
  try {
    // An extractable copy only to read the public key (jwk x); signing uses a non-extractable import.
    const exportable = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
    const publicKeyB64 = (await crypto.subtle.exportKey("jwk", exportable)).x;
    if (!isKey32(publicKeyB64)) throw new Error("WebCrypto gave no 32-byte Ed25519 public key");
    const privateKey = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
    return { privateKey, publicKeyB64 };
  } finally {
    seed.fill(0);
    pkcs8.fill(0);
  }
}

/** A signed blob: P + "." + b64(signature), P = b64(JSON payload), the signature over the ASCII bytes of P. */
export async function signBlob(privateKey: CryptoKey, payload: unknown): Promise<string> {
  const p = b64(utf8(goJSON(payload)));
  const signature = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, utf8(p)));
  return p + "." + b64(signature);
}

// ---- payloads, their keys in the order CONTRACT.md "Payloads" writes them

export type OrderFields = {
  orderId: string;
  sub: string;
  host: string;
  hostKey: string;
  kind: string;
  args: Record<string, unknown>;
  issuedAt: number;
  exp: number;
};

export function makeOrder(order: OrderFields) {
  return {
    v: VERSION,
    typ: "order",
    order_id: order.orderId,
    sub: order.sub,
    host: order.host,
    host_key: order.hostKey,
    kind: order.kind,
    args: order.args,
    issued_at: order.issuedAt,
    exp: order.exp,
  };
}

export type InviteFields = {
  name: string;
  ownerKey: string;
  hub: string;
  hubKey: string;
  token: string;
  kinds: string[];
  exp: number;
};

export function makeInvite(invite: InviteFields) {
  return {
    v: VERSION,
    typ: "invite",
    name: invite.name,
    owner_key: invite.ownerKey,
    hub: invite.hub,
    hub_key: invite.hubKey,
    token: invite.token,
    kinds: [...invite.kinds],
    exp: invite.exp,
  };
}

// ---- the rule: the devices and kinds a caller may order (CONTRACT.md "The function hub", POST /order)

/** devices: device names, or [ALL_DEVICES] for every device. */
export type Rule = { devices: string[]; kinds: string[] };

/** The owner may order every kind on every device. KINDS by reference, so a kind added there is the owner's too. */
export const OWNER_RULE: Rule = { devices: [ALL_DEVICES], kinds: KINDS };

export function ruleNamesDevice(rule: Rule, device: string): boolean {
  return rule.devices.includes(ALL_DEVICES) || rule.devices.includes(device);
}

// ---- checks; each returns why a value is refused, or null

const ECHO_CHARS = 100;

/**
 * Text the caller sent, as a refusal's reason repeats it: its first ECHO_CHARS characters (code points, so no
 * surrogate pair is split), then "..." when it was longer. The reason goes into hub_audit.
 */
export function echoed(text: string): string {
  const characters = Array.from(text);
  return characters.length <= ECHO_CHARS ? text : characters.slice(0, ECHO_CHARS).join("") + "...";
}

/** At least one kind, each known, none twice. */
export function kindsProblem(kinds: unknown): string | null {
  if (!Array.isArray(kinds) || kinds.length === 0) return "kinds names no kind";
  for (const kind of kinds) {
    if (typeof kind !== "string" || !KINDS.includes(kind)) return `the unknown kind ${echoed(JSON.stringify(kind))}`;
  }
  if (new Set(kinds).size !== kinds.length) return "a kind is named twice";
  return null;
}

/** ["*"] (every device), or at least one device name, none twice. */
export function devicesProblem(devices: unknown): string | null {
  if (!Array.isArray(devices) || devices.length === 0) return "devices names no device";
  if (devices.length === 1 && devices[0] === ALL_DEVICES) return null;
  for (const name of devices) {
    if (typeof name !== "string" || !NAME_PATTERN.test(name)) {
      return `${echoed(JSON.stringify(name))} is not a device name`;
    }
  }
  if (new Set(devices).size !== devices.length) return "a device is named twice";
  return null;
}

const HTTPS_HUB = /^https:\/\/[A-Za-z0-9.-]+(:[0-9]{1,5})?$/;
const LOCAL_HUB = /^http:\/\/(127\.0\.0\.1|localhost):[0-9]{1,5}$/;
// SUPABASE_URL inside the Edge Runtime of a local stack (supabase start): the API gateway's container name.
const LOCAL_STACK_URL = "http://kong:8000";

/**
 * The hub of an invite must be the project's own URL: an https:// URL without a path, query, comma or whitespace,
 * equal to SUPABASE_URL. On a local stack SUPABASE_URL is the gateway's address inside Docker, which no device can
 * reach, so there the hub is http://127.0.0.1:<port> or http://localhost:<port> (the two CONTRACT.md lets `join` take).
 */
export function hubProblem(hub: unknown, supabaseUrl: string): string | null {
  if (typeof hub !== "string" || !(HTTPS_HUB.test(hub) || LOCAL_HUB.test(hub))) {
    return "hub is not an https:// URL without a path (or http://127.0.0.1:<port> on a local stack)";
  }
  const own = supabaseUrl === LOCAL_STACK_URL ? LOCAL_HUB.test(hub) : hub === supabaseUrl;
  return own ? null : `hub ${echoed(hub)} is not this project's URL`;
}

// ---- the access token

/**
 * The claims of a JWT's payload, read without checking its signature: call it only on a token Auth has just
 * accepted (GET /auth/v1/user answered 200). null when the text is not a JWT with a JSON object as payload.
 */
export function jwtClaims(token: string): Record<string, unknown> | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const raw = unb64(parts[1]);
  if (raw === null) return null;
  try {
    const claims: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
    return isObject(claims) ? claims : null;
  } catch {
    return null;
  }
}

// ---- the function's configuration, read from the environment

export type Env = Readonly<Record<string, string | undefined>>;

export type Config = {
  supabaseUrl: string;
  serviceKey: string; // sent only as the apikey header toward Auth and PostgREST
  ownerSeed: string; // never logged or returned
  owners: ReadonlySet<string>;
};

/** A missing or malformed setting: the function answers 500 "hub misconfigured: <message>". */
export class Misconfigured extends Error {}

export const ENV_NAMES = ["SUPABASE_URL", "SUPABASE_SECRET_KEYS", "OWNER_SEED", "HUB_OWNERS"];

function required(env: Env, name: string): string {
  const value = env[name]?.trim();
  if (value === undefined || value === "") throw new Misconfigured(`${name} is not set`);
  return value;
}

/** SUPABASE_URL and SUPABASE_SECRET_KEYS come from the platform; SUPABASE_SECRET_KEYS is JSON of named keys. */
export function readConfig(env: Env): Config {
  const supabaseUrl = required(env, "SUPABASE_URL").replace(/\/+$/, "");
  let keys: unknown;
  try {
    keys = JSON.parse(required(env, "SUPABASE_SECRET_KEYS"));
  } catch {
    throw new Misconfigured("SUPABASE_SECRET_KEYS is not JSON");
  }
  const serviceKey = isObject(keys) ? keys.default : undefined;
  if (typeof serviceKey !== "string" || serviceKey === "") {
    throw new Misconfigured('SUPABASE_SECRET_KEYS has no "default" key: create a secret key named default');
  }
  const ownerSeed = required(env, "OWNER_SEED");
  const seed = unb64(ownerSeed);
  if (seed === null || seed.length !== 32) throw new Misconfigured("OWNER_SEED is not b64 of a 32-byte seed");
  const owners = required(env, "HUB_OWNERS").split(",").map((id) => id.trim().toLowerCase()).filter((id) => id !== "");
  // The entry's place, not its text: the 500 answer reaches callers without a session.
  const bad = owners.findIndex((id) => !UUID_PATTERN.test(id));
  if (bad !== -1) throw new Misconfigured(`HUB_OWNERS: entry ${bad + 1} is not a user id (a uuid)`);
  if (owners.length === 0) throw new Misconfigured("HUB_OWNERS is not set");
  return { supabaseUrl, serviceKey, ownerSeed, owners: new Set(owners) };
}
