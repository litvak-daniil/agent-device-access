// Pure code of the pass issuer: the formats Go makes (wire, pkarr, records), the name and key checks of wire, and
// the function's configuration. No I/O, no clock, no randomness: callers pass time and random bytes in. Every format
// here is compared byte for byte with testdata/vectors.json (made by go test ./internal/issuervectors) in lib.test.ts.

export const VERSION = 3; // wire.Version: the field `v` of every signed payload
export const KINDS = ["echo", "sleep", "info", "exec"]; // wire.Kinds
export const NAME_PATTERN = /^[A-Za-z0-9_-]{1,64}$/; // wire.NamePattern: node and sender names
export const ID_PATTERN = /^[0-9a-f]{32}$/; // wire.IDPattern: a pass id (jti)
export const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
// A rule's sub is 1-40 letters, digits or - (the rules table's check), no "_", so "<rule.sub>_<agent>" splits one way;
// 40 + 1 + 23 keeps the sub within NAME_PATTERN.
export const AGENT_PATTERN = /^[A-Za-z0-9-]{1,23}$/;
export const MAX_DAYS = 30; // the longest pass, for a rule and for the owner (design §6)
// The most devices one pass names, and so the most the issuer registers (issuer_upsert_device and issuer_add_device,
// migration *_issuer_rules_only.sql, refuse the next): a request for "*" names them all.
export const MAX_DEVICES = 64;
// A rule's devices {*} cover every device of the owner, present and future; a request for ["*"] names every device
// registered at that moment (design §3.11).
export const ALL_DEVICES = "*";
// A new member's sub is the email's local part cut to this, so that "-<n>" still fits a rule's 40 characters.
export const SUB_BASE_MAX = 34;
export const MAX_EMAIL_CHARS = 254;
export const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
export const DAY_S = 24 * 60 * 60;
export const INVITE_MAX_S = 7 * DAY_S; // sign-invite: exp within 7 days (design §3.3.6)
export const MAX_RECORD_BYTES = 1000; // pkarr.MaxPacketBytes
const MAX_PAYLOAD_BYTES = 72 + MAX_RECORD_BYTES; // pkarr.MaxPayloadBytes: signature, timestamp, DNS packet
// The most jtis one owner record holds for every rev_seq up to 2^53 - 1 (owner_record's check): 24, the same as Go
// for any rev_seq below 10^17. lib.test.ts builds 24 and 25 to keep this true. The database applies it in
// issuer_revoke_member for member remove, migration *_issuer_rules_only.sql.
export const MAX_REVOKED_IN_RECORD = 24;
// The most live (unrevoked, unexpired) passes one user holds not granted via "owner" (by rule; by an approval before
// approvals were removed): the places in the owner record kept for member remove, so that one member remove always
// lists every live pass of the member (design §3.12.3). The owner's own passes (`pass`, via "owner") are not counted.
// issuer_grant (migration *_issuer_rules_only.sql) applies the same number.
export const MAX_LIVE_PASSES_PER_USER = 8;
// Every revoke but member remove (a user's own, logout, the owner's revoke of one pass, a narrowed rule's, import)
// stops at this many listed, so the last MAX_LIVE_PASSES_PER_USER places stay for member remove (design §3.12.3).
// revoke_and_next, issuer_import and issuer_revoke_member without p_remove apply the same number.
export const MAX_LISTED_BY_REVOKE = MAX_REVOKED_IN_RECORD - MAX_LIVE_PASSES_PER_USER;
// POST /import: every exp is at most this far ahead, the longest pass plus a day (design §3.8.5).
export const IMPORT_EXP_AHEAD_S = (MAX_DAYS + 1) * DAY_S;

const RECORD_VERSION = "dap/3"; // records.Version
const RECORD_LABEL = "_dap"; // pkarr.RecordLabel
const RECORD_TTL = 300;
const MAX_ENTRY_BYTES = 255; // one TXT character-string
const JTIS_PER_ENTRY = 7; // records.jtisPerEntry
const Z_ALPHABET = "ybndrfg8ejkmcpqxot1uwisza345h769"; // pkarr.zAlphabet
// PKCS#8 wrapping of a raw Ed25519 seed (RFC 8410): WebCrypto imports a private key only in pkcs8 or jwk.
const PKCS8_ED25519_PREFIX = Uint8Array.of(
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
);

// ---- bytes and text

/** A JSON object: not null, not an array. */
export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function utf8(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** wire.B64: base64url without padding. */
export function b64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

/** wire.Unb64; null for text that is not base64url without padding. */
export function unb64(text: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) return null;
  const padded = text.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - (text.length % 4)) % 4);
  return Uint8Array.from(atob(padded), (char) => char.charCodeAt(0));
}

/** The 32 bytes a key text names, or null unless it is the canonical b64 of exactly 32 bytes. */
export function key32(text: unknown): Uint8Array | null {
  if (typeof text !== "string") return null;
  const raw = unb64(text);
  return raw !== null && raw.length === 32 && b64(raw) === text ? raw : null;
}

/**
 * encoding/json as Go writes it: JSON.stringify gives the same text for the payloads here (keys in insertion order,
 * integers as digits), except that Go escapes <, >, & and U+2028, U+2029. Callers keep every signed string printable
 * ASCII, so control characters and invalid UTF-8, the other places the two differ, never reach this.
 */
export function goJSON(value: unknown): string {
  return JSON.stringify(value).replace(
    /[<>&\u2028\u2029]/g,
    (char) => "\\u" + char.charCodeAt(0).toString(16).padStart(4, "0"),
  );
}

// ---- Ed25519 through WebCrypto (the Edge Runtime signs byte-identically to Go's crypto/ed25519)

export type OwnerKey = {
  privateKey: CryptoKey; // not extractable
  publicKey: Uint8Array;
  publicKeyB64: string;
};

/** wire.Seed: b64 of the 32-byte seed (the Keychain item `owner-key`), surrounding whitespace ignored. */
function seedBytes(text: string): Uint8Array | null {
  const raw = unb64(text.trim());
  return raw !== null && raw.length === 32 ? raw : null;
}

export async function importSeed(text: string): Promise<OwnerKey> {
  const seed = seedBytes(text);
  if (seed === null) throw new Error("not b64 of a 32-byte seed");
  const pkcs8 = concat(PKCS8_ED25519_PREFIX, seed);
  try {
    // An extractable copy only to read the public key (jwk x); signing uses a non-extractable import.
    const exportable = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
    const x = (await crypto.subtle.exportKey("jwk", exportable)).x;
    const publicKey = key32(x);
    if (publicKey === null || x === undefined) throw new Error("WebCrypto gave no 32-byte Ed25519 public key");
    const privateKey = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
    return { privateKey, publicKey, publicKeyB64: x };
  } finally {
    seed.fill(0);
    pkcs8.fill(0);
  }
}

async function ed25519Sign(privateKey: CryptoKey, message: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, message));
}

/** wire.Sign: P + "." + b64(signature), P = b64(JSON payload), the signature over the ASCII bytes of P. */
export async function signBlob(privateKey: CryptoKey, payload: unknown): Promise<string> {
  const p = b64(utf8(goJSON(payload)));
  return p + "." + b64(await ed25519Sign(privateKey, utf8(p)));
}

// ---- payloads, with their fields in the order of the Go structs (wire/payloads.go)

export type HostEntry = { name: string; key: string };

export function makeToken(fields: {
  sub: string;
  senderKey: string;
  hosts: HostEntry[];
  kinds: string[];
  exp: number;
  jti: string;
}) {
  return {
    v: VERSION,
    typ: "token",
    sub: fields.sub,
    sender_key: fields.senderKey,
    hosts: fields.hosts.map((host) => ({ name: host.name, key: host.key })),
    kinds: [...fields.kinds],
    exp: fields.exp,
    jti: fields.jti,
  };
}

export function makeInvite(fields: {
  name: string;
  ownerKey: string;
  inviteSeed: string;
  gateways: string[];
  relays: string[];
  kinds: string[];
  exp: number;
}) {
  return {
    v: VERSION,
    typ: "invite",
    name: fields.name,
    owner_key: fields.ownerKey,
    invite_seed: fields.inviteSeed,
    gateways: [...fields.gateways],
    relays: [...fields.relays],
    kinds: [...fields.kinds],
    exp: fields.exp,
  };
}

/** The sub a user's pass names: the rule's sub, or <rule.sub>_<agent>. */
export function subFor(ruleSub: string, agent: string | null): string {
  return agent === null ? ruleSub : `${ruleSub}_${agent}`;
}

/** devices is exactly ["*"]: every device (ALL_DEVICES). */
export function isAllDevices(devices: readonly string[]): boolean {
  return devices.length === 1 && devices[0] === ALL_DEVICES;
}

/**
 * The sub a new member's rule starts from: the email's local part in lowercase, every run of characters other than
 * a-z and 0-9 made one "-", no "-" at either end, at most SUB_BASE_MAX characters; "member" when nothing is left.
 * issuer_member_add makes it unique with "-2", "-3", ...
 */
export function subBaseFromEmail(email: string): string {
  const local = email.slice(0, email.lastIndexOf("@")).toLowerCase();
  const base = local.replace(/[^a-z0-9]+/g, "-").replace(/^-+/, "").slice(0, SUB_BASE_MAX).replace(/-+$/, "");
  return base === "" ? "member" : base;
}

// ---- checks of wire; each returns why a value is refused, or null

/** wire.CheckKinds, and no kind twice. */
export function kindsProblem(kinds: unknown): string | null {
  if (!Array.isArray(kinds) || kinds.length === 0) return "no kind allowed";
  for (const kind of kinds) {
    if (typeof kind !== "string" || !KINDS.includes(kind)) return `the unknown kind ${JSON.stringify(kind)}`;
  }
  if (new Set(kinds).size !== kinds.length) return "a kind is named twice";
  return null;
}

/**
 * wire.CheckURLs: at least one URL, each with one of the schemes and something after it, and no comma or whitespace;
 * here also printable ASCII only, so the signed JSON is the same in Go and TypeScript.
 */
export function urlsProblem(what: string, urls: unknown, schemes: string[]): string | null {
  if (!Array.isArray(urls) || urls.length === 0) return `${what} names no URL`;
  for (const url of urls) {
    const known = typeof url === "string" &&
      schemes.some((scheme) => url.startsWith(scheme) && url.length > scheme.length);
    if (!known || !/^[\x21-\x7e]+$/.test(url) || /[,'"]/.test(url)) {
      return `${what}: ${JSON.stringify(url)} is not a ${schemes.join(" or ")} URL`;
    }
  }
  return null;
}

/** wire.CommaList: split on commas, trim each item and a trailing "/", drop empty ones. */
function commaList(text: string): string[] {
  return text.split(",").map((item) => item.trim().replace(/\/+$/, "")).filter((item) => item !== "");
}

// ---- the board: z-base-32, the owner record, the DNS packet, the BEP44 signable and the gateway payload

/** pkarr.ZEncode */
export function zEncode(data: Uint8Array): string {
  let out = "";
  let buffer = 0;
  let bits = 0;
  for (const byte of data) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += Z_ALPHABET[(buffer >> bits) & 31];
    }
    buffer &= (1 << bits) - 1;
  }
  if (bits > 0) out += Z_ALPHABET[(buffer << (5 - bits)) & 31];
  return out;
}

/** records.OwnerEntries: the ids in the order given, 7 to a `revoked=` entry. */
export function ownerEntries(revSeq: number, jtis: string[]): string[] {
  const entries = ["v=" + RECORD_VERSION, `rev_seq=${revSeq}`];
  for (let start = 0; start < jtis.length; start += JTIS_PER_ENTRY) {
    entries.push("revoked=" + jtis.slice(start, start + JTIS_PER_ENTRY).join(","));
  }
  return entries;
}

/**
 * pkarr.BuildRecord: TXT answers under _dap.<z32 key>, the first name written out, the others pointers to offset 12.
 * Over 1000 bytes is an error, never a cut record.
 */
export function buildRecord(key: Uint8Array, entries: string[]): Uint8Array {
  if (entries.length === 0) throw new Error("a board record needs at least one entry");
  const out: number[] = [0, 0, 0x80, 0, 0, 0, entries.length >> 8, entries.length & 0xff, 0, 0, 0, 0];
  entries.forEach((entry, index) => {
    const text = utf8(entry);
    if (text.length > MAX_ENTRY_BYTES) {
      throw new Error(`board entry "${entry.slice(0, 20)}" is ${text.length} bytes; a TXT string holds at most 255`);
    }
    if (index === 0) {
      for (const label of [RECORD_LABEL, zEncode(key)]) out.push(label.length, ...utf8(label));
      out.push(0);
    } else {
      out.push(0xc0, 12);
    }
    const rdLength = 1 + text.length;
    out.push(0, 16, 0, 1); // type TXT, class IN
    out.push(RECORD_TTL >>> 24, (RECORD_TTL >>> 16) & 0xff, (RECORD_TTL >>> 8) & 0xff, RECORD_TTL & 0xff);
    out.push(rdLength >> 8, rdLength & 0xff, text.length, ...text);
  });
  if (out.length > MAX_RECORD_BYTES) {
    throw new Error(`the board record is ${out.length} bytes, over the 1000-byte limit of a Pkarr packet`);
  }
  return Uint8Array.from(out);
}

/** BEP44's signed buffer without salt, which Pkarr gateways check: `3:seqi<seq>e1:v<len>:<v>`. */
export function signable(timestampUs: number, v: Uint8Array): Uint8Array {
  return concat(utf8(`3:seqi${timestampUs}e1:v${v.length}:`), v);
}

/** pkarr.Sign + Packet.Payload: signature (64) || timestamp (8, big-endian) || v. */
export async function signedPacket(privateKey: CryptoKey, timestampUs: number, v: Uint8Array): Promise<Uint8Array> {
  if (!Number.isSafeInteger(timestampUs) || timestampUs < 0) throw new Error(`bad timestamp ${timestampUs}`);
  if (v.length > MAX_RECORD_BYTES) throw new Error(`the DNS packet is ${v.length} bytes, over the 1000-byte limit`);
  const signature = await ed25519Sign(privateKey, signable(timestampUs, v));
  const out = new Uint8Array(72 + v.length);
  out.set(signature, 0);
  new DataView(out.buffer).setBigUint64(64, BigInt(timestampUs));
  out.set(v, 72);
  return out;
}

/**
 * pkarr.Open: a gateway's GET answer (signature 64 || timestamp 8, big-endian || v) checked against the key it was
 * asked for; returns the record's timestamp (µs), or throws why the answer is not taken. A timestamp above 2^53 - 1
 * is refused too: no writer of the owner key goes there (Go writes max(now, last + 1); owner_record's check stops the
 * issuer below it), and a JavaScript number would not hold it exactly.
 */
export async function verifiedTimestamp(publicKey: Uint8Array, payload: Uint8Array): Promise<number> {
  if (payload.length < 72) {
    throw new Error(`the payload is ${payload.length} bytes, shorter than signature and timestamp`);
  }
  if (payload.length > MAX_PAYLOAD_BYTES) {
    throw new Error(`the payload is ${payload.length} bytes, over ${MAX_PAYLOAD_BYTES}`);
  }
  const timestamp = new DataView(payload.buffer, payload.byteOffset, payload.byteLength).getBigUint64(64);
  if (timestamp > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error(`the timestamp ${timestamp} is above 2^53 - 1`);
  }
  const timestampUs = Number(timestamp);
  const key = await crypto.subtle.importKey("raw", publicKey, { name: "Ed25519" }, false, ["verify"]);
  const signed = signable(timestampUs, payload.slice(72));
  if (!(await crypto.subtle.verify({ name: "Ed25519" }, key, payload.slice(0, 64), signed))) {
    throw new Error("the payload is not signed by this key");
  }
  return timestampUs;
}

/** pkarr.KeyURL */
export function keyURL(gateway: string, key: Uint8Array): string {
  return gateway.replace(/\/+$/, "") + "/" + zEncode(key);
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

// ---- the function's configuration (design §3.4), read from the environment

export type Env = Readonly<Record<string, string | undefined>>;

export type Config = {
  ownerSeed: string; // never logged or returned
  admins: ReadonlySet<string>;
  gateways: string[];
};

/** A missing or malformed setting: the function answers 500 "issuer misconfigured: <message>". */
export class Misconfigured extends Error {}

export const ENV_NAMES = ["SUPABASE_URL", "SUPABASE_SECRET_KEYS", "OWNER_SEED", "ISSUER_ADMINS", "PKARR_GATEWAYS"];

function required(env: Env, name: string): string {
  const value = env[name];
  if (value === undefined || value.trim() === "") throw new Misconfigured(`${name} is not set`);
  return value;
}

/**
 * SUPABASE_URL and the service key the runtime provides (SUPABASE_SECRET_KEYS is a JSON object of named keys); the key
 * leaves only as the apikey header, never in a log line or an answer.
 */
export function supabaseAccess(env: Env): { supabaseUrl: string; serviceKey: string } {
  const supabaseUrl = required(env, "SUPABASE_URL").trim().replace(/\/+$/, "");
  const keysText = required(env, "SUPABASE_SECRET_KEYS");
  let keys: unknown;
  try {
    keys = JSON.parse(keysText);
  } catch {
    throw new Misconfigured("SUPABASE_SECRET_KEYS is not a JSON object");
  }
  const serviceKey = (keys !== null && typeof keys === "object") ? (keys as Record<string, unknown>).default : undefined;
  if (typeof serviceKey !== "string" || serviceKey === "") {
    throw new Misconfigured('SUPABASE_SECRET_KEYS has no "default" key: create a secret key named default');
  }
  return { supabaseUrl, serviceKey };
}

export function readConfig(env: Env): Config {
  supabaseAccess(env); // checked with the rest before any route runs; the deps read it on each call
  const ownerSeed = required(env, "OWNER_SEED");
  if (seedBytes(ownerSeed) === null) throw new Misconfigured("OWNER_SEED is not b64 of a 32-byte seed");
  const admins = commaList(required(env, "ISSUER_ADMINS")).map((id) => id.toLowerCase());
  // The entry's place, not its text: the 500 answer reaches callers without a token, and the log keeps it.
  const badAdmin = admins.findIndex((id) => !UUID_PATTERN.test(id));
  if (badAdmin !== -1) throw new Misconfigured(`ISSUER_ADMINS: entry ${badAdmin + 1} is not a user id (a uuid)`);
  if (admins.length === 0) throw new Misconfigured("ISSUER_ADMINS is not set");
  const gateways = commaList(required(env, "PKARR_GATEWAYS"));
  const gatewaysProblem = urlsProblem("PKARR_GATEWAYS", gateways, ["http://", "https://"]);
  if (gatewaysProblem !== null) throw new Misconfigured(gatewaysProblem);
  return { ownerSeed, admins: new Set(admins), gateways };
}
