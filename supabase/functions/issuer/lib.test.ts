// lib.ts against the Go reference: every vector of testdata/vectors.json (made by go test ./internal/issuervectors)
// byte for byte. Run: node --test supabase/functions/issuer/*.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  AGENT_PATTERN,
  b64,
  buildRecord,
  goJSON,
  hex,
  ID_PATTERN,
  importSeed,
  jwtClaims,
  key32,
  keyURL,
  KINDS,
  makeInvite,
  makeToken,
  MAX_RECORD_BYTES,
  MAX_REVOKED_IN_RECORD,
  Misconfigured,
  NAME_PATTERN,
  ownerEntries,
  readConfig,
  signable,
  signBlob,
  signedPacket,
  subFor,
  supabaseAccess,
  unb64,
  urlsProblem,
  kindsProblem,
  utf8,
  verifiedTimestamp,
  zEncode,
} from "./lib.ts";

const vectors = JSON.parse(readFileSync(new URL("./testdata/vectors.json", import.meta.url), "utf8"));

function fromHex(text: string): Uint8Array {
  return Uint8Array.from(text.match(/../g) ?? [], (pair) => parseInt(pair, 16));
}

test("the owner seed gives the owner key and its z-base-32 form", async () => {
  const owner = await importSeed(vectors.owner_seed);
  assert.equal(owner.publicKeyB64, vectors.owner_key);
  assert.equal(b64(owner.publicKey), vectors.owner_key);
  assert.equal(zEncode(owner.publicKey), vectors.owner_key_z32);
});

test("the token blob is wire.Sign of the token with Go's field order", async () => {
  const owner = await importSeed(vectors.owner_seed);
  const t = vectors.token;
  const token = makeToken({ sub: t.sub, senderKey: t.sender_key, hosts: t.hosts, kinds: t.kinds, exp: t.exp, jti: t.jti });
  assert.equal(await signBlob(owner.privateKey, token), vectors.token_blob);
});

test("the invite blob is wire.Sign of the invite with Go's field order", async () => {
  const owner = await importSeed(vectors.owner_seed);
  const i = vectors.invite;
  const invite = makeInvite({
    name: i.name,
    ownerKey: i.owner_key,
    inviteSeed: i.invite_seed,
    gateways: i.gateways,
    relays: i.relays,
    kinds: i.kinds,
    exp: i.exp,
  });
  assert.equal(await signBlob(owner.privateKey, invite), vectors.invite_blob);
});

test("owner entries pack 7 jtis to a revoked= entry", () => {
  assert.deepEqual(ownerEntries(vectors.rev_seq, vectors.revoked_jtis), vectors.owner_entries);
});

test("the DNS record, the BEP44 signable, the gateway payload and URL match Go", async () => {
  const owner = await importSeed(vectors.owner_seed);
  const record = buildRecord(owner.publicKey, vectors.owner_entries);
  assert.equal(hex(record), vectors.record_hex);
  assert.equal(hex(signable(vectors.timestamp_us, record)), vectors.signable_hex);
  assert.equal(hex(await signedPacket(owner.privateKey, vectors.timestamp_us, record)), vectors.put_payload_hex);
  assert.equal(keyURL(vectors.put_url_gateway, owner.publicKey), vectors.put_url_for_gateway);
  assert.equal(MAX_RECORD_BYTES, vectors.max_record_bytes);
});

test("the payload's signature verifies over the signable with the owner key", async () => {
  const payload = fromHex(vectors.put_payload_hex);
  const publicKey = await crypto.subtle.importKey("raw", unb64(vectors.owner_key)!, { name: "Ed25519" }, false, [
    "verify",
  ]);
  const ok = await crypto.subtle.verify({ name: "Ed25519" }, publicKey, payload.slice(0, 64), fromHex(vectors.signable_hex));
  assert.ok(ok);
});

test("a gateway's GET answer (put_payload_hex) opens with the owner key to the vector's timestamp", async () => {
  const ownerKey = unb64(vectors.owner_key)!;
  const payload = fromHex(vectors.put_payload_hex);
  assert.equal(await verifiedTimestamp(ownerKey, payload), vectors.timestamp_us);
  // As Go's pkarr.Open refuses it: another key, a changed byte of v, signature or timestamp, a short or long payload.
  const otherKey = (await importSeed(b64(new Uint8Array(32).fill(5)))).publicKey;
  await assert.rejects(verifiedTimestamp(otherKey, payload), /not signed by this key/);
  for (const offset of [0, 70, payload.length - 1]) {
    const changed = payload.slice();
    changed[offset] ^= 1;
    await assert.rejects(verifiedTimestamp(ownerKey, changed), /not signed by this key/, `byte ${offset}`);
  }
  await assert.rejects(verifiedTimestamp(ownerKey, payload.slice(0, 71)), /shorter than signature and timestamp/);
  await assert.rejects(verifiedTimestamp(ownerKey, new Uint8Array(1073)), /over 1072/);
  const huge = payload.slice();
  new DataView(huge.buffer).setBigUint64(64, 2n ** 53n);
  await assert.rejects(verifiedTimestamp(ownerKey, huge), /above 2\^53 - 1/);
});

test("jwtClaims reads a JWT's payload and refuses what is not one", () => {
  const part = (value: unknown) => b64(utf8(JSON.stringify(value)));
  assert.deepEqual(jwtClaims(`${part({ alg: "ES256" })}.${part({ sub: "u", aal: "aal2" })}.sig`), { sub: "u", aal: "aal2" });
  assert.equal(jwtClaims("sb_publishable_abc"), null);
  assert.equal(jwtClaims(`${part({})}.${part([1])}.sig`), null);
  assert.equal(jwtClaims(`${part({})}.${b64(utf8("not json"))}.sig`), null);
  assert.equal(jwtClaims(`${part({})}.${b64(Uint8Array.of(0xff, 0xfe))}.sig`), null);
  assert.equal(jwtClaims(`a.b+c.d`), null);
});

test("MAX_REVOKED_IN_RECORD jtis fit one record at the largest rev_seq, one more does not", async () => {
  const owner = await importSeed(vectors.owner_seed);
  const jtis = (n: number) => Array.from({ length: n }, (_, i) => i.toString(16).padStart(32, "0"));
  buildRecord(owner.publicKey, ownerEntries(Number.MAX_SAFE_INTEGER, jtis(MAX_REVOKED_IN_RECORD)));
  assert.throws(() => buildRecord(owner.publicKey, ownerEntries(0, jtis(MAX_REVOKED_IN_RECORD + 1))), /over the 1000/);
});

test("a TXT entry over 255 bytes and an empty record are errors", () => {
  const key = new Uint8Array(32);
  assert.throws(() => buildRecord(key, ["x=" + "a".repeat(254)]), /at most 255/);
  assert.throws(() => buildRecord(key, []), /at least one entry/);
});

test("goJSON escapes what Go's encoding/json escapes", () => {
  assert.equal(goJSON({ u: "a<b>&c\u2028" }), '{"u":"a\\u003cb\\u003e\\u0026c\\u2028"}');
  assert.equal(goJSON({ exp: 1795996800, v: 3 }), '{"exp":1795996800,"v":3}');
});

test("b64 round trip and key32 takes only the canonical text of 32 bytes", () => {
  const bytes = Uint8Array.from({ length: 32 }, (_, i) => i * 7);
  assert.deepEqual(unb64(b64(bytes)), bytes);
  assert.deepEqual(key32(b64(bytes)), bytes);
  assert.equal(key32(b64(bytes.slice(0, 31))), null);
  assert.equal(key32(b64(bytes) + "="), null);
  assert.equal(key32(vectors.owner_key.slice(0, 42) + "h"), null); // the same bytes with non-zero trailing bits
  assert.equal(key32(42), null);
  assert.equal(unb64("a"), null);
  assert.equal(unb64("ab+c"), null);
});

test("kinds and URLs are checked as wire checks them", () => {
  assert.equal(kindsProblem(["info", "exec"]), null);
  assert.match(kindsProblem([]) ?? "", /no kind/);
  assert.match(kindsProblem(["root"]) ?? "", /unknown kind/);
  assert.match(kindsProblem(["info", "info"]) ?? "", /twice/);
  assert.equal(urlsProblem("g", ["https://pkarr.pubky.app"], ["http://", "https://"]), null);
  assert.match(urlsProblem("g", ["https://"], ["https://"]) ?? "", /not a/);
  assert.match(urlsProblem("g", ["https://a,b"], ["https://"]) ?? "", /not a/);
  assert.match(urlsProblem("g", ["https://a\rb"], ["https://"]) ?? "", /not a/);
  assert.match(urlsProblem("g", [], ["https://"]) ?? "", /names no URL/);
});

test("the kinds and the name, id and agent patterns are wire's (the vectors carry Go's Kinds and patterns' text)", () => {
  assert.deepEqual([...KINDS].sort(), vectors.kinds);
  // A Go regexp's String() is the text it was compiled from, a RegExp's source the text between the slashes: these
  // patterns hold no "/", so the two texts are the same when the patterns are.
  const patterns: Array<[RegExp, string]> = [
    [NAME_PATTERN, vectors.name_pattern],
    [ID_PATTERN, vectors.id_pattern],
    [AGENT_PATTERN, vectors.agent_pattern],
  ];
  for (const [pattern, goText] of patterns) {
    assert.equal(pattern.source, goText);
    assert.equal(pattern.flags, "");
  }
});

test("a user's sub is the rule's sub or <rule.sub>_<agent>", () => {
  assert.equal(subFor("anna", null), "anna");
  assert.equal(subFor("anna", "claude"), "anna_claude");
});

test("readConfig names the first missing or malformed setting", () => {
  const env = {
    SUPABASE_URL: "https://ref.supabase.co/",
    SUPABASE_SECRET_KEYS: '{"default":"sb_secret_x"}',
    OWNER_SEED: vectors.owner_seed,
    ISSUER_ADMINS: "11111111-1111-4111-8111-111111111111, ",
    PKARR_GATEWAYS: "https://pkarr.pubky.app/, https://relay.pkarr.org",
  };
  const config = readConfig(env);
  assert.equal(supabaseAccess(env).supabaseUrl, "https://ref.supabase.co");
  assert.deepEqual(config.gateways, ["https://pkarr.pubky.app", "https://relay.pkarr.org"]);
  assert.ok(config.admins.has("11111111-1111-4111-8111-111111111111"));
  for (const name of Object.keys(env)) {
    assert.throws(() => readConfig({ ...env, [name]: undefined }), (error: unknown) => {
      return error instanceof Misconfigured && error.message === `${name} is not set`;
    });
  }
  assert.throws(() => readConfig({ ...env, OWNER_SEED: "abc" }), /OWNER_SEED is not b64/);
  assert.throws(() => readConfig({ ...env, SUPABASE_SECRET_KEYS: "{}" }), /no "default" key/);
  assert.throws(() => readConfig({ ...env, ISSUER_ADMINS: "owner" }), /not a user id/);
  assert.throws(() => readConfig({ ...env, PKARR_GATEWAYS: "ftp://x" }), /not a http/);
});

test("subBaseFromEmail: the email's local part as a rule's sub, lowercase letters, digits and single -", async () => {
  const { subBaseFromEmail, SUB_BASE_MAX } = await import("./lib.ts");
  assert.equal(subBaseFromEmail("Anna@example.com"), "anna");
  assert.equal(subBaseFromEmail("dora.lee+team@example.com"), "dora-lee-team");
  assert.equal(subBaseFromEmail("--x__y--@example.com"), "x-y");
  assert.equal(subBaseFromEmail("@@example.com".slice(1)), "member", "nothing left of the local part");
  assert.equal(subBaseFromEmail("é@example.com"), "member");
  const long = subBaseFromEmail(`${"a".repeat(SUB_BASE_MAX - 1)}.bbbb@example.com`);
  assert.equal(long, "a".repeat(SUB_BASE_MAX - 1), "cut to the limit without a trailing -");
  assert.match(subBaseFromEmail("a.b.c@x.example"), /^[a-z0-9]+(-[a-z0-9]+)*$/);
});
