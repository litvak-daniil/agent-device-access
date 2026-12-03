// lib.ts: the vectors of testdata/vectors.json made again byte for byte, the payloads' key order, and the checks.
// Run: node --test supabase/functions/hub/*.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  b64,
  devicesProblem,
  echoed,
  goJSON,
  hubProblem,
  importSeed,
  isKey32,
  jwtClaims,
  kindsProblem,
  makeInvite,
  makeOrder,
  Misconfigured,
  readConfig,
  signBlob,
  unb64,
  utf8,
} from "./lib.ts";

const vectors = JSON.parse(readFileSync(new URL("./testdata/vectors.json", import.meta.url), "utf8"));

/** The payload a blob carries, after its signature checked against the public key. */
async function openBlob(blob: string, publicKeyB64: string): Promise<unknown> {
  const [p, signature] = blob.split(".");
  const key = await crypto.subtle.importKey("raw", unb64(publicKeyB64)!, { name: "Ed25519" }, false, ["verify"]);
  assert.ok(await crypto.subtle.verify({ name: "Ed25519" }, key, unb64(signature)!, utf8(p)), "the signature checks");
  return JSON.parse(new TextDecoder().decode(unb64(p)!));
}

test("the seed of vectors.json gives its public key", async () => {
  assert.equal((await importSeed(vectors.seed)).publicKeyB64, vectors.public_key);
});

test("each blob of vectors.json is made again from its payload, byte for byte", async () => {
  const owner = await importSeed(vectors.seed);
  assert.deepEqual(vectors.blobs.map((entry: { typ: string }) => entry.typ), ["order", "invite"]);
  for (const entry of vectors.blobs) {
    assert.equal(await signBlob(owner.privateKey, entry.payload), entry.blob, entry.typ);
    assert.equal(new TextDecoder().decode(unb64(entry.blob.split(".")[0])!), goJSON(entry.payload));
    assert.deepEqual(await openBlob(entry.blob, vectors.public_key), entry.payload);
  }
});

test("makeOrder and makeInvite give the vectors' payloads, keys in the contract's order", () => {
  const [order, invite] = vectors.blobs.map((entry: { payload: Record<string, unknown> }) => entry.payload);
  const madeOrder = makeOrder({
    orderId: order.order_id,
    sub: order.sub,
    host: order.host,
    hostKey: order.host_key,
    kind: order.kind,
    args: order.args,
    issuedAt: order.issued_at,
    exp: order.exp,
  });
  assert.equal(JSON.stringify(madeOrder), JSON.stringify(order));
  assert.deepEqual(Object.keys(madeOrder), [
    "v", "typ", "order_id", "sub", "host", "host_key", "kind", "args", "issued_at", "exp",
  ]);
  const madeInvite = makeInvite({
    name: invite.name,
    ownerKey: invite.owner_key,
    hub: invite.hub,
    hubKey: invite.hub_key,
    token: invite.token,
    kinds: invite.kinds,
    exp: invite.exp,
  });
  assert.equal(JSON.stringify(madeInvite), JSON.stringify(invite));
  assert.deepEqual(Object.keys(madeInvite), ["v", "typ", "name", "owner_key", "hub", "hub_key", "token", "kinds", "exp"]);
  assert.equal(madeOrder.v, 4);
  assert.equal(madeInvite.v, 4);
});

test("goJSON escapes as Go's encoding/json does", () => {
  assert.equal(goJSON({ cmd: "a && b > c < d \u2028\u2029" }), '{"cmd":"a \\u0026\\u0026 b \\u003e c \\u003c d \\u2028\\u2029"}');
  assert.equal(goJSON({ n: 30, t: "plain" }), '{"n":30,"t":"plain"}');
});

test("isKey32 takes only the canonical b64 of 32 bytes", () => {
  assert.ok(isKey32(b64(new Uint8Array(32).fill(7))));
  assert.ok(!isKey32(b64(new Uint8Array(31))));
  assert.ok(!isKey32(b64(new Uint8Array(32)) + "="));
  assert.ok(!isKey32("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9")); // last character not canonical
  assert.ok(!isKey32(42));
});

test("hubProblem: the project's own https URL, or a local URL on a local stack", () => {
  assert.equal(hubProblem("https://hub.example.invalid", "https://hub.example.invalid"), null);
  assert.match(hubProblem("https://other.example.invalid", "https://hub.example.invalid")!, /not this project's URL/);
  for (const bad of ["https://hub.example.invalid/", "https://hub.example.invalid/x", "https://a,b", "http://hub.example.invalid", 7]) {
    assert.match(hubProblem(bad, "https://hub.example.invalid")!, /not an https:\/\/ URL/, String(bad));
  }
  assert.equal(hubProblem("http://127.0.0.1:54321", "http://kong:8000"), null);
  assert.equal(hubProblem("http://localhost:54321", "http://kong:8000"), null);
  assert.match(hubProblem("http://127.0.0.1:54321", "https://hub.example.invalid")!, /not this project's URL/);
  assert.match(hubProblem("https://hub.example.invalid", "http://kong:8000")!, /not this project's URL/);
});

test("kindsProblem and devicesProblem", () => {
  assert.equal(kindsProblem(["echo", "exec"]), null);
  assert.match(kindsProblem([])!, /no kind/);
  assert.match(kindsProblem(["echo", "rm"])!, /unknown kind "rm"/);
  assert.match(kindsProblem(["echo", "echo"])!, /twice/);
  assert.equal(devicesProblem(["*"]), null);
  assert.equal(devicesProblem(["jetson", "pi-2"]), null);
  assert.match(devicesProblem(["*", "jetson"])!, /"\*" is not a device name/);
  assert.match(devicesProblem(["a b"])!, /not a device name/);
  assert.match(devicesProblem("jetson")!, /no device/);
});

test("jwtClaims reads the payload of a JWT", () => {
  const part = (value: unknown) => b64(utf8(JSON.stringify(value)));
  assert.deepEqual(jwtClaims(`${part({ alg: "ES256" })}.${part({ sub: "u", aal: "aal2" })}.sig`), { sub: "u", aal: "aal2" });
  assert.equal(jwtClaims("not-a-jwt"), null);
  assert.equal(jwtClaims(`a.${part([1])}.c`), null);
});

const ENV = {
  SUPABASE_URL: "https://hub.example.invalid/",
  SUPABASE_SECRET_KEYS: '{"default":"sb_secret_test"}',
  OWNER_SEED: vectors.seed,
  HUB_OWNERS: " 00000000-0000-4000-8000-00000000000A , 00000000-0000-4000-8000-00000000000b",
};

test("readConfig reads the four settings", () => {
  const config = readConfig(ENV);
  assert.equal(config.supabaseUrl, "https://hub.example.invalid");
  assert.equal(config.serviceKey, "sb_secret_test");
  assert.deepEqual([...config.owners], ["00000000-0000-4000-8000-00000000000a", "00000000-0000-4000-8000-00000000000b"]);
});

test("readConfig names what is missing or malformed", () => {
  const cases: Array<[Record<string, string | undefined>, RegExp]> = [
    [{ SUPABASE_URL: undefined }, /SUPABASE_URL is not set/],
    [{ SUPABASE_SECRET_KEYS: "{" }, /SUPABASE_SECRET_KEYS is not JSON/],
    [{ SUPABASE_SECRET_KEYS: '{"other":"x"}' }, /no "default" key/],
    [{ OWNER_SEED: "" }, /OWNER_SEED is not set/],
    [{ OWNER_SEED: b64(new Uint8Array(31)) }, /OWNER_SEED is not b64 of a 32-byte seed/],
    [{ HUB_OWNERS: "00000000-0000-4000-8000-00000000000a,owner@example.invalid" }, /HUB_OWNERS: entry 2 is not a user id/],
    [{ HUB_OWNERS: " , " }, /HUB_OWNERS is not set/],
  ];
  for (const [change, message] of cases) {
    assert.throws(() => readConfig({ ...ENV, ...change }), (error) => error instanceof Misconfigured && message.test(error.message));
  }
});

test("a value the caller sent is repeated in a reason cut to its first 100 characters", () => {
  const long = "x".repeat(64000);
  assert.equal(kindsProblem([long]), `the unknown kind "${"x".repeat(99)}...`);
  assert.equal(devicesProblem([long]), `"${"x".repeat(99)}... is not a device name`);
  const host = `https://${"h".repeat(64000)}.example.invalid`;
  assert.equal(hubProblem(host, "https://hub.example.invalid"), `hub ${host.slice(0, 100)}... is not this project's URL`);
  assert.equal(echoed("x".repeat(100)), "x".repeat(100));
  assert.equal(echoed("😀".repeat(101)), "😀".repeat(100) + "...");
});
