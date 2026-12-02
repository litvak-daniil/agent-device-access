// deps.ts against a fake fetch: the requests it sends to Auth and PostgREST, how it reads their answers, and that every
// SQL function it calls takes exactly the arguments it sends in supabase/migrations/20261203000000_hub.sql.
// Run: node --test supabase/functions/hub/*.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { realDeps } from "./deps.ts";

const MIGRATION = readFileSync(new URL("../../migrations/20261203000000_hub.sql", import.meta.url), "utf8");
const ENV = {
  SUPABASE_URL: "https://hub.example.invalid",
  SUPABASE_SECRET_KEYS: '{"default":"sb_secret_test"}',
  OWNER_SEED: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
  HUB_OWNERS: "00000000-0000-4000-8000-00000000000a",
};

type Sent = { method: string; url: string; headers: Record<string, string>; body: any };

/** realDeps over a fetch that records each request and answers with the next of answers. */
function fake(answers: Array<[number, unknown]>) {
  const sent: Sent[] = [];
  const fetchFn = async (url: string, init: RequestInit) => {
    sent.push({
      method: init.method ?? "GET",
      url,
      headers: init.headers as Record<string, string>,
      body: init.body === undefined ? undefined : JSON.parse(init.body as string),
    });
    const [status, body] = answers.shift()!;
    return new Response(body === undefined ? "" : JSON.stringify(body), { status });
  };
  return { sent, deps: realDeps(ENV, fetchFn, () => {}) };
}

test("Auth: the caller's user with his factors, by his token; the admin API with the secret key only", async () => {
  const { sent, deps } = fake([
    [200, { id: "u1", email: "a@example.invalid", factors: [{ status: "unverified" }, { status: "verified" }] }],
    [401, { msg: "bad jwt" }],
    [200, { id: "u2", email: "device-x-0a0b0c0d@devices.invalid" }],
    [200, {}],
  ]);
  assert.deepEqual(await deps.auth.user("tok"), { id: "u1", email: "a@example.invalid", verifiedFactor: true });
  assert.equal(await deps.auth.user("expired"), null);
  assert.deepEqual(await deps.auth.createUser("Device-X-0a0b0c0d@devices.invalid", "pw"), {
    id: "u2",
    email: "device-x-0a0b0c0d@devices.invalid",
  });
  await deps.auth.deleteUser("u2");
  assert.deepEqual(sent.map((request) => `${request.method} ${request.url}`), [
    "GET https://hub.example.invalid/auth/v1/user",
    "GET https://hub.example.invalid/auth/v1/user",
    "POST https://hub.example.invalid/auth/v1/admin/users",
    "DELETE https://hub.example.invalid/auth/v1/admin/users/u2",
  ]);
  assert.equal(sent[0].headers.Authorization, "Bearer tok");
  for (const request of sent) assert.equal(request.headers.apikey, "sb_secret_test");
  for (const request of sent.slice(2)) assert.equal(request.headers.Authorization, undefined);
  assert.deepEqual(sent[2].body, { email: "Device-X-0a0b0c0d@devices.invalid", password: "pw", email_confirm: true });
});

test("PostgREST: rows read by GET, times in Unix seconds", async () => {
  const { sent, deps } = fake([
    [200, [{
      name: "jetson",
      user_id: "u1",
      node_key: "k",
      kinds: ["info"],
      last_seen: "2026-12-03T00:00:00.25+00:00",
      node_version: "v4",
    }]],
    [200, []],
    [200, [{ name: "nas", kinds: ["info"], exp: "2026-12-03T01:00:00+00:00", used_at: null }]],
  ]);
  assert.deepEqual(await deps.db.device("jetson"), {
    name: "jetson",
    userId: "u1",
    nodeKey: "k",
    kinds: ["info"],
    lastSeen: 1796256000.25,
    nodeVersion: "v4",
  });
  assert.equal(await deps.db.member("u9"), null);
  assert.deepEqual(await deps.db.invite("ab"), { name: "nas", kinds: ["info"], exp: 1796259600, used: false });
  assert.deepEqual(sent.map((request) => request.url), [
    "https://hub.example.invalid/rest/v1/hub_devices?select=name,user_id,node_key,kinds,last_seen,node_version&name=eq.jetson",
    "https://hub.example.invalid/rest/v1/hub_members?select=user_id,email,name,devices,kinds,added_at&user_id=eq.u9",
    "https://hub.example.invalid/rest/v1/hub_invites?select=name,kinds,exp,used_at&token_sha256=eq.ab",
  ]);
});

test("every SQL function deps.ts calls takes exactly the arguments it sends", async () => {
  const { sent, deps } = fake([[200, null], [200, "granted"], [200, "added"], [200, "joined"], [200, "updated"]]);
  await deps.db.userIdByEmail("a@example.invalid");
  await deps.db.addOrder({ by: "u", member: null, orderId: "o", device: "d", nodeKey: "k", sub: "owner", kind: "info", signed: "s", exp: 1 });
  await deps.db.addInvite("u", "h", "d", ["info"], 1);
  await deps.db.join("h", "u", "k");
  await deps.db.addMember("u", { userId: "u", email: "e", name: "n", devices: ["*"], kinds: ["info"] });
  for (const request of sent) {
    const name = /\/rest\/v1\/rpc\/(\w+)$/.exec(request.url)![1];
    const declaration = new RegExp(`create function public\\.${name}\\(([^)]*)\\)`).exec(MIGRATION);
    assert.ok(declaration !== null, `the migration creates ${name}`);
    const params = [...declaration[1].matchAll(/\b(p_\w+)/g)].map((match) => match[1]);
    assert.deepEqual(Object.keys(request.body).sort(), params.sort(), name);
  }
});

test("an unknown outcome or a failed call is an error, never taken for an outcome", async () => {
  const { deps } = fake([[200, "maybe"], [409, { message: "conflict" }]]);
  await assert.rejects(deps.db.join("h", "u", "k"), /hub_join answered "maybe"/);
  await assert.rejects(deps.db.audit("u", "refuse", {}), /POST \/rest\/v1\/hub_audit answered 409/);
});
