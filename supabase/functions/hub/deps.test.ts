// deps.ts against a fake fetch: the requests it sends to Auth and PostgREST, how it reads their answers, and that every
// SQL function it calls takes exactly the arguments it sends, as the last of the hub's migrations that creates it
// declares it. Run: node --test supabase/functions/hub/*.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { realDeps } from "./deps.ts";

const HUB_MIGRATIONS = [
  "20261203000000_hub.sql",
  "20261203120000_hub_review_fixes.sql",
  "20261203140000_hub_limits.sql",
  "20261203160000_hub_recheck_fixes.sql",
  "20261203180000_hub_day_budget.sql",
  "20261205090000_hub_order_rule.sql",
].map((name) => readFileSync(new URL(`../../migrations/${name}`, import.meta.url), "utf8"));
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
    return new Response(body === undefined ? null : JSON.stringify(body), { status });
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

test("PostgREST: the members with their logins' emails, and the member of an email, through SQL functions", async () => {
  const { sent, deps } = fake([
    [200, [{
      user_id: "u1",
      email: "a@example.invalid",
      login_email: "b@example.invalid",
      name: "a",
      devices: ["*"],
      kinds: ["info"],
      added_at: "2026-12-03T00:00:00+00:00",
    }]],
    [200, "u1"],
    [200, 2],
  ]);
  assert.deepEqual(await deps.db.members(), [{
    userId: "u1",
    email: "a@example.invalid",
    loginEmail: "b@example.invalid",
    name: "a",
    devices: ["*"],
    kinds: ["info"],
    addedAt: 1796256000,
  }]);
  assert.equal(await deps.db.memberIdByEmail("b@example.invalid"), "u1");
  assert.equal(await deps.db.voidInvites("nas"), 2);
  assert.deepEqual(sent.map((request) => `${request.method} ${request.url} ${JSON.stringify(request.body)}`), [
    "POST https://hub.example.invalid/rest/v1/rpc/hub_members_list {}",
    'POST https://hub.example.invalid/rest/v1/rpc/hub_member_of_email {"p_email":"b@example.invalid"}',
    'POST https://hub.example.invalid/rest/v1/rpc/hub_invites_void {"p_name":"nas"}',
  ]);
});

test("every SQL function deps.ts calls takes exactly the arguments it sends", async () => {
  const { sent, deps } = fake([
    [200, null],
    [200, "granted"],
    [200, "added"],
    [200, "joined"],
    [200, "updated"],
    [200, []],
    [200, null],
    [200, 0],
  ]);
  await deps.db.userIdByEmail("a@example.invalid");
  await deps.db.addOrder({ by: "u", member: null, orderId: "o", device: "d", nodeKey: "k", sub: "owner", kind: "info", signed: "s", exp: 1 });
  await deps.db.addInvite("u", "h", "d", ["info"], 1);
  await deps.db.join("h", "u", "k");
  await deps.db.addMember("u", { userId: "u", email: "e", name: "n", devices: ["*"], kinds: ["info"] });
  await deps.db.members();
  await deps.db.memberIdByEmail("a@example.invalid");
  await deps.db.voidInvites("d");
  assert.equal(sent.length, 8);
  for (const request of sent) {
    const name = /\/rest\/v1\/rpc\/(\w+)$/.exec(request.url)![1];
    const pattern = new RegExp(`create (?:or replace )?function public\\.${name}\\(([^)]*)\\)`, "g");
    const declaration = HUB_MIGRATIONS.flatMap((migration) => [...migration.matchAll(pattern)]).at(-1);
    assert.ok(declaration !== undefined, `a hub migration creates ${name}`);
    const params = [...declaration[1].matchAll(/\b(p_\w+)/g)].map((match) => match[1]);
    assert.deepEqual(Object.keys(request.body).sort(), params.sort(), name);
  }
});

test("an unknown outcome or a failed call is an error, never taken for an outcome", async () => {
  const { deps } = fake([[200, "too_many"], [200, "maybe"], [409, { message: "conflict" }], [204, undefined]]);
  const order = { by: "u", member: null, orderId: "o", device: "d", nodeKey: "k", sub: "owner", kind: "info", signed: "s", exp: 1 };
  assert.equal(await deps.db.addOrder(order), "too_many");
  await assert.rejects(deps.db.join("h", "u", "k"), /hub_join answered "maybe"/);
  await assert.rejects(deps.db.audit("u", "refuse", {}), /POST \/rest\/v1\/hub_audit answered 409/);
  await assert.rejects(deps.db.voidInvites("d"), /hub_invites_void answered null/);
});

test("addOrder takes every outcome the last hub_order_add returns, and only those", async () => {
  const declarations = HUB_MIGRATIONS.flatMap((migration) => [
    ...migration.matchAll(/create (?:or replace )?function public\.hub_order_add\([\s\S]*?\n\$\$;/g),
  ]);
  const outcomes = [...new Set([...declarations.at(-1)![0].matchAll(/return '(\w+)'/g)].map((match) => match[1]))];
  assert.deepEqual(outcomes.sort(), ["changed", "day_bytes_full", "day_orders_full", "granted", "too_many"]);
  const { deps } = fake([...outcomes.map((outcome): [number, unknown] => [200, outcome]), [200, "day_full"]]);
  const order = { by: "u", member: null, orderId: "o", device: "d", nodeKey: "k", sub: "owner", kind: "info", signed: "s", exp: 1 };
  for (const outcome of outcomes) assert.equal(await deps.db.addOrder(order), outcome);
  await assert.rejects(deps.db.addOrder(order), /hub_order_add answered "day_full"/);
});
