// The function hub's routes through handle(request, deps): Auth and the database are in-memory fakes of the SQL
// functions in supabase/migrations, which supabase/tests/hub_test.sql checks on Postgres. Run:
// node --test supabase/functions/hub/*.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { handle } from "./handlers.ts";
import type { Auth, Db, Deps, Device, ListedMember, Member, NewOrder } from "./handlers.ts";
import { b64, sha256Hex, unb64, utf8 } from "./lib.ts";

const vectors = JSON.parse(readFileSync(new URL("./testdata/vectors.json", import.meta.url), "utf8"));

const NOW_MS = 1796256000123;
const NOW_S = Math.floor(NOW_MS / 1000);
const HUB = "https://hub.example.invalid";
const OWNER = "00000000-0000-4000-8000-00000000000a";
const ANNA = "00000000-0000-4000-8000-0000000000a1";
const BOB = "00000000-0000-4000-8000-0000000000b0";
const EVE = "00000000-0000-4000-8000-0000000000e0";
const JETSON = "00000000-0000-4000-8000-0000000000d1";
const PI = "00000000-0000-4000-8000-0000000000d2";
const JETSON_KEY = b64(new Uint8Array(32).fill(0x11));
const PI_KEY = b64(new Uint8Array(32).fill(0x22));
const ENV = {
  SUPABASE_URL: HUB,
  SUPABASE_SECRET_KEYS: '{"default":"sb_secret_test"}',
  OWNER_SEED: vectors.seed, // the test vector's seed, not a real key
  HUB_OWNERS: OWNER,
};

/** An access token as Auth makes it: a JWT with the claims sub and aal (the fake Auth does not check signatures). */
function token(userId: string, aal = "aal1"): string {
  const part = (value: unknown) => b64(utf8(JSON.stringify(value)));
  return `${part({ alg: "ES256", typ: "JWT" })}.${part({ sub: userId, aal, role: "authenticated" })}.c2ln`;
}

type FakeUser = { email: string; password: string | null; verifiedFactor: boolean };
type FakeInvite = { name: string; kinds: string[]; exp: number; used: boolean; by: string };

/**
 * Auth and the database in memory, with the owner, the members anna and bob, eve (no member) and two devices. A user's
 * email is the one his login has now; a member's, the one he was added with.
 */
function world(options: { ownerFactor?: boolean } = {}) {
  const users = new Map<string, FakeUser>([
    [OWNER, { email: "owner@example.invalid", password: null, verifiedFactor: options.ownerFactor ?? false }],
    [ANNA, { email: "anna@example.invalid", password: null, verifiedFactor: false }],
    [BOB, { email: "bob@example.invalid", password: null, verifiedFactor: false }],
    [EVE, { email: "eve@example.invalid", password: null, verifiedFactor: false }],
    [JETSON, { email: "device-jetson-00000001@devices.invalid", password: null, verifiedFactor: false }],
    [PI, { email: "device-pi-00000002@devices.invalid", password: null, verifiedFactor: false }],
  ]);
  const members = new Map<string, Member>([
    [ANNA, { userId: ANNA, email: "anna@example.invalid", name: "anna", devices: ["jetson"], kinds: ["echo", "info"], addedAt: 1 }],
    [BOB, { userId: BOB, email: "bob@example.invalid", name: "bob", devices: ["*"], kinds: ["exec"], addedAt: 2 }],
  ]);
  const devices = new Map<string, Device>([
    ["jetson", { name: "jetson", userId: JETSON, nodeKey: JETSON_KEY, kinds: ["echo", "info", "exec"], lastSeen: NOW_S - 9.5, nodeVersion: "v4.0.0" }],
    ["pi", { name: "pi", userId: PI, nodeKey: PI_KEY, kinds: ["info"], lastSeen: null, nodeVersion: null }],
  ]);
  const invites = new Map<string, FakeInvite>();
  const orders: NewOrder[] = [];
  const audit: Array<{ actor: string; action: string; detail: Record<string, unknown> }> = [];
  const logs: string[] = [];
  const state = {
    orderChanged: false,
    tooMany: false,
    dayFull: null as "day_orders_full" | "day_bytes_full" | null,
    random: 0,
    created: 0,
  };
  const clock = { nowMs: NOW_MS };

  const db: Db = {
    async member(userId) {
      return members.get(userId) ?? null;
    },
    async members() {
      return [...members.values()]
        .sort((a, b) => a.name.localeCompare(b.name))
        .map((member): ListedMember => ({ ...member, loginEmail: users.get(member.userId)?.email ?? null }));
    },
    async memberIdByEmail(email) {
      const wanted = email.toLowerCase();
      const all = [...members.values()];
      const byLogin = all.filter((member) => users.get(member.userId)?.email.toLowerCase() === wanted);
      const found = byLogin.length > 0 ? byLogin : all.filter((member) => member.email.toLowerCase() === wanted);
      if (found.length > 1) throw new Error(`hub_member_of_email: ${found.length} members have that email`);
      return found.length === 0 ? null : found[0].userId;
    },
    async device(name) {
      return devices.get(name) ?? null;
    },
    async devices() {
      return [...devices.values()].sort((a, b) => a.name.localeCompare(b.name));
    },
    async invite(tokenSha256) {
      const invite = invites.get(tokenSha256);
      return invite === undefined ? null : { name: invite.name, kinds: invite.kinds, exp: invite.exp, used: invite.used };
    },
    async userIdByEmail(email) {
      for (const [id, user] of users) if (user.email.toLowerCase() === email.toLowerCase()) return id;
      return null;
    },
    async addOrder(order) {
      if (state.orderChanged) return "changed";
      if (state.tooMany) return "too_many";
      if (state.dayFull !== null) return state.dayFull;
      orders.push(order);
      return "granted";
    },
    async addInvite(by, tokenSha256, name, kinds, exp) {
      if (devices.has(name)) return "taken";
      await db.voidInvites(name);
      invites.set(tokenSha256, { name, kinds, exp, used: false, by });
      return "added";
    },
    async voidInvites(name) {
      let voided = 0;
      for (const [hash, invite] of invites) {
        if (invite.name === name && !invite.used) {
          invites.delete(hash);
          voided += 1;
        }
      }
      return voided;
    },
    async join(tokenSha256, userId, nodeKey) {
      const invite = invites.get(tokenSha256);
      if (invite === undefined || invite.used || invite.exp <= Math.floor(clock.nowMs / 1000)) return "unknown";
      invite.used = true;
      if (devices.has(invite.name)) return "taken";
      devices.set(invite.name, { name: invite.name, userId, nodeKey, kinds: invite.kinds, lastSeen: null, nodeVersion: null });
      return "joined";
    },
    async addMember(_by, member) {
      for (const other of members.values()) {
        if (other.name === member.name && other.userId !== member.userId) return "name_taken";
      }
      const outcome = members.has(member.userId) ? "updated" : "added";
      members.set(member.userId, { ...member, addedAt: 3 });
      return outcome;
    },
    async audit(actor, action, detail) {
      audit.push({ actor, action, detail });
    },
  };

  const auth: Auth = {
    async user(accessToken) {
      const claims = JSON.parse(new TextDecoder().decode(unb64(accessToken.split(".")[1] ?? "") ?? new Uint8Array()) || "{}");
      const user = users.get(claims.sub);
      return user === undefined ? null : { id: claims.sub, email: user.email, verifiedFactor: user.verifiedFactor };
    },
    async createUser(email, password) {
      if ([...users.values()].some((user) => user.email === email.toLowerCase())) throw new Error("email exists");
      state.created += 1;
      const id = `00000000-0000-4000-8000-1000000000${String(state.created).padStart(2, "0")}`;
      users.set(id, { email: email.toLowerCase(), password, verifiedFactor: false });
      return { id, email: email.toLowerCase() };
    },
    // The foreign keys on auth.users: the member's row, the device's row and their orders go with the user.
    async deleteUser(id) {
      if (!users.delete(id)) throw new Error(`no user ${id}`);
      members.delete(id);
      for (const [name, device] of devices) if (device.userId === id) devices.delete(name);
    },
  };

  const deps: Deps = {
    env: ENV,
    db,
    auth,
    nowMs: () => clock.nowMs,
    randomBytes: (length) => Uint8Array.from({ length }, () => (state.random++) % 256),
    log: (line) => logs.push(line),
  };
  return { users, members, devices, invites, orders, audit, logs, state, clock, deps };
}

type World = ReturnType<typeof world>;

async function send(
  w: World,
  method: string,
  route: string,
  options: { token?: string; body?: unknown; raw?: string } = {},
): Promise<{ status: number; body: any }> {
  const headers: Record<string, string> = { apikey: "sb_publishable_test" };
  if (options.token !== undefined) headers.Authorization = `Bearer ${options.token}`;
  const body = options.raw ?? (options.body === undefined ? undefined : JSON.stringify(options.body));
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    headers["Content-Length"] = String(utf8(body).length);
  }
  const response = await handle(new Request(`http://edge.example.invalid/hub${route}`, { method, headers, body }), w.deps);
  return { status: response.status, body: await response.json() };
}

/** The payload of a blob the owner key signed; fails when the signature does not check. */
async function opened(blob: string): Promise<Record<string, any>> {
  const [p, signature] = blob.split(".");
  const key = await crypto.subtle.importKey("raw", unb64(vectors.public_key)!, { name: "Ed25519" }, false, ["verify"]);
  assert.ok(await crypto.subtle.verify({ name: "Ed25519" }, key, unb64(signature)!, utf8(p)), "signed by the owner key");
  return JSON.parse(new TextDecoder().decode(unb64(p)!));
}

// ---- POST /order

test("a member's order inside his rule is signed by the owner key and stored", async () => {
  const w = world();
  const answer = await send(w, "POST", "/order", {
    token: token(ANNA),
    body: { device: "jetson", kind: "echo", args: { text: "hi <&>" }, agent: "claude" },
  });
  assert.equal(answer.status, 200, JSON.stringify(answer.body));
  assert.match(answer.body.order_id, /^[0-9a-f]{32}$/);
  assert.deepEqual(answer.body, { order_id: answer.body.order_id, exp: NOW_S + 300, host_key: JETSON_KEY, last_seen: NOW_S - 9.5 });
  assert.equal(w.orders.length, 1);
  const stored = w.orders[0];
  assert.deepEqual({ ...stored, signed: "-" }, {
    by: ANNA,
    member: "anna",
    orderId: answer.body.order_id,
    device: "jetson",
    nodeKey: JETSON_KEY,
    sub: "anna/claude",
    kind: "echo",
    signed: "-",
    exp: NOW_S + 300,
  });
  const payload = await opened(stored.signed);
  assert.equal(JSON.stringify(payload), JSON.stringify({
    v: 4,
    typ: "order",
    order_id: answer.body.order_id,
    sub: "anna/claude",
    host: "jetson",
    host_key: JETSON_KEY,
    kind: "echo",
    args: { text: "hi <&>" },
    issued_at: NOW_S,
    exp: NOW_S + 300,
  }));
});

test("the owner orders on any device as sub owner; agent null is no agent", async () => {
  const w = world();
  const answer = await send(w, "POST", "/order", { token: token(OWNER), body: { device: "pi", kind: "info", args: {}, agent: null } });
  assert.equal(answer.status, 200, JSON.stringify(answer.body));
  assert.equal(answer.body.last_seen, null);
  assert.equal(w.orders[0].member, null);
  assert.equal((await opened(w.orders[0].signed)).sub, "owner");
});

test("an owner who also has a member row orders as the owner", async () => {
  const w = world();
  // The row's rule would refuse pi and info.
  w.members.set(OWNER, { userId: OWNER, email: "owner@example.invalid", name: "me", devices: ["jetson"], kinds: ["echo"], addedAt: 1 });
  const body = { device: "pi", kind: "info", args: {}, agent: "claude" };
  const answer = await send(w, "POST", "/order", { token: token(OWNER), body });
  assert.equal(answer.status, 200, JSON.stringify(answer.body));
  assert.deepEqual([w.orders[0].sub, w.orders[0].member], ["owner/claude", null]);
  assert.equal((await opened(w.orders[0].signed)).sub, "owner/claude");
  const me = (await send(w, "GET", "/me", { token: token(OWNER) })).body;
  const shown = me.devices.map((device: { name: string }) => device.name);
  assert.deepEqual([me.name, me.kinds, shown], ["owner", ["echo", "sleep", "info", "exec"], ["jetson", "pi"]]);
});

test("an order outside the rule, the device's kinds or the hub is refused and audited", async () => {
  const cases: Array<[string, unknown, number, string]> = [
    [ANNA, { device: "pi", kind: "info", args: {} }, 403, "your rule does not name the device pi"],
    [ANNA, { device: "nas", kind: "info", args: {} }, 403, "your rule does not name the device nas"],
    [ANNA, { device: "nas", kind: "exec", args: {} }, 403, "your rule does not name the device nas"],
    [ANNA, { device: "jetson", kind: "exec", args: {} }, 403, "your rule does not allow exec"],
    [BOB, { device: "pi", kind: "exec", args: {} }, 403, "the device pi does not allow exec"],
    [OWNER, { device: "pi", kind: "exec", args: {} }, 403, "the device pi does not allow exec"],
    [EVE, { device: "jetson", kind: "echo", args: {} }, 403, "you are not a member of this hub: ask the owner to add you"],
    [BOB, { device: "nas", kind: "exec", args: {} }, 404, "no device nas"],
    [BOB, { device: "jetson", kind: "rm", args: {} }, 400, "kind is not one of echo sleep info exec"],
    [BOB, { device: "jetson", kind: "exec", args: [] }, 400, "args is not a JSON object"],
    [BOB, { device: "jetson", kind: "exec", args: { cmd: "x".repeat(16375) } }, 400, "args is over 16384 bytes of JSON"],
    [BOB, { device: "jetson", kind: "exec", args: {}, agent: "a b" }, 400, "agent is not a name of 1-64 letters, digits, _ or -"],
  ];
  for (const [user, body, status, error] of cases) {
    const w = world();
    const answer = await send(w, "POST", "/order", { token: token(user), body });
    assert.deepEqual(answer, { status, body: { error } }, JSON.stringify(body));
    assert.equal(w.orders.length, 0);
    assert.deepEqual(w.audit, [{ actor: user, action: "refuse", detail: { route: "/order", status, reason: error } }]);
  }
});

test("an order whose rule or device changed after the read is refused", async () => {
  const w = world();
  w.state.orderChanged = true;
  const answer = await send(w, "POST", "/order", { token: token(ANNA), body: { device: "jetson", kind: "echo", args: {} } });
  assert.deepEqual(answer, { status: 403, body: { error: "your rule or the device changed a moment ago: nothing was ordered" } });
});

test("args of 16384 bytes of JSON make an order", async () => {
  const w = world();
  const args = { cmd: "x".repeat(16374) };
  assert.equal(utf8(JSON.stringify(args)).length, 16384);
  const answer = await send(w, "POST", "/order", { token: token(BOB), body: { device: "jetson", kind: "exec", args } });
  assert.equal(answer.status, 200, JSON.stringify(answer.body));
});

test("an order over the caller's 60 a minute is refused with 429 and audited", async () => {
  const w = world();
  w.state.tooMany = true;
  const answer = await send(w, "POST", "/order", { token: token(ANNA), body: { device: "jetson", kind: "echo", args: {} } });
  const error = "you placed 60 orders in the last minute, the most the hub takes: try again in a minute";
  assert.deepEqual(answer, { status: 429, body: { error } });
  assert.equal(w.orders.length, 0);
  assert.deepEqual(w.audit, [{ actor: ANNA, action: "refuse", detail: { route: "/order", status: 429, reason: error } }]);
});

test("an order past the caller's share of the last 24 hours is refused with 429 that names the share, and audited", async () => {
  const errors = {
    day_orders_full: "you placed 500 orders in the last 24 hours, the most the hub takes from one login; the share frees " +
      "as those orders pass 24 hours: try again later",
    day_bytes_full: "with this order, your orders of the last 24 hours and their answers would pass 12 MiB, the most the " +
      "hub keeps for one login; an order still waiting for its answer counts 256 KiB until it is answered or its " +
      "answer is no longer due, so waiting for those answers frees room, and the share frees as the orders pass 24 " +
      "hours: try again later",
  };
  for (const [outcome, error] of Object.entries(errors)) {
    for (const [user, body] of [
      [ANNA, { device: "jetson", kind: "echo", args: {} }],
      [OWNER, { device: "pi", kind: "info", args: {} }],
    ] as const) {
      const w = world();
      w.state.dayFull = outcome as keyof typeof errors;
      const answer = await send(w, "POST", "/order", { token: token(user), body });
      assert.deepEqual(answer, { status: 429, body: { error } }, `${outcome} ${user}`);
      assert.equal(w.orders.length, 0);
      assert.deepEqual(w.audit, [{ actor: user, action: "refuse", detail: { route: "/order", status: 429, reason: error } }]);
    }
  }
});

test("a refusal repeats at most 100 characters of what the caller sent, in its answer and its audit row", async () => {
  const w = world();
  const body = { email: "kim@example.invalid", name: "kim", devices: ["*"], kinds: ["x".repeat(64000)] };
  const answer = await send(w, "POST", "/members/add", { token: token(OWNER), body });
  const error = `the unknown kind "${"x".repeat(99)}...`;
  assert.deepEqual(answer, { status: 400, body: { error } });
  assert.deepEqual(w.audit, [{ actor: OWNER, action: "refuse", detail: { route: "/members/add", status: 400, reason: error } }]);
  const path = await send(w, "GET", `/${"p".repeat(64000)}`, { token: token(OWNER) });
  assert.equal(path.status, 404);
  assert.ok(path.body.error.startsWith(`no route /${"p".repeat(99)}...; the routes are /order `), path.body.error);
});

// ---- the caller

test("an owner with a verified factor needs an aal2 session on every route; without one aal1 is enough", async () => {
  const w = world({ ownerFactor: true });
  for (const [method, route] of [["GET", "/me"], ["GET", "/members"], ["POST", "/order"]]) {
    const body = method === "POST" ? { device: "pi", kind: "info", args: {} } : undefined;
    const answer = await send(w, method, route, { token: token(OWNER, "aal1"), body });
    assert.equal(answer.status, 403, route);
    assert.match(answer.body.error, /second factor/);
  }
  assert.equal((await send(w, "GET", "/members", { token: token(OWNER, "aal2") })).status, 200);
  assert.equal((await send(world(), "GET", "/members", { token: token(OWNER, "aal1") })).status, 200);
});

test("a member with a verified factor needs an aal2 session too; a member without one orders from aal1", async () => {
  const w = world();
  w.users.get(BOB)!.verifiedFactor = true;
  const order = { device: "jetson", kind: "exec", args: { cmd: "id" } };
  const refusal = {
    status: 403,
    body: { error: "your login has a second factor, so the hub takes only a session that used it: log in again with your TOTP code" },
  };
  assert.deepEqual(await send(w, "POST", "/order", { token: token(BOB, "aal1"), body: order }), refusal);
  assert.deepEqual(await send(w, "GET", "/me", { token: token(BOB, "aal1") }), refusal);
  assert.equal(w.orders.length, 0, "nothing is ordered from his aal1 session");
  assert.deepEqual(w.audit.map((row) => [row.actor, row.action, row.detail.route]), [[BOB, "refuse", "/order"], [BOB, "refuse", "/me"]]);

  assert.equal((await send(w, "POST", "/order", { token: token(BOB, "aal2"), body: order })).status, 200);
  const anna = await send(w, "POST", "/order", { token: token(ANNA, "aal1"), body: { device: "jetson", kind: "echo", args: { text: "hi" } } });
  assert.equal(anna.status, 200, JSON.stringify(anna.body));
  assert.deepEqual(w.orders.map((stored) => stored.by), [BOB, ANNA]);
});

test("the owner's routes refuse a member", async () => {
  const w = world();
  for (const [method, route] of [["GET", "/members"], ["POST", "/devices/add"], ["POST", "/members/remove"]]) {
    const answer = await send(w, method, route, { token: token(BOB), body: method === "POST" ? {} : undefined });
    assert.deepEqual(answer, { status: 403, body: { error: `${route} is for the owner only` } });
  }
});

test("no token, a token Auth refuses, an unknown route, a wrong method, a bad body", async () => {
  const w = world();
  assert.deepEqual(await send(w, "GET", "/me"), { status: 401, body: { error: "no access token: log in with device-access login" } });
  assert.equal((await send(w, "GET", "/me", { token: token("00000000-0000-4000-8000-00000000ffff") })).status, 401);
  assert.equal((await send(w, "GET", "/unknown", { token: token(BOB) })).status, 404);
  assert.deepEqual(await send(w, "GET", "/order", { token: token(BOB) }), { status: 405, body: { error: "/order takes POST" } });
  assert.deepEqual(await send(w, "POST", "/order", { token: token(BOB), raw: "{" }), { status: 400, body: { error: "the body is not JSON" } });
  assert.deepEqual(await send(w, "POST", "/order", { token: token(BOB), raw: "[]" }), {
    status: 400,
    body: { error: "the body is not a JSON object" },
  });
});

// Only a caller with a session writes refusal rows, which hub_audit bounds per caller; one without has no row to write.
test("a refusal without a session, a route or a method writes no audit row", async () => {
  const w = world();
  const unknownToken = b64(new Uint8Array(32));
  const refusals: Array<[number, Promise<{ status: number }>]> = [
    [401, send(w, "POST", "/order", { body: { device: "jetson", kind: "echo", args: {} } })],
    [401, send(w, "POST", "/order", { token: token("00000000-0000-4000-8000-00000000ffff"), body: {} })],
    [401, send(w, "POST", "/join", { body: { token: unknownToken, node_key: unknownToken } })],
    [400, send(w, "POST", "/join", { body: { token: "short", node_key: unknownToken } })],
    [404, send(w, "GET", "/unknown", { token: token(BOB) })],
    [405, send(w, "GET", "/order", { token: token(BOB) })],
  ];
  for (const [status, answer] of refusals) assert.equal((await answer).status, status);
  assert.deepEqual(w.audit, []);
});

test("a body without a Content-Length, or with one over 64 KiB, is refused before it is read", async () => {
  const join = JSON.stringify({ token: b64(new Uint8Array(32)), node_key: b64(new Uint8Array(32)) });
  const big = JSON.stringify({ token: "x".repeat(65537 - 12) });
  assert.equal(utf8(big).length, 65537);
  for (const [body, length] of [[join, null], [big, "65537"]]) {
    const w = world();
    const headers: Record<string, string> = { apikey: "sb_publishable_test", "Content-Type": "application/json" };
    if (length !== null) headers["Content-Length"] = length;
    const request = new Request("http://edge.example.invalid/hub/join", { method: "POST", headers, body });
    const response = await handle(request, w.deps);
    assert.deepEqual([response.status, await response.json()], [400, { error: "the body needs a Content-Length of at most 65536 bytes" }]);
    assert.equal(request.bodyUsed, false, `the body of ${length ?? "no"} Content-Length is not read`);
  }
});

test("a missing secret answers 500 with its name; an upstream failure 500 without its cause", async () => {
  const w = world();
  w.deps.env = { ...ENV, OWNER_SEED: undefined };
  assert.deepEqual(await send(w, "GET", "/me", { token: token(BOB) }), {
    status: 500,
    body: { error: "hub misconfigured: OWNER_SEED is not set" },
  });
  const v = world();
  v.deps.db.devices = async () => {
    throw new Error("GET /rest/v1/hub_devices answered 503: upstream down");
  };
  assert.deepEqual(await send(v, "GET", "/me", { token: token(BOB) }), {
    status: 500,
    body: { error: "hub internal error; the function log has the cause" },
  });
  assert.match(v.logs[0], /answered 503: upstream down$/);
});

// ---- GET /me

test("/me shows the devices the caller's rule covers; the owner sees all", async () => {
  const w = world();
  const jetson = { name: "jetson", node_key: JETSON_KEY, kinds: ["echo", "info", "exec"], last_seen: NOW_S - 9.5, node_version: "v4.0.0" };
  const pi = { name: "pi", node_key: PI_KEY, kinds: ["info"], last_seen: null, node_version: null };
  assert.deepEqual((await send(w, "GET", "/me", { token: token(ANNA) })).body, {
    user_id: ANNA,
    email: "anna@example.invalid",
    name: "anna",
    owner: false,
    aal: "aal1",
    kinds: ["echo", "info"],
    devices: [jetson],
  });
  assert.deepEqual((await send(w, "GET", "/me", { token: token(BOB) })).body.devices, [jetson, pi]);
  const owner = (await send(w, "GET", "/me", { token: token(OWNER, "aal2") })).body;
  assert.deepEqual([owner.name, owner.owner, owner.aal, owner.kinds, owner.devices], ["owner", true, "aal2", ["echo", "sleep", "info", "exec"], [jetson, pi]]);
  const eve = (await send(w, "GET", "/me", { token: token(EVE) })).body;
  assert.deepEqual([eve.name, eve.owner, eve.kinds, eve.devices], [null, false, [], []]);
});

// ---- POST /devices/add, /join, /devices/remove

async function addDevice(w: World, body: Record<string, unknown> = {}) {
  return await send(w, "POST", "/devices/add", {
    token: token(OWNER),
    body: { name: "nas", kinds: ["info", "exec"], hub: HUB, hub_key: "sb_publishable_test", ...body },
  });
}

test("/devices/add signs an invite for one hour and keeps only its token's hash", async () => {
  const w = world();
  const answer = await addDevice(w);
  assert.equal(answer.status, 200, JSON.stringify(answer.body));
  assert.equal(answer.body.exp, NOW_S + 3600);
  const invite = await opened(answer.body.invite);
  assert.equal(JSON.stringify(invite), JSON.stringify({
    v: 4,
    typ: "invite",
    name: "nas",
    owner_key: vectors.public_key,
    hub: HUB,
    hub_key: "sb_publishable_test",
    token: invite.token,
    kinds: ["info", "exec"],
    exp: NOW_S + 3600,
  }));
  assert.deepEqual([...w.invites.keys()], [await sha256Hex(invite.token)]);
});

test("/devices/add refuses a name in use, another project's URL and bad fields", async () => {
  const cases: Array<[Record<string, unknown>, number, string]> = [
    [{ name: "jetson" }, 409, "a device named jetson exists: remove it first"],
    [{ hub: "https://other.example.invalid" }, 400, "hub https://other.example.invalid is not this project's URL"],
    [{ hub: `${HUB}/rest` }, 400, "hub is not an https:// URL without a path (or http://127.0.0.1:<port> on a local stack)"],
    [{ kinds: ["info", "info"] }, 400, "a kind is named twice"],
    [{ hub_key: "" }, 400, "hub_key is not a publishable key"],
    [{ name: "../x" }, 400, "name is not a name of 1-64 letters, digits, _ or -"],
  ];
  for (const [change, status, error] of cases) {
    const w = world();
    assert.deepEqual(await addDevice(w, change), { status, body: { error } }, JSON.stringify(change));
    assert.equal(w.invites.size, 0);
  }
});

test("/join with the invite's token makes the device's user and row, once", async () => {
  const w = world();
  const invite = await opened((await addDevice(w)).body.invite);
  const nodeKey = b64(new Uint8Array(32).fill(0x33));
  const answer = await send(w, "POST", "/join", { body: { token: invite.token, node_key: nodeKey } });
  assert.equal(answer.status, 200, JSON.stringify(answer.body));
  assert.equal(answer.body.name, "nas");
  assert.match(answer.body.email, /^device-nas-[0-9a-f]{8}@devices\.invalid$/);
  assert.equal(unb64(answer.body.password)!.length, 32);
  const [userId, user] = [...w.users].find(([, candidate]) => candidate.email === answer.body.email)!;
  assert.equal(user.password, answer.body.password);
  assert.deepEqual(w.devices.get("nas"), { name: "nas", userId, nodeKey, kinds: ["info", "exec"], lastSeen: null, nodeVersion: null });
  assert.match(w.logs.at(-1)!, /^hub POST \/join user=- -> 200 in \d+ ms joined device=nas user=/);

  const again = await send(w, "POST", "/join", { body: { token: invite.token, node_key: nodeKey } });
  assert.deepEqual(again, { status: 401, body: { error: "the invite is unknown, used or expired: ask the owner for a new one" } });
});

test("/join refuses an expired or malformed token, and undoes the user when the name was taken meanwhile", async () => {
  const nodeKey = b64(new Uint8Array(32).fill(0x33));
  const w = world();
  const invite = await opened((await addDevice(w)).body.invite);
  w.clock.nowMs += 3600 * 1000;
  assert.equal((await send(w, "POST", "/join", { body: { token: invite.token, node_key: nodeKey } })).status, 401);

  assert.deepEqual(await send(w, "POST", "/join", { body: { token: "short", node_key: nodeKey } }), {
    status: 400,
    body: { error: "token is not b64 of 32 bytes" },
  });
  assert.deepEqual(await send(w, "POST", "/join", { body: { token: invite.token, node_key: "x" } }), {
    status: 400,
    body: { error: "node_key is not b64 of 32 bytes" },
  });

  const v = world();
  const second = await opened((await addDevice(v)).body.invite);
  v.devices.set("nas", { name: "nas", userId: EVE, nodeKey, kinds: ["info"], lastSeen: null, nodeVersion: null });
  const users = v.users.size;
  assert.deepEqual(await send(v, "POST", "/join", { body: { token: second.token, node_key: nodeKey } }), {
    status: 409,
    body: { error: "a device named nas exists: the owner removes it first" },
  });
  assert.equal(v.users.size, users, "the user made for the join is deleted again");
});

test("/devices/remove deletes the device's Auth user and audits it", async () => {
  const w = world();
  assert.deepEqual(await send(w, "POST", "/devices/remove", { token: token(OWNER), body: { name: "pi" } }), {
    status: 200,
    body: { removed: "pi" },
  });
  assert.ok(!w.users.has(PI) && !w.devices.has("pi"));
  assert.deepEqual(w.audit, [{ actor: OWNER, action: "device_remove", detail: { name: "pi", user_id: PI } }]);
  assert.deepEqual(await send(w, "POST", "/devices/remove", { token: token(OWNER), body: { name: "pi" } }), {
    status: 404,
    body: { error: "no device pi" },
  });
});

test("/devices/remove of a device that has not joined voids its invite; with no invite either it answers 404", async () => {
  const w = world();
  const invite = await opened((await addDevice(w)).body.invite);
  assert.deepEqual(await send(w, "POST", "/devices/remove", { token: token(OWNER), body: { name: "nas" } }), {
    status: 200,
    body: { removed: "nas" },
  });
  assert.equal(w.invites.size, 0);
  assert.deepEqual(w.audit, [{ actor: OWNER, action: "device_remove", detail: { name: "nas", user_id: null } }]);
  assert.deepEqual(await send(w, "POST", "/join", { body: { token: invite.token, node_key: b64(new Uint8Array(32).fill(0x33)) } }), {
    status: 401,
    body: { error: "the invite is unknown, used or expired: ask the owner for a new one" },
  });
  assert.deepEqual(await send(w, "POST", "/devices/remove", { token: token(OWNER), body: { name: "nas" } }), {
    status: 404,
    body: { error: "no device nas" },
  });
});

test("/devices/remove voids the unused invites of the name, so an older invite cannot join under it later", async () => {
  // Two unused invites of nas (the first, voided by the second add, is put back): the second joins, the owner removes
  // nas, and the holder of the first tries to join as nas with a key of his own.
  const w = world();
  const first = await opened((await addDevice(w)).body.invite);
  const firstHash = await sha256Hex(first.token);
  const firstRow = w.invites.get(firstHash)!;
  const second = await opened((await addDevice(w)).body.invite);
  w.invites.set(firstHash, firstRow);
  const deviceKey = b64(new Uint8Array(32).fill(0x33));
  assert.equal((await send(w, "POST", "/join", { body: { token: second.token, node_key: deviceKey } })).status, 200);
  const nas = w.devices.get("nas")!;

  assert.deepEqual(await send(w, "POST", "/devices/remove", { token: token(OWNER), body: { name: "nas" } }), {
    status: 200,
    body: { removed: "nas" },
  });
  assert.deepEqual(w.audit, [{ actor: OWNER, action: "device_remove", detail: { name: "nas", user_id: nas.userId } }]);
  const intruderKey = b64(new Uint8Array(32).fill(0x44));
  assert.deepEqual(await send(w, "POST", "/join", { body: { token: first.token, node_key: intruderKey } }), {
    status: 401,
    body: { error: "the invite is unknown, used or expired: ask the owner for a new one" },
  });
  assert.ok(!w.devices.has("nas"));
});

// ---- members

test("/members/add makes a confirmed user with a random password returned once, then updates the rule", async () => {
  const w = world();
  const body = { email: "Carl@Example.Invalid", name: "carl", devices: ["*"], kinds: ["info"] };
  const added = await send(w, "POST", "/members/add", { token: token(OWNER), body });
  assert.equal(added.status, 200, JSON.stringify(added.body));
  assert.deepEqual(Object.keys(added.body), ["user_id", "email", "name", "password"]);
  assert.equal(added.body.email, "carl@example.invalid");
  assert.equal(w.users.get(added.body.user_id)!.password, added.body.password);
  assert.equal(unb64(added.body.password)!.length, 32);
  assert.deepEqual(w.members.get(added.body.user_id)!.devices, ["*"]);
  assert.doesNotMatch(w.logs.join("\n"), /carl@example|Carl@Example/i);

  const updated = await send(w, "POST", "/members/add", { token: token(OWNER), body: { ...body, kinds: ["echo"], password: "ignored-pass" } });
  assert.deepEqual(updated.body, { user_id: added.body.user_id, email: "carl@example.invalid", name: "carl" });
  assert.deepEqual(w.members.get(added.body.user_id)!.kinds, ["echo"]);
  assert.equal(w.users.get(added.body.user_id)!.password, added.body.password, "an existing user keeps his password");
});

test("/members/add uses the given password for a new user and does not return it", async () => {
  const w = world();
  const answer = await send(w, "POST", "/members/add", {
    token: token(OWNER),
    body: { email: "agent@example.invalid", name: "agent", devices: ["jetson"], kinds: ["exec"], password: "a-long-password" },
  });
  assert.deepEqual(Object.keys(answer.body), ["user_id", "email", "name"]);
  assert.equal(w.users.get(answer.body.user_id)!.password, "a-long-password");
});

test("/members/add refuses a taken name (undoing the user it made) and bad fields", async () => {
  const w = world();
  const users = w.users.size;
  const taken = await send(w, "POST", "/members/add", {
    token: token(OWNER),
    body: { email: "new@example.invalid", name: "anna", devices: ["*"], kinds: ["info"] },
  });
  assert.deepEqual(taken, { status: 409, body: { error: "the name anna is taken by another member" } });
  assert.equal(w.users.size, users);
  const cases: Array<[Record<string, unknown>, string]> = [
    [{ email: "not-an-email" }, "email is not an email address"],
    [{ devices: [] }, "devices names no device"],
    [{ kinds: ["sudo"] }, 'the unknown kind "sudo"'],
    [{ password: "short" }, "password is not 8 to 72 bytes"],
    ...["owner", "Owner", "OWNER", "oWnEr"].map((name): [Record<string, unknown>, string] => [
      { name },
      "name owner, in any case, is the sender of the owner's orders: give the member another name",
    ]),
  ];
  for (const [change, error] of cases) {
    const body = { email: "new@example.invalid", name: "new", devices: ["*"], kinds: ["info"], ...change };
    assert.deepEqual(await send(w, "POST", "/members/add", { token: token(OWNER), body }), { status: 400, body: { error } });
  }
  assert.equal(w.users.size, users, "a refused add makes no login");
  assert.ok(![...w.members.values()].some((member) => member.name.toLowerCase() === "owner"), "no member is named owner");
});

test("/members/add refuses an owner's user, by his login's email or by a member row he has", async () => {
  const w = world();
  const body = { email: "Owner@example.invalid", name: "me", devices: ["*"], kinds: ["info"] };
  const refusal = { status: 403, body: { error: "that is an owner's user: an owner may use every device and takes no rule" } };
  assert.deepEqual(await send(w, "POST", "/members/add", { token: token(OWNER), body }), refusal);
  assert.ok(!w.members.has(OWNER), "no member row for the owner");

  w.users.get(OWNER)!.email = "owner.new@example.invalid";
  w.members.set(OWNER, { userId: OWNER, email: "owner@example.invalid", name: "me", devices: ["*"], kinds: ["info"], addedAt: 1 });
  assert.deepEqual(await send(w, "POST", "/members/add", { token: token(OWNER), body: { ...body, kinds: ["exec"] } }), refusal);
  assert.deepEqual(w.members.get(OWNER)!.kinds, ["info"], "the row stays as it was");
  assert.deepEqual(w.audit.map((row) => row.action), ["refuse", "refuse"]);
});

test("/members/remove deletes the member's Auth user; never an owner's", async () => {
  const w = world();
  assert.deepEqual(await send(w, "POST", "/members/remove", { token: token(OWNER), body: { email: "ANNA@example.invalid" } }), {
    status: 200,
    body: { removed: "anna@example.invalid" },
  });
  assert.ok(!w.users.has(ANNA) && !w.members.has(ANNA));
  assert.deepEqual(w.audit, [{ actor: OWNER, action: "member_remove", detail: { user_id: ANNA, name: "anna" } }]);
  assert.deepEqual(await send(w, "POST", "/members/remove", { token: token(OWNER), body: { email: "eve@example.invalid" } }), {
    status: 404,
    body: { error: "no member has that email" },
  });
  w.members.set(OWNER, { userId: OWNER, email: "owner@example.invalid", name: "me", devices: ["*"], kinds: ["info"], addedAt: 1 });
  assert.equal((await send(w, "POST", "/members/remove", { token: token(OWNER), body: { email: "owner@example.invalid" } })).status, 403);
  assert.ok(w.users.has(OWNER));
});

test("GET /members lists the members by name, with their logins' emails and the one added when it differs", async () => {
  const w = world();
  w.users.get(ANNA)!.email = "anna.new@example.invalid";
  assert.deepEqual((await send(w, "GET", "/members", { token: token(OWNER) })).body, [
    {
      email: "anna.new@example.invalid",
      name: "anna",
      devices: ["jetson"],
      kinds: ["echo", "info"],
      added_at: 1,
      added_email: "anna@example.invalid",
    },
    { email: "bob@example.invalid", name: "bob", devices: ["*"], kinds: ["exec"], added_at: 2 },
  ]);
});

test("/members/add narrows a member whose login changed its email, by either email, without a new login", async () => {
  const w = world();
  w.users.get(ANNA)!.email = "anna.new@example.invalid";
  const users = w.users.size;
  const body = { email: "anna@example.invalid", name: "anna", devices: ["jetson"], kinds: ["info"] };
  assert.deepEqual(await send(w, "POST", "/members/add", { token: token(OWNER), body }), {
    status: 200,
    body: { user_id: ANNA, email: "anna@example.invalid", name: "anna" },
  });
  assert.equal(w.users.size, users, "no login is made");
  assert.deepEqual(w.members.get(ANNA), { userId: ANNA, email: "anna@example.invalid", name: "anna", devices: ["jetson"], kinds: ["info"], addedAt: 3 });

  const renewed = await send(w, "POST", "/members/add", { token: token(OWNER), body: { ...body, email: "anna.new@example.invalid" } });
  assert.deepEqual(renewed.body, { user_id: ANNA, email: "anna.new@example.invalid", name: "anna" });
  assert.equal(w.members.get(ANNA)!.email, "anna.new@example.invalid", "the row now has the login's email");
  assert.equal(w.users.size, users);
});

test("/members/add refuses the email a member was added with when another login has it now", async () => {
  const w = world();
  w.users.get(ANNA)!.email = "anna.new@example.invalid";
  w.users.get(EVE)!.email = "anna@example.invalid";
  const answer = await send(w, "POST", "/members/add", {
    token: token(OWNER),
    body: { email: "anna@example.invalid", name: "eve", devices: ["*"], kinds: ["exec"] },
  });
  assert.deepEqual(answer, {
    status: 409,
    body: { error: "the member anna was added with that email, which another login has now: use the email member list shows for anna" },
  });
  assert.ok(!w.members.has(EVE));
  assert.deepEqual(w.members.get(ANNA)!.kinds, ["echo", "info"]);
});

// ---- the log

test("one log line per call, without tokens, passwords, blobs or emails", async () => {
  const w = world();
  const added = await addDevice(w);
  const invite = await opened(added.body.invite);
  const joined = await send(w, "POST", "/join", { body: { token: invite.token, node_key: b64(new Uint8Array(32).fill(9)) } });
  const ordered = await send(w, "POST", "/order", { token: token(OWNER), body: { device: "nas", kind: "exec", args: { cmd: "id" } } });
  const member = await send(w, "POST", "/members/add", {
    token: token(OWNER),
    body: { email: "x@example.invalid", name: "x", devices: ["*"], kinds: ["info"] },
  });
  assert.equal(w.logs.length, 4);
  assert.match(w.logs[2], new RegExp(`^hub POST /order user=${OWNER} aal=aal1 -> 200 in \\d+ ms order=${ordered.body.order_id} device=nas kind=exec$`));
  const text = w.logs.join("\n");
  for (const secret of [invite.token, joined.body.password, joined.body.email, member.body.password, "x@example.invalid", token(OWNER), w.orders[0].signed, added.body.invite, "id"]) {
    assert.ok(!text.includes(secret === "id" ? '"id"' : secret), `the log holds ${secret.slice(0, 12)}`);
  }
});
