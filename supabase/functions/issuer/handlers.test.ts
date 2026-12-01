// The issuer's HTTP contract (design §3.3, with the changes of §3.8) through handle(request, deps): Auth, the database
// and the gateways are fakes; the fake database keeps the semantics of the SQL functions in supabase/migrations/ (the
// first migration as changed by *_issuer_review_fixes.sql), the fake gateways those of a Pkarr relay.
// Run: node --test supabase/functions/issuer/*.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { handle } from "./handlers.ts";
import type { Db, Deps, NewPass, NewRequest, Rule, User } from "./handlers.ts";
import { postgrestDb, supabaseAuth } from "./deps.ts";
import {
  b64,
  buildRecord,
  DAY_S,
  importSeed,
  keyURL,
  MAX_LIVE_PASSES_PER_USER,
  MAX_REVOKED_IN_RECORD,
  ownerEntries,
  signable,
  signedPacket,
  unb64,
  utf8,
  zEncode,
} from "./lib.ts";

const vectors = JSON.parse(readFileSync(new URL("./testdata/vectors.json", import.meta.url), "utf8"));

// The users as Auth answers them; the owner has a verified second factor, unless OWNER_NO_FACTOR.
const OWNER: User = { id: "00000000-0000-4000-8000-00000000000a", email: "owner@example.test", verifiedFactor: true };
const OWNER_NO_FACTOR: User = { ...OWNER, verifiedFactor: false };
const ANNA: User = { id: "00000000-0000-4000-8000-0000000000a1", email: "anna@example.test", verifiedFactor: false };
const BOB: User = { id: "00000000-0000-4000-8000-0000000000b0", email: "bob@example.test", verifiedFactor: false };
const CAROL: User = { id: "00000000-0000-4000-8000-0000000000c0", email: "carol@example.test", verifiedFactor: false };
const CAROL_FACTOR: User = { ...CAROL, verifiedFactor: true };
const GATEWAYS = ["https://gw-one.test", "https://gw-two.test/"];
const JETSON_KEY = "amV0c29uLTEtbm9kZS1rZXktMzItYnl0ZXMtLS0tLS0";
const PI_KEY = "cGktMi1ub2RlLWtleS0zMi1ieXRlcy0tLS0tLS0tLS0";
const SENDER_KEY = b64(new Uint8Array(32).fill(7));
const NOW_MS = 1795900000123; // 2026-11-28, as a fixed clock
const NOW_S = Math.floor(NOW_MS / 1000);
// The limits of revoke_and_next and issuer_import (migration *_issuer_review_fixes.sql, design §3.8.1).
const MAX_LISTED_BY_USERS = 16;

// ---- access tokens: JWTs as Auth makes them (claims sub and aal), each one Auth takes for its user

function accessToken(user: User, aal: string, session = "s1"): string {
  const part = (value: unknown) => b64(utf8(JSON.stringify(value)));
  return `${part({ alg: "ES256", typ: "JWT" })}.${part({ sub: user.id, aal, role: "authenticated", session_id: session })}.c2lnbmF0dXJl`;
}

// A caller by name: the owner with a verified factor in a session that used it ("t-owner") or not ("t-owner-aal1"),
// the owner without any factor ("t-owner-nofactor"), and users.
const SESSIONS: Record<string, { user: User; token: string }> = {
  "t-owner": { user: OWNER, token: accessToken(OWNER, "aal2") },
  "t-owner-aal1": { user: OWNER, token: accessToken(OWNER, "aal1") },
  "t-owner-nofactor": { user: OWNER_NO_FACTOR, token: accessToken(OWNER_NO_FACTOR, "aal1", "s2") },
  "t-anna": { user: ANNA, token: accessToken(ANNA, "aal1") },
  "t-bob": { user: BOB, token: accessToken(BOB, "aal1") },
  "t-carol": { user: CAROL, token: accessToken(CAROL, "aal1") },
  "t-carol-factor-aal1": { user: CAROL_FACTOR, token: accessToken(CAROL_FACTOR, "aal1", "s2") },
};
const SECOND_FACTOR = "the owner's commands need a second factor: run device-access mfa enroll, then log in again";
const USERS_FULL = "the revocation list has no room left for users; ask the owner to revoke";

const ENV = {
  SUPABASE_URL: "https://ref.supabase.test",
  SUPABASE_SECRET_KEYS: '{"default":"sb_secret_test"}',
  OWNER_SEED: vectors.owner_seed, // the contract's test vector (bytes 00..1f), not a real key
  ISSUER_ADMINS: OWNER.id,
  PKARR_GATEWAYS: GATEWAYS.join(","),
};

// ---- the fake database: the SQL functions' semantics, in memory

type RequestRow = NewRequest & { id: string; status: "pending" | "approved" | "used"; created: number };
type PassRow = NewPass & { revoked: boolean };
type ImportedPassRow = { exp: number; revoked: boolean };

function fakeDb(clock: { nowMs: number }) {
  const state = {
    rules: new Map<string, Rule>(),
    devices: new Map<string, string>([["jetson", JETSON_KEY], ["pi-2", PI_KEY]]),
    addedBy: new Map<string, string>(), // devices.added_by: set by issuer_add_device, a member's device
    requests: [] as RequestRow[],
    passes: new Map<string, PassRow>(),
    imported: new Map<string, number>(), // imported_revocations: jti -> exp
    importedPasses: new Map<string, ImportedPassRow>(),
    owner: { revSeq: 0, timestampUs: 0 },
    audit: [] as Array<{ userId: string; action: string; detail: Record<string, unknown> }>,
    ids: 0,
  };
  // auth.users: id -> email; Auth's admin API adds to it (world's auth.createUser).
  const emails = new Map([OWNER, ANNA, BOB, CAROL].map((user) => [user.id, user.email]));
  const cutoff = () => Math.floor(clock.nowMs / 1000) - DAY_S;
  const nowS = () => Math.floor(clock.nowMs / 1000);
  const live = (userId: string) =>
    [...state.passes].filter(([, pass]) => pass.userId === userId && !pass.revoked && pass.exp > nowS()).map(([jti]) => jti)
      .sort();
  /** The jtis revoke_and_next lists: revoked (or this one) and unexpired, from the three tables. */
  function listed(jti: string | null): Set<string> {
    const out = new Set<string>();
    for (const [id, pass] of state.passes) if ((pass.revoked || id === jti) && pass.exp > cutoff()) out.add(id);
    for (const [id, pass] of state.importedPasses) if ((pass.revoked || id === jti) && pass.exp > cutoff()) out.add(id);
    for (const [id, exp] of state.imported) if (exp > cutoff()) out.add(id);
    return out;
  }
  const db: Db = {
    async rule(userId) {
      return state.rules.get(userId) ?? null;
    },
    async devices(names) {
      return names.filter((name) => state.devices.has(name)).map((name) => ({
        name,
        nodeKey: state.devices.get(name) as string,
      }));
    },
    async approvedRequests(userId) {
      return state.requests.filter((row) => row.userId === userId && row.status === "approved");
    },
    async pendingRequests() {
      return state.requests.filter((row) => row.status === "pending").map((row) => ({
        id: row.id,
        email: emails.get(row.userId) ?? null,
        devices: row.devices,
        kinds: row.kinds,
        days: row.days,
        agent: row.agent,
        created_at: new Date(row.created).toISOString(),
      }));
    },
    async passOwner(jti) {
      if (state.passes.has(jti)) return { userId: (state.passes.get(jti) as PassRow).userId };
      return state.importedPasses.has(jti) || state.imported.has(jti) ? { userId: null } : null;
    },
    async ownerRecord() {
      return { ...state.owner };
    },
    async grant(pass) {
      if (pass.via !== "owner") {
        const live = [...state.passes.values()].filter(
          (row) => row.userId === pass.userId && !row.revoked && row.exp > Math.floor(clock.nowMs / 1000),
        );
        if (live.length >= MAX_LIVE_PASSES_PER_USER) return "too_many_passes";
      }
      if (pass.requestId !== null) {
        const row = state.requests.find((r) => r.id === pass.requestId && r.userId === pass.userId);
        if (row === undefined || row.status !== "approved") return "approval_used";
        row.status = "used";
      }
      state.passes.set(pass.jti, { ...pass, revoked: false });
      state.audit.push({ userId: pass.userId, action: "grant", detail: { jti: pass.jti, via: pass.via } });
      return "granted";
    },
    async request(request) {
      const pending = state.requests.find((row) => row.userId === request.userId && row.status === "pending");
      if (
        pending !== undefined && pending.senderKey === request.senderKey &&
        pending.devices.join() === request.devices.join() && pending.kinds.join() === request.kinds.join() &&
        pending.days === request.days && pending.agent === request.agent
      ) {
        state.audit.push({ userId: request.userId, action: "pending", detail: { request_id: pending.id } });
        return { requestId: pending.id, outcome: "repeated" };
      }
      if (pending !== undefined) state.requests.splice(state.requests.indexOf(pending), 1);
      const id = `00000000-0000-4000-9000-${String(++state.ids).padStart(12, "0")}`;
      state.requests.push({ ...request, id, status: "pending", created: clock.nowMs });
      state.audit.push({ userId: request.userId, action: "pending", detail: { request_id: id } });
      return { requestId: id, outcome: pending === undefined ? "created" : "replaced" };
    },
    async approve(requestId, by) {
      const row = state.requests.find((r) => r.id === requestId && r.status === "pending");
      if (row === undefined) return "not_pending";
      if (!state.rules.has(row.userId)) return "no_rule";
      row.status = "approved";
      state.audit.push({ userId: by, action: "approve", detail: { request_id: requestId } });
      return "approved";
    },
    async revokeAndNext(jti, by, byOwner) {
      if (!state.passes.has(jti) && !state.importedPasses.has(jti) && !state.imported.has(jti)) {
        return { outcome: "unknown" };
      }
      if (!byOwner && state.passes.get(jti)?.userId !== by) return { outcome: "not_yours" };
      const jtis = listed(jti);
      const limit = byOwner ? MAX_REVOKED_IN_RECORD : MAX_LISTED_BY_USERS;
      if (jtis.size > limit) return { outcome: "too_many", count: jtis.size, limit, limitOf: byOwner ? "record" : "users" };
      for (const row of [state.passes.get(jti), state.importedPasses.get(jti)]) if (row !== undefined) row.revoked = true;
      state.owner = {
        revSeq: state.owner.revSeq + 1,
        timestampUs: Math.max(clock.nowMs * 1000, state.owner.timestampUs + 1),
      };
      state.audit.push({ userId: by, action: "revoke", detail: { jti, by_owner: byOwner } });
      return { outcome: "revoked", ...state.owner, jtis: [...jtis].sort() };
    },
    async upsertDevice(by, name, nodeKey) {
      state.devices.set(name, nodeKey);
      state.audit.push({ userId: by, action: "device", detail: { name } });
    },
    async importOwnerRecord(by, revSeq, timestampUs, revoked, passes) {
      const after = listed(null);
      for (const [jti, exp] of Object.entries(revoked)) if (exp > cutoff()) after.add(jti);
      if (after.size > MAX_REVOKED_IN_RECORD) return { outcome: "too_many", count: after.size, limit: MAX_REVOKED_IN_RECORD };
      const applied = timestampUs > state.owner.timestampUs;
      if (applied) state.owner = { revSeq, timestampUs };
      let revokedStored = 0;
      for (const [jti, exp] of Object.entries(revoked)) {
        if (!state.imported.has(jti)) {
          state.imported.set(jti, exp);
          revokedStored++;
        }
      }
      let passesStored = 0;
      for (const [jti, exp] of Object.entries(passes)) {
        if (!state.importedPasses.has(jti)) {
          state.importedPasses.set(jti, { exp, revoked: false });
          passesStored++;
        }
      }
      state.audit.push({ userId: by, action: "import", detail: { applied } });
      return { outcome: "imported", applied, ...state.owner, revokedStored, passesStored };
    },
    async audit(userId, action, detail) {
      state.audit.push({ userId, action, detail });
    },
    // ---- the member flow, as migration *_issuer_lab_members.sql has it
    async allDevices() {
      return [...state.devices].map(([name, nodeKey]) => ({ name, nodeKey })).sort((a, b) => a.name < b.name ? -1 : 1);
    },
    async userIdByEmail(email) {
      const ids = [...emails].filter(([, known]) => known?.toLowerCase() === email.toLowerCase()).map(([id]) => id);
      return ids[0] ?? null;
    },
    async addMember(member) {
      const rule = state.rules.get(member.userId);
      const fields = { devices: member.devices, kinds: member.kinds, maxDays: member.maxDays, mayAddDevices: member.mayAddDevices };
      let sub = rule?.sub ?? member.subBase;
      if (rule === undefined) {
        const taken = new Set([...state.rules.values()].map((other) => other.sub));
        for (let n = 2; taken.has(sub); n++) sub = `${member.subBase}-${n}`;
      }
      state.rules.set(member.userId, { sub, ...fields });
      const outcome = rule === undefined ? "added" : "updated";
      state.audit.push({ userId: member.by, action: "member_add", detail: { user_id: member.userId, outcome, sub } });
      return { outcome, sub };
    },
    async members() {
      return [...state.rules].map(([userId, rule]) => ({ email: emails.get(userId) ?? null, ...rule }))
        .sort((a, b) => a.sub < b.sub ? -1 : 1);
    },
    async livePasses(userId) {
      return live(userId).map((jti) => ({ jti, exp: (state.passes.get(jti) as PassRow).exp }))
        .sort((a, b) => a.exp - b.exp || (a.jti < b.jti ? -1 : 1));
    },
    async removeMember(by, userId) {
      const revoked = live(userId);
      const jtis = listed(null);
      for (const jti of revoked) jtis.add(jti);
      if (revoked.length > 0 && jtis.size > MAX_REVOKED_IN_RECORD) {
        return { outcome: "too_many", count: jtis.size, limit: MAX_REVOKED_IN_RECORD };
      }
      const ruleDeleted = state.rules.delete(userId);
      if (revoked.length === 0) {
        state.audit.push({ userId: by, action: "member_remove", detail: { user_id: userId, rule_deleted: ruleDeleted } });
        return { outcome: "removed", ruleDeleted };
      }
      for (const jti of revoked) (state.passes.get(jti) as PassRow).revoked = true;
      state.owner = { revSeq: state.owner.revSeq + 1, timestampUs: Math.max(clock.nowMs * 1000, state.owner.timestampUs + 1) };
      state.audit.push({ userId: by, action: "member_remove", detail: { user_id: userId, rule_deleted: ruleDeleted, revoked } });
      return { outcome: "revoked", ruleDeleted, revoked, ...state.owner, jtis: [...jtis].sort() };
    },
    async addDevice(by, name, nodeKey) {
      const held = state.devices.get(name);
      if (held !== undefined && held !== nodeKey) return "taken";
      if (held === undefined) {
        state.devices.set(name, nodeKey);
        state.addedBy.set(name, by);
      }
      state.audit.push({ userId: by, action: "device", detail: { name, by_owner: false } });
      return "stored";
    },
    async removeDevice(by, name, byOwner) {
      if (!state.devices.has(name)) return "unknown";
      if (!byOwner && state.addedBy.get(name) !== by) return "not_yours";
      state.devices.delete(name);
      state.addedBy.delete(name);
      state.audit.push({ userId: by, action: "device_remove", detail: { name, by_owner: byOwner } });
      return "removed";
    },
  };
  /** Auth's admin API: a new confirmed user without a password (POST /auth/v1/admin/users). */
  function createUser(email: string): string {
    const id = `00000000-0000-4000-a000-${String(emails.size).padStart(12, "0")}`;
    emails.set(id, email);
    return id;
  }
  return { db, state, emails, createUser };
}

// ---- the world: deps with fakes, and a caller

type GatewayCall = { method: string; url: string; body: Uint8Array | null };
type Gateway = (call: GatewayCall) => Response | Promise<Response>;

function timestampOf(payload: Uint8Array): number {
  return Number(new DataView(payload.buffer, payload.byteOffset, payload.byteLength).getBigUint64(64));
}

/** Pkarr gateways in memory, one record per URL: a PUT is kept when its timestamp is newer (else 409), a GET serves it. */
function fakeBoard() {
  const records = new Map<string, Uint8Array>();
  const gateway: Gateway = ({ method, url, body }) => {
    const held = records.get(url);
    if (method === "PUT") {
      if (held !== undefined && timestampOf(held) >= timestampOf(body as Uint8Array)) {
        return new Response("a newer record is held", { status: 409 });
      }
      records.set(url, body as Uint8Array);
      return new Response(null, { status: 204 });
    }
    return held === undefined ? new Response("not found", { status: 404 }) : new Response(held, { status: 200 });
  };
  return { records, gateway };
}

/** The owner record URL of the test owner key at gateway i (config trims the trailing "/"). */
function ownerURL(i: number): string {
  return keyURL(GATEWAYS[i], unb64(vectors.owner_key)!);
}

/** A board payload of an owner record, signed by the test owner key or another seed. */
async function ownerPayload(timestampUs: number, jtis: string[], seed: string = vectors.owner_seed): Promise<Uint8Array> {
  const key = await importSeed(seed);
  return await signedPacket(key.privateKey, timestampUs, buildRecord(key.publicKey, ownerEntries(99, jtis)));
}

function world(
  options: { env?: Record<string, string | undefined>; gateway?: (call: GatewayCall, board: Gateway) => Response | Promise<Response> } = {},
) {
  const clock = { nowMs: NOW_MS };
  const { db, state, emails, createUser } = fakeDb(clock);
  const created: string[] = []; // the emails Auth's admin API was asked to create
  const board = fakeBoard();
  const puts: Array<{ url: string; method: string; body: Uint8Array }> = [];
  const gets: string[] = [];
  const logs: string[] = [];
  let counter = 0;
  // Auth takes each session's token (and the tokens a test adds) for its user.
  const accepted = new Map(Object.values(SESSIONS).map((session) => [session.token, session.user]));
  const deps: Deps = {
    env: options.env ?? ENV,
    db,
    auth: {
      user: async (token) => accepted.get(token) ?? null,
      createUser: async (email) => {
        created.push(email);
        return createUser(email);
      },
    },
    fetch: async (url, init) => {
      const method = init.method ?? "GET";
      const body = init.body === undefined || init.body === null ? null : init.body as Uint8Array;
      if (method === "PUT") puts.push({ url, method, body: body as Uint8Array });
      else gets.push(url);
      const call = { method, url, body };
      return options.gateway === undefined ? await board.gateway(call) : await options.gateway(call, board.gateway);
    },
    nowMs: () => clock.nowMs,
    randomBytes: (length) => Uint8Array.from({ length }, (_, i) => (i === length - 1 ? ++counter : 0xab)),
    log: (line) => logs.push(line),
  };
  /** token: a name of SESSIONS, else sent as it is. */
  async function call(method: string, route: string, body?: unknown, token: string | null = "t-anna") {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (token !== null) headers.Authorization = `Bearer ${Object.hasOwn(SESSIONS, token) ? SESSIONS[token].token : token}`;
    const response = await handle(
      new Request(`https://ref.supabase.test/functions/v1/issuer${route}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
      }),
      deps,
    );
    return { status: response.status, body: await response.json() };
  }
  return { state, db, clock, board, puts, gets, logs, accepted, emails, created, call };
}

const ANNA_RULE: Rule = { sub: "anna", devices: ["jetson"], kinds: ["info", "exec"], maxDays: 3, mayAddDevices: false };

function passBody(overrides: Record<string, unknown> = {}) {
  return { sender_key: SENDER_KEY, devices: ["jetson"], kinds: ["info"], days: 1, ...overrides };
}

async function openPass(blob: string): Promise<Record<string, unknown>> {
  const [p, signature] = blob.split(".");
  const key = await crypto.subtle.importKey("raw", unb64(vectors.owner_key)!, { name: "Ed25519" }, false, ["verify"]);
  assert.ok(await crypto.subtle.verify({ name: "Ed25519" }, key, unb64(signature)!, new TextEncoder().encode(p)));
  return JSON.parse(new TextDecoder().decode(unb64(p)!));
}

// ---- POST /pass

test("a request inside the rule gets a pass signed by the owner key, recorded and audited", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const answer = await w.call("POST", "/pass", passBody({ kinds: ["info", "exec"], days: 3, agent: "claude" }));
  assert.equal(answer.status, 200);
  assert.equal(answer.body.sub, "anna_claude");
  const token = await openPass(answer.body.pass);
  assert.deepEqual(token, {
    v: 3,
    typ: "token",
    sub: "anna_claude",
    sender_key: SENDER_KEY,
    hosts: [{ name: "jetson", key: JETSON_KEY }],
    kinds: ["info", "exec"],
    exp: Math.floor(NOW_MS / 1000) + 3 * DAY_S,
    jti: answer.body.jti,
  });
  assert.match(answer.body.jti, /^[0-9a-f]{32}$/);
  assert.equal(answer.body.exp, token.exp);
  assert.equal(w.state.passes.get(answer.body.jti)?.userId, ANNA.id);
  assert.deepEqual(w.state.audit.map((row) => row.action), ["grant"]);
  assert.equal(w.logs.length, 1);
  assert.match(w.logs[0], new RegExp(`^issuer POST /pass user=${ANNA.id} aal=aal1 -> 200 in \\d+ ms jti=${answer.body.jti}`));
  assert.ok(!w.logs[0].includes(answer.body.pass.split(".")[0]), "the log line holds no pass");
});

test("a request outside the rule, or without a rule, waits: 202 pending, one per user", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const tooLong = await w.call("POST", "/pass", passBody({ days: 4 }));
  assert.equal(tooLong.status, 202);
  assert.equal(tooLong.body.status, "pending");
  const again = await w.call("POST", "/pass", passBody({ days: 4 }));
  assert.equal(again.body.request_id, tooLong.body.request_id, "the same request returns the same id");
  const otherDevice = await w.call("POST", "/pass", passBody({ devices: ["jetson", "pi-2"] }));
  assert.equal(otherDevice.status, 202);
  assert.notEqual(otherDevice.body.request_id, tooLong.body.request_id, "a different request replaces it, new id");
  assert.deepEqual(w.state.requests.map((row) => row.id), [otherDevice.body.request_id]);
  assert.deepEqual(w.state.requests[0].devices, ["jetson", "pi-2"]);
  const noRule = await w.call("POST", "/pass", passBody(), "t-bob");
  assert.equal(noRule.status, 202);
  assert.equal(w.state.passes.size, 0);
  assert.equal(w.state.audit.filter((row) => row.action === "pending").length, 4);
});

test("approve then grant: the owner approves, the same request gets the pass, and the approval is used once", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const body = passBody({ devices: ["pi-2", "jetson"], kinds: ["exec", "info"], days: 5 });
  const pending = await w.call("POST", "/pass", body);
  assert.equal(pending.status, 202);

  assert.equal((await w.call("GET", "/requests", undefined, "t-anna")).status, 403);
  assert.equal((await w.call("POST", "/approve", { request_id: pending.body.request_id }, "t-anna")).status, 403);
  const listed = await w.call("GET", "/requests", undefined, "t-owner");
  assert.equal(listed.status, 200);
  assert.deepEqual(listed.body.requests, [{
    id: pending.body.request_id,
    email: ANNA.email,
    devices: ["jetson", "pi-2"],
    kinds: ["exec", "info"],
    days: 5,
    agent: null,
    created_at: new Date(NOW_MS).toISOString(),
  }]);
  const approved = await w.call("POST", "/approve", { request_id: pending.body.request_id }, "t-owner");
  assert.deepEqual(approved, { status: 200, body: { status: "approved" } });
  assert.equal((await w.call("POST", "/approve", { request_id: pending.body.request_id }, "t-owner")).status, 404);

  const otherKey = await w.call("POST", "/pass", { ...body, sender_key: b64(new Uint8Array(32).fill(9)) });
  assert.equal(otherKey.status, 202, "another sender key is not covered by the approval");
  const granted = await w.call("POST", "/pass", { ...body, days: 2, kinds: ["info", "exec"] });
  assert.equal(granted.status, 200, "same sets in another order, fewer days");
  const token = await openPass(granted.body.pass);
  assert.deepEqual(token.hosts, [{ name: "pi-2", key: PI_KEY }, { name: "jetson", key: JETSON_KEY }]);
  assert.equal(token.sub, "anna");
  assert.equal(w.state.requests.find((row) => row.id === pending.body.request_id)?.status, "used");

  const second = await w.call("POST", "/pass", { ...body, days: 2 });
  assert.equal(second.status, 202, "the approval was used up");
  assert.equal(w.state.passes.size, 1);
});

test("the 200 answer says via, as the grant's audit row does: rule, approval, owner; the 202 answer is unchanged", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const grantVia = (jti: string) => w.state.audit.find((row) => row.action === "grant" && row.detail.jti === jti)?.detail.via;

  const byRule = await w.call("POST", "/pass", passBody());
  assert.equal(byRule.status, 200);
  assert.deepEqual(Object.keys(byRule.body).sort(), ["exp", "jti", "pass", "sub", "via"]);
  assert.equal(byRule.body.via, "rule");
  assert.equal(grantVia(byRule.body.jti), "rule");

  const pending = await w.call("POST", "/pass", passBody({ days: 5 }));
  assert.deepEqual(pending, { status: 202, body: { request_id: pending.body.request_id, status: "pending" } });
  await w.call("POST", "/approve", { request_id: pending.body.request_id }, "t-owner");
  const byApproval = await w.call("POST", "/pass", passBody({ days: 5 }));
  assert.equal(byApproval.status, 200);
  assert.equal(byApproval.body.via, "approval");
  assert.equal(grantVia(byApproval.body.jti), "approval");

  const byOwner = await w.call("POST", "/pass", passBody({ sub: "ci-agent" }), "t-owner");
  assert.equal(byOwner.status, 200);
  assert.equal(byOwner.body.via, "owner");
  assert.equal(grantVia(byOwner.body.jti), "owner");
});

test("an approval does not cover more days, and a user without a rule cannot be approved", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const pending = await w.call("POST", "/pass", passBody({ days: 5 }));
  await w.call("POST", "/approve", { request_id: pending.body.request_id }, "t-owner");
  assert.equal((await w.call("POST", "/pass", passBody({ days: 6 }))).status, 202);

  const bob = await w.call("POST", "/pass", passBody(), "t-bob");
  const refused = await w.call("POST", "/approve", { request_id: bob.body.request_id }, "t-owner");
  assert.equal(refused.status, 409);
  assert.match(refused.body.error, /no rule/);
});

test("review 2 B1: a user holds at most 8 live passes; the 9th is 409 and stored nowhere; a revoke frees a place", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const jtis: string[] = [];
  for (let i = 0; i < MAX_LIVE_PASSES_PER_USER; i++) {
    const granted = await w.call("POST", "/pass", passBody());
    assert.equal(granted.status, 200, `pass ${i + 1}`);
    jtis.push(granted.body.jti);
  }
  const ninth = await w.call("POST", "/pass", passBody());
  assert.equal(ninth.status, 409);
  assert.match(ninth.body.error, /^you hold 8 live passes, the most one user may hold/);
  assert.equal(ninth.body.pass, undefined);
  assert.equal(w.state.passes.size, MAX_LIVE_PASSES_PER_USER, "the refused pass is not recorded");

  // An expired pass no longer counts, nor does a revoked one.
  w.clock.nowMs += 1 * DAY_S * 1000 + 1000;
  assert.equal((await w.call("POST", "/pass", passBody())).status, 200, "the first 8 expired");
  for (let i = 1; i < MAX_LIVE_PASSES_PER_USER; i++) assert.equal((await w.call("POST", "/pass", passBody())).status, 200);
  assert.equal((await w.call("POST", "/pass", passBody())).status, 409);
  const live = [...w.state.passes].filter(([, row]) => row.exp > w.clock.nowMs / 1000).map(([jti]) => jti);
  assert.equal((await w.call("POST", "/revoke", { jti: live[0] })).status, 200);
  assert.equal((await w.call("POST", "/pass", passBody())).status, 200, "a revoke frees a place");

  // The owner's own passes are not counted against him: he revokes them himself.
  for (let i = 0; i < MAX_LIVE_PASSES_PER_USER + 1; i++) {
    const owners = await w.call("POST", "/pass", passBody({ sub: "ci-agent" }), "t-owner");
    assert.equal(owners.status, 200, `owner's pass ${i + 1}`);
  }
});

test("the 409 at the cap says when the first live pass expires, not the first granted, and that logout frees them", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  assert.equal((await w.call("POST", "/pass", passBody({ days: 2 }))).status, 200); // expires 2026-11-30 21:06:40 UTC
  w.clock.nowMs += 3600 * 1000;
  for (let i = 1; i < MAX_LIVE_PASSES_PER_USER; i++) assert.equal((await w.call("POST", "/pass", passBody())).status, 200);
  const refused = await w.call("POST", "/pass", passBody());
  assert.deepEqual(refused, {
    status: 409,
    body: {
      error: "you hold 8 live passes, the most one user may hold: the first of them expires at 2026-11-29 22:06:40 UTC " +
        "and frees a place; device-access logout on a machine you no longer use revokes the passes it holds and frees " +
        "their places now",
    },
  });
  assert.equal(w.state.passes.size, MAX_LIVE_PASSES_PER_USER, "the refused pass is not recorded");

  // A pass that ran out or was revoked between the grant's count and the read: no time to name, a place is free.
  w.db.livePasses = async () => [];
  const raced = await w.call("POST", "/pass", passBody());
  assert.equal(raced.status, 409);
  assert.equal(
    raced.body.error,
    "you hold 8 live passes, the most one user may hold: one of them ran out or was revoked a moment ago, so request " +
      "again; device-access logout on a machine you no longer use revokes the passes it holds and frees their places now",
  );
});

test("review 2 B1: an approval met at the cap is not used up; it grants once a place is free", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const jtis: string[] = [];
  for (let i = 0; i < MAX_LIVE_PASSES_PER_USER; i++) jtis.push((await w.call("POST", "/pass", passBody())).body.jti);
  const pending = await w.call("POST", "/pass", passBody({ days: 5 }));
  assert.equal(pending.status, 202);
  assert.equal((await w.call("POST", "/approve", { request_id: pending.body.request_id }, "t-owner")).status, 200);
  assert.equal((await w.call("POST", "/pass", passBody({ days: 5 }))).status, 409);
  assert.equal(w.state.requests.find((row) => row.id === pending.body.request_id)?.status, "approved");
  assert.equal((await w.call("POST", "/revoke", { jti: jtis[0] })).status, 200);
  assert.equal((await w.call("POST", "/pass", passBody({ days: 5 }))).status, 200);
  assert.equal(w.state.requests.find((row) => row.id === pending.body.request_id)?.status, "used");
});

test("the owner names the sub and the rules are not applied; a user cannot name a sub", async () => {
  const w = world();
  const owner = await w.call("POST", "/pass", passBody({ sub: "cloud-agent", devices: ["pi-2"], days: 30 }), "t-owner");
  assert.equal(owner.status, 200);
  assert.equal(owner.body.sub, "cloud-agent");
  assert.equal((await openPass(owner.body.pass)).sub, "cloud-agent");
  assert.equal(w.state.passes.get(owner.body.jti)?.via, "owner");

  w.state.rules.set(ANNA.id, ANNA_RULE);
  const user = await w.call("POST", "/pass", passBody({ sub: "root" }));
  assert.equal(user.status, 403);
  assert.deepEqual(w.state.audit.at(-1), {
    userId: ANNA.id,
    action: "refuse",
    detail: { route: "/pass", status: 403, reason: user.body.error },
  });
});

test("an unknown device is a 404, and bad input a 400", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const unknown = await w.call("POST", "/pass", passBody({ devices: ["jetson", "nas"] }));
  assert.equal(unknown.status, 404);
  assert.match(unknown.body.error, /unknown device nas/);
  for (const bad of [
    passBody({ days: 0 }),
    passBody({ days: 31 }),
    passBody({ days: 1.5 }),
    passBody({ kinds: ["root"] }),
    passBody({ kinds: [] }),
    passBody({ devices: [] }),
    passBody({ devices: ["jetson", "jetson"] }),
    passBody({ devices: ["a b"] }),
    passBody({ sender_key: "short" }),
    passBody({ agent: "x_y" }),
    passBody({ extra: 1 }),
    { devices: ["jetson"], kinds: ["info"], days: 1 },
  ]) {
    assert.equal((await w.call("POST", "/pass", bad)).status, 400, JSON.stringify(bad));
  }
  assert.equal(w.state.passes.size, 0);
});

// ---- POST /revoke

test("revoke publishes the next owner record through every gateway", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const granted = await w.call("POST", "/pass", passBody());
  const revoked = await w.call("POST", "/revoke", { jti: granted.body.jti });
  assert.equal(revoked.status, 200);
  assert.equal(revoked.body.rev_seq, 1);
  assert.equal(revoked.body.timestamp_us, NOW_MS * 1000);
  assert.deepEqual(revoked.body.results, [
    { gateway: "https://gw-one.test", status: 204, detail: "" },
    { gateway: "https://gw-two.test", status: 204, detail: "" },
  ]);
  const z32 = vectors.owner_key_z32;
  assert.deepEqual(w.puts.map((put) => [put.method, put.url]), [
    ["PUT", `https://gw-one.test/${z32}`],
    ["PUT", `https://gw-two.test/${z32}`],
  ]);
  // The payload: signature || timestamp || the owner record naming the jti, signed over the BEP44 signable.
  const payload = w.puts[0].body;
  const v = payload.slice(72);
  const ownerKey = unb64(vectors.owner_key)!;
  assert.equal(zEncode(ownerKey), z32);
  assert.deepEqual(v, buildRecord(ownerKey, ownerEntries(1, [granted.body.jti])));
  assert.equal(new DataView(payload.buffer, payload.byteOffset).getBigUint64(64), BigInt(NOW_MS * 1000));
  const key = await crypto.subtle.importKey("raw", ownerKey, { name: "Ed25519" }, false, ["verify"]);
  assert.ok(await crypto.subtle.verify({ name: "Ed25519" }, key, payload.slice(0, 64), signable(NOW_MS * 1000, v)));
  assert.deepEqual(w.state.audit.map((row) => row.action), ["grant", "revoke", "publish"]);
  assert.deepEqual(revoked.body.read_back, [
    { gateway: "https://gw-one.test", timestamp_us: NOW_MS * 1000 },
    { gateway: "https://gw-two.test", timestamp_us: NOW_MS * 1000 },
  ]);
  assert.deepEqual(w.gets, [ownerURL(0), ownerURL(1), ownerURL(0), ownerURL(1)], "the board before and after the PUT");

  const again = await w.call("POST", "/revoke", { jti: granted.body.jti });
  assert.equal(again.status, 200, "an already revoked jti publishes the current record again");
  assert.equal(again.body.rev_seq, 2);
  assert.equal(again.body.timestamp_us, NOW_MS * 1000 + 1, "a newer timestamp even within the same microsecond");
});

test("revoke answers 502 when no gateway takes the record, keeps the state, and the next revoke republishes", async () => {
  let fail = true;
  const w = world({
    gateway: (call, board) => {
      if (!fail || call.method === "GET") return board(call);
      if (new URL(call.url).host === "gw-one.test") return new Response("rate limited", { status: 429 });
      throw new Error("connection refused");
    },
  });
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const granted = await w.call("POST", "/pass", passBody());
  const failed = await w.call("POST", "/revoke", { jti: granted.body.jti });
  assert.equal(failed.status, 502);
  assert.match(failed.body.error, /no gateway took the owner record; rev_seq 1 is stored/);
  assert.deepEqual(failed.body.results, [
    { gateway: "https://gw-one.test", status: 429, detail: "rate limited" },
    { gateway: "https://gw-two.test", status: 0, detail: "connection refused" },
  ]);
  assert.deepEqual(failed.body.read_back, [
    { gateway: "https://gw-one.test", timestamp_us: null },
    { gateway: "https://gw-two.test", timestamp_us: null },
  ]);
  assert.equal(w.state.passes.get(granted.body.jti)?.revoked, true, "the revocation is stored");
  fail = false;
  const retried = await w.call("POST", "/revoke", { jti: granted.body.jti });
  assert.equal(retried.status, 200);
  assert.equal(retried.body.rev_seq, 2);
});

test("a user cannot revoke another user's pass: the same 404 as a missing one, nothing stored or published", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const granted = await w.call("POST", "/pass", passBody());
  const foreign = await w.call("POST", "/revoke", { jti: granted.body.jti }, "t-bob");
  const missing = await w.call("POST", "/revoke", { jti: "f".repeat(32) }, "t-bob");
  assert.equal(foreign.status, 404);
  assert.equal(foreign.body.error.replace(granted.body.jti, "<jti>"), missing.body.error.replace("f".repeat(32), "<jti>"));
  assert.equal(w.puts.length, 0);
  assert.equal(w.state.owner.revSeq, 0);
  assert.equal(w.state.passes.get(granted.body.jti)?.revoked, false);
  const byOwner = await w.call("POST", "/revoke", { jti: granted.body.jti }, "t-owner");
  assert.equal(byOwner.status, 200, "the owner revokes any pass");
});

test("revoke refuses, storing nothing, when the revoked passes would not fit one owner record", async () => {
  const w = world();
  const revoked: Record<string, number> = {};
  for (let i = 0; i < MAX_REVOKED_IN_RECORD; i++) revoked[i.toString(16).padStart(32, "0")] = NOW_S + DAY_S;
  const imported = await w.call("POST", "/import", { rev_seq: 7, timestamp_us: 5, revoked, passes: {} }, "t-owner");
  assert.equal(imported.status, 200);
  const granted = await w.call("POST", "/pass", passBody({ sub: "x" }), "t-owner");
  const refused = await w.call("POST", "/revoke", { jti: granted.body.jti }, "t-owner");
  assert.equal(refused.status, 409);
  assert.match(refused.body.error, /25 unexpired revoked passes do not fit/);
  assert.equal(w.state.owner.revSeq, 7);
  assert.equal(w.puts.length, 0);
});

// ---- POST /import

test("import sets the owner record only when newer, and the next revoke lists the imported jtis above it", async () => {
  const w = world();
  const oldJti = "1".repeat(32);
  const expiredJti = "2".repeat(32);
  const later = NOW_MS * 1000 + 999;
  const first = await w.call("POST", "/import", {
    rev_seq: 41,
    timestamp_us: later,
    revoked: { [oldJti]: NOW_S + DAY_S, [expiredJti]: NOW_S - 2 * DAY_S },
    passes: { ["3".repeat(32)]: NOW_S + 7 * DAY_S },
  }, "t-owner");
  assert.deepEqual(first.body, { applied: true, rev_seq: 41, timestamp_us: later, revoked_stored: 2, passes_stored: 1 });
  const older = await w.call("POST", "/import", { rev_seq: 3, timestamp_us: 10, revoked: {}, passes: {} }, "t-owner");
  assert.deepEqual(older.body, { applied: false, rev_seq: 41, timestamp_us: later, revoked_stored: 0, passes_stored: 0 });
  const byUser = await w.call("POST", "/import", { rev_seq: 1, timestamp_us: 1, revoked: {}, passes: {} });
  assert.equal(byUser.status, 403);

  w.state.rules.set(ANNA.id, ANNA_RULE);
  const granted = await w.call("POST", "/pass", passBody());
  const revoked = await w.call("POST", "/revoke", { jti: granted.body.jti });
  assert.equal(revoked.body.rev_seq, 42);
  assert.equal(revoked.body.timestamp_us, later + 1);
  const v = w.puts[0].body.slice(72);
  assert.deepEqual(v, buildRecord(unb64(vectors.owner_key)!, ownerEntries(42, [granted.body.jti, oldJti].sort())));
});

// ---- review finding 1: room kept for the owner (design §3.8.1)

test("finding 1: a user's 16 self-revocations fit, the 17th is refused; the owner's still fit to 24", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, { ...ANNA_RULE, maxDays: 30 });
  w.state.rules.set(BOB.id, { ...ANNA_RULE, sub: "bob", maxDays: 30 });
  const jtis: string[] = [];
  async function grantTo(token: string): Promise<string> {
    const granted = await w.call("POST", "/pass", passBody({ days: 30 }), token);
    assert.equal(granted.status, 200);
    jtis.push(granted.body.jti);
    return granted.body.jti;
  }
  // Each self-revocation right after its grant: a revoked pass no longer counts against the 8 live passes (B1).
  for (let i = 0; i < MAX_LISTED_BY_USERS; i++) {
    const jti = await grantTo("t-anna");
    assert.equal((await w.call("POST", "/revoke", { jti })).status, 200, `user revoke of ${jti}`);
  }
  // Then 8 live passes of the user and 2 of another user for the owner's part.
  for (let i = 0; i < MAX_LIVE_PASSES_PER_USER; i++) await grantTo("t-anna");
  for (let i = 0; i < 2; i++) await grantTo("t-bob");
  const seventeenth = jtis[MAX_LISTED_BY_USERS];
  const putsBefore = w.puts.length;
  const refused = await w.call("POST", "/revoke", { jti: seventeenth });
  assert.deepEqual(refused, { status: 409, body: { error: USERS_FULL } });
  assert.equal(w.state.passes.get(seventeenth)?.revoked, false, "nothing stored");
  assert.equal(w.state.owner.revSeq, MAX_LISTED_BY_USERS);
  assert.equal(w.puts.length, putsBefore, "nothing published");
  assert.deepEqual(w.state.audit.at(-1)?.detail, { route: "/revoke", status: 409, reason: USERS_FULL });

  // The owner without a second factor revoking his own pass counts as a user too.
  w.state.rules.set(OWNER.id, { ...ANNA_RULE, sub: "owner" });
  const ownPass = await w.call("POST", "/pass", passBody(), "t-owner-aal1");
  assert.equal(ownPass.status, 200);
  assert.deepEqual(await w.call("POST", "/revoke", { jti: ownPass.body.jti }, "t-owner-aal1"), {
    status: 409,
    body: { error: USERS_FULL },
  });

  // The owner (second factor) revokes the user's 17th and fills the list to 24.
  for (const jti of jtis.slice(MAX_LISTED_BY_USERS, MAX_REVOKED_IN_RECORD)) {
    const revoked = await w.call("POST", "/revoke", { jti }, "t-owner");
    assert.equal(revoked.status, 200, `owner revoke of ${jti}`);
  }
  assert.equal(w.state.owner.revSeq, MAX_REVOKED_IN_RECORD);
  const record = w.puts.at(-1)!.body.slice(72);
  assert.deepEqual(record, buildRecord(unb64(vectors.owner_key)!, ownerEntries(24, jtis.slice(0, 24).sort())));
  const full = await w.call("POST", "/revoke", { jti: jtis[24] }, "t-owner");
  assert.equal(full.status, 409);
  assert.equal(full.body.error, "25 unexpired revoked passes do not fit one owner record (at most 24); nothing was stored");
  assert.equal(w.state.passes.get(jtis[24])?.revoked, false);
  assert.deepEqual(
    w.state.audit.filter((row) => row.action === "revoke").map((row) => row.detail.by_owner),
    [...Array(16).fill(false), ...Array(8).fill(true)],
  );
});

// ---- review finding 2: one writer of the owner record (design §3.8.2)

test("a verified owner record on the board newer than the stored state: 409, nothing stored or published", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const granted = await w.call("POST", "/pass", passBody());
  const macTimestamp = NOW_MS * 1000 + 5_000_000; // a Mac's local revoke, after the issuer's last state (0)
  w.board.records.set(ownerURL(1), await ownerPayload(macTimestamp, ["9".repeat(32)]));
  const text = `the board holds an owner record newer than the issuer's (timestamp ${macTimestamp}): import the state ` +
    "of the Mac that published it with device-access import";
  for (const token of ["t-anna", "t-owner"]) {
    const refused = await w.call("POST", "/revoke", { jti: granted.body.jti }, token);
    assert.deepEqual(refused, { status: 409, body: { error: text } }, token);
  }
  assert.equal(w.state.passes.get(granted.body.jti)?.revoked, false, "nothing stored");
  assert.deepEqual(w.state.owner, { revSeq: 0, timestampUs: 0 });
  assert.equal(w.puts.length, 0, "nothing published");
  assert.ok(!w.state.audit.some((row) => row.action === "revoke" || row.action === "publish"));

  // After the import of the Mac's state the same revoke goes above the Mac's record and lists its jti.
  const imported = await w.call("POST", "/import", {
    rev_seq: 5,
    timestamp_us: macTimestamp,
    revoked: { ["9".repeat(32)]: NOW_S + DAY_S },
    passes: {},
  }, "t-owner");
  assert.equal(imported.body.applied, true);
  const revoked = await w.call("POST", "/revoke", { jti: granted.body.jti });
  assert.equal(revoked.status, 200);
  assert.equal(revoked.body.timestamp_us, macTimestamp + 1);
  assert.deepEqual(w.puts[0].body.slice(72), buildRecord(unb64(vectors.owner_key)!, ownerEntries(6, ["9".repeat(32), granted.body.jti].sort())));
});

test("the board check takes only records the owner key signed, and the issuer's own last record is not newer", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const first = await w.call("POST", "/pass", passBody());
  const second = await w.call("POST", "/pass", passBody());
  // A newer record under the owner key's URL, signed by another key: not taken.
  const otherSeed = b64(new Uint8Array(32).fill(5));
  w.board.records.set(ownerURL(0), await ownerPayload(NOW_MS * 1000 + 9_000_000, [], otherSeed));
  const revoked = await w.call("POST", "/revoke", { jti: first.body.jti });
  assert.equal(revoked.status, 200);
  assert.match(w.logs.at(-1)!, /board=fail\(200\),none/);
  // gw-one still holds the forged record (the PUT got 409 there), gw-two serves the issuer's own: the next revoke goes on.
  assert.deepEqual(revoked.body.read_back, [
    { gateway: "https://gw-one.test", timestamp_us: null },
    { gateway: "https://gw-two.test", timestamp_us: NOW_MS * 1000 },
  ]);
  assert.equal((await w.call("POST", "/revoke", { jti: second.body.jti })).status, 200);
});

test("no gateway answers the board read: 502, nothing stored or published", async () => {
  const w = world({ gateway: () => new Response("unavailable", { status: 503 }) });
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const granted = await w.call("POST", "/pass", passBody());
  const refused = await w.call("POST", "/revoke", { jti: granted.body.jti });
  assert.equal(refused.status, 502);
  assert.match(refused.body.error, /^no gateway answered the read of the owner record .*nothing was stored or published/);
  assert.equal(w.state.passes.get(granted.body.jti)?.revoked, false);
  assert.equal(w.puts.length, 0);
});

// ---- review finding 6: read-back (design §3.8.3)

test("read-back: 200 when one gateway serves the new timestamp, 502 when none does; the state stays stored", async () => {
  // A gateway that answers 204 to a PUT but keeps serving what it had (dns.iroh.link did so, CONTRACT.md Board 3).
  const ignoring = new Set(["https://gw-one.test"]);
  const w = world({
    gateway: (call, board) => {
      const ignored = [...ignoring].some((gateway) => call.url.startsWith(gateway));
      return call.method === "PUT" && ignored ? new Response(null, { status: 204 }) : board(call);
    },
  });
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const first = await w.call("POST", "/pass", passBody());
  const one = await w.call("POST", "/revoke", { jti: first.body.jti });
  assert.equal(one.status, 200, "gw-two serves it");
  assert.deepEqual(one.body.read_back, [
    { gateway: "https://gw-one.test", timestamp_us: null },
    { gateway: "https://gw-two.test", timestamp_us: NOW_MS * 1000 },
  ]);

  ignoring.add("https://gw-two.test");
  const second = await w.call("POST", "/pass", passBody());
  const notRead = await w.call("POST", "/revoke", { jti: second.body.jti });
  assert.equal(notRead.status, 502);
  assert.match(notRead.body.error, new RegExp(`^published but not read back: no gateway serves timestamp ${NOW_MS * 1000 + 1} `));
  assert.match(notRead.body.error, new RegExp(`rev_seq 2 is stored: revoke ${second.body.jti} again to publish it$`));
  assert.deepEqual(notRead.body.results, [
    { gateway: "https://gw-one.test", status: 204, detail: "" },
    { gateway: "https://gw-two.test", status: 204, detail: "" },
  ]);
  assert.deepEqual(notRead.body.read_back, [
    { gateway: "https://gw-one.test", timestamp_us: null },
    { gateway: "https://gw-two.test", timestamp_us: NOW_MS * 1000 },
  ]);
  assert.equal(w.state.passes.get(second.body.jti)?.revoked, true, "the revocation is stored");
  assert.equal(w.state.owner.revSeq, 2);

  ignoring.clear();
  const again = await w.call("POST", "/revoke", { jti: second.body.jti });
  assert.equal(again.status, 200, "revoke again republishes");
  assert.equal(again.body.rev_seq, 3);
});

test("read-back with a newer foreign record: 409, the state stays stored and nothing more is published", async () => {
  // gw-two does not answer the board read before the write, so the Mac's newer record there shows only at read-back.
  let gwTwoReads = 0;
  const w = world({
    gateway: (call, board) => {
      if (call.method === "GET" && new URL(call.url).host === "gw-two.test" && gwTwoReads++ === 0) {
        throw new Error("timed out");
      }
      return board(call);
    },
  });
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const granted = await w.call("POST", "/pass", passBody());
  const macTimestamp = NOW_MS * 1000 + 60_000_000;
  w.board.records.set(ownerURL(1), await ownerPayload(macTimestamp, ["9".repeat(32)]));
  const refused = await w.call("POST", "/revoke", { jti: granted.body.jti });
  assert.equal(refused.status, 409);
  assert.equal(
    refused.body.error,
    `the board holds an owner record newer than the issuer's (timestamp ${macTimestamp}): import the state of the Mac ` +
      "that published it with device-access import",
  );
  assert.deepEqual(refused.body.results, [
    { gateway: "https://gw-one.test", status: 204, detail: "" },
    { gateway: "https://gw-two.test", status: 409, detail: "a newer record is held" },
  ]);
  assert.deepEqual(refused.body.read_back, [
    { gateway: "https://gw-one.test", timestamp_us: NOW_MS * 1000 },
    { gateway: "https://gw-two.test", timestamp_us: macTimestamp },
  ]);
  assert.equal(w.state.passes.get(granted.body.jti)?.revoked, true, "the revocation stays stored");
  assert.deepEqual(w.state.owner, { revSeq: 1, timestampUs: NOW_MS * 1000 });
  assert.equal(w.puts.length, 2, "nothing published after the read-back");

  // The import the text names, then the same revoke goes above the Mac's record and lists both.
  await w.call("POST", "/import", {
    rev_seq: 5,
    timestamp_us: macTimestamp,
    revoked: { ["9".repeat(32)]: NOW_S + DAY_S },
    passes: {},
  }, "t-owner");
  const again = await w.call("POST", "/revoke", { jti: granted.body.jti });
  assert.equal(again.status, 200);
  assert.equal(again.body.timestamp_us, macTimestamp + 1);
  assert.deepEqual(
    w.puts.at(-1)!.body.slice(72),
    buildRecord(unb64(vectors.owner_key)!, ownerEntries(6, ["9".repeat(32), granted.body.jti].sort())),
  );
});

/**
 * Two revokes at once (design §3.7.4): the later one runs whole while the earlier one waits at its PUT or at its
 * read-back, so the earlier one's read-back serves the later record, which revoke_and_next built under the row lock
 * after the earlier state was stored.
 */
async function racedRevokes(pausedAt: "PUT" | "read-back") {
  let gets = 0;
  let later: Promise<{ status: number; body: any }> | undefined;
  const jtis: string[] = [];
  const w = world({
    gateway: async (call, board) => {
      const atPut = call.method === "PUT" && timestampOf(call.body!) === NOW_MS * 1000;
      const atReadBack = call.method === "GET" && [3, 4].includes(++gets); // the earlier revoke's reads 1-2 precede its PUT
      if (pausedAt === "PUT" ? atPut : atReadBack) {
        later ??= w.call("POST", "/revoke", { jti: jtis[1] });
        await later;
      }
      return board(call);
    },
  });
  w.state.rules.set(ANNA.id, ANNA_RULE);
  for (let i = 0; i < 2; i++) jtis.push((await w.call("POST", "/pass", passBody())).body.jti);
  const earlier = await w.call("POST", "/revoke", { jti: jtis[0] });
  return { w, jtis, earlier, later: await later! };
}

test("two concurrent revokes: both 200, the board serves the later record and it lists both", async () => {
  for (const pausedAt of ["PUT", "read-back"] as const) {
    const { w, jtis, earlier, later } = await racedRevokes(pausedAt);
    assert.equal(earlier.status, 200, `${pausedAt}: ${JSON.stringify(earlier.body)}`);
    assert.equal(later.status, 200, pausedAt);
    assert.equal(earlier.body.rev_seq, 1);
    assert.equal(later.body.rev_seq, 2);
    assert.deepEqual(earlier.body.read_back, [
      { gateway: "https://gw-one.test", timestamp_us: NOW_MS * 1000 + 1 },
      { gateway: "https://gw-two.test", timestamp_us: NOW_MS * 1000 + 1 },
    ], pausedAt);
    const refusedAsOlder = { status: 409, detail: "a newer record is held" };
    assert.deepEqual(
      earlier.body.results,
      pausedAt === "PUT"
        ? [{ gateway: "https://gw-one.test", ...refusedAsOlder }, { gateway: "https://gw-two.test", ...refusedAsOlder }]
        : [{ gateway: "https://gw-one.test", status: 204, detail: "" }, { gateway: "https://gw-two.test", status: 204, detail: "" }],
      pausedAt,
    );
    for (const i of [0, 1]) {
      assert.deepEqual(
        w.board.records.get(ownerURL(i))!.slice(72),
        buildRecord(unb64(vectors.owner_key)!, ownerEntries(2, [...jtis].sort())),
        `${pausedAt}: gateway ${i}`,
      );
    }
  }
});

// ---- the second factor: optional, and enforced once enrolled (design §3.8.4 as changed by §3.11)

test("the owner with a verified factor gets 403 at aal1 on every owner route; at aal2, or without any factor, each is allowed", async () => {
  async function ownerCalls(w: ReturnType<typeof world>, token: string) {
    w.state.rules.set(ANNA.id, ANNA_RULE);
    const annaPass = await w.call("POST", "/pass", passBody());
    const pending = await w.call("POST", "/pass", passBody({ days: 5 }));
    return [
      ["GET /requests", await w.call("GET", "/requests", undefined, token)],
      ["POST /approve", await w.call("POST", "/approve", { request_id: pending.body.request_id }, token)],
      ["POST /sign-invite", await w.call("POST", "/sign-invite", inviteBody(), token)],
      ["POST /devices", await w.call("POST", "/devices", { name: "nas", key: b64(new Uint8Array(32).fill(3)) }, token)],
      ["POST /import", await w.call("POST", "/import", { rev_seq: 1, timestamp_us: 1, revoked: {}, passes: {} }, token)],
      ["POST /pass with sub", await w.call("POST", "/pass", passBody({ sub: "cloud-agent" }), token)],
      ["POST /revoke of another's pass", await w.call("POST", "/revoke", { jti: annaPass.body.jti }, token)],
    ] as const;
  }

  const aal1 = world();
  for (const [route, answer] of await ownerCalls(aal1, "t-owner-aal1")) {
    assert.deepEqual(answer, { status: 403, body: { error: SECOND_FACTOR } }, route);
  }
  assert.equal(aal1.state.passes.size, 1, "only anna's own pass");
  assert.equal(aal1.state.requests[0].status, "pending");
  assert.ok(!aal1.state.devices.has("nas"));
  assert.equal(aal1.state.owner.revSeq, 0);
  assert.equal(aal1.puts.length, 0);
  assert.ok(!aal1.state.audit.some((row) => ["approve", "sign_invite", "device", "import", "revoke"].includes(row.action)));
  assert.equal(aal1.state.audit.filter((row) => row.action === "refuse").length, 7);
  assert.match(aal1.logs.at(-1)!, new RegExp(`user=${OWNER.id} aal=aal1 -> 403`));

  const aal2 = world();
  for (const [route, answer] of await ownerCalls(aal2, "t-owner")) assert.equal(answer.status, 200, route);

  // No verified factor at all: the owner's aal1 session is enough, and the owner counts as the owner (24 in the record).
  const noFactor = world();
  for (const [route, answer] of await ownerCalls(noFactor, "t-owner-nofactor")) assert.equal(answer.status, 200, route);
  assert.deepEqual(
    noFactor.state.audit.filter((row) => row.action === "revoke").map((row) => row.detail.by_owner),
    [true],
  );
});

test("a member who may add devices and has a verified factor is refused at aal1, as the owner is", async () => {
  const w = world();
  w.state.rules.set(CAROL.id, { ...ANNA_RULE, sub: "carol", mayAddDevices: true });
  const devices = { name: "nas", key: b64(new Uint8Array(32).fill(3)) };
  assert.deepEqual(await w.call("POST", "/devices", devices, "t-carol-factor-aal1"), {
    status: 403,
    body: { error: SECOND_FACTOR },
  });
  assert.equal((await w.call("POST", "/devices", devices, "t-carol")).status, 200, "no factor: aal1 is enough");
});

test("a user's own routes work at aal1, for a user and for the owner; a token without aal is aal1", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  w.state.rules.set(OWNER.id, { ...ANNA_RULE, sub: "owner" });
  for (const token of ["t-anna", "t-owner-aal1"]) {
    assert.equal((await w.call("GET", "/owner-key", undefined, token)).status, 200, token);
    const granted = await w.call("POST", "/pass", passBody(), token);
    assert.equal(granted.status, 200, token);
    assert.equal((await w.call("POST", "/revoke", { jti: granted.body.jti }, token)).status, 200, token);
  }
  const noAal = `${b64(utf8("{}"))}.${b64(utf8(JSON.stringify({ sub: OWNER.id })))}.c2ln`;
  w.accepted.set(noAal, OWNER); // the owner has a verified factor: a token without aal is not aal2
  assert.deepEqual(await w.call("GET", "/requests", undefined, noAal), { status: 403, body: { error: SECOND_FACTOR } });
});

test("a token Auth takes must be a JWT of the same user", async () => {
  const w = world();
  w.accepted.set("opaque-token", ANNA);
  w.accepted.set(SESSIONS["t-bob"].token + "x", ANNA); // a JWT whose sub is bob's, which Auth answered as anna
  for (const token of ["opaque-token", SESSIONS["t-bob"].token + "x"]) {
    const answer = await w.call("GET", "/owner-key", undefined, token);
    assert.deepEqual(answer, {
      status: 401,
      body: { error: "the access token Auth took is not a JWT of that user: log in again" },
    });
  }
});

// ---- review findings 4 and 7: the Mac's ledger and import bounds (design §3.8.5)

test("import refuses a jti or exp out of bounds with 400 and stores nothing", async () => {
  const w = world();
  const jti = "a".repeat(32);
  const cases: Array<[Record<string, unknown>, RegExp]> = [
    [{ revoked: { ["A".repeat(32)]: NOW_S }, passes: {} }, /revoked: "A{32}" is not a pass id/],
    [{ revoked: {}, passes: { short: NOW_S } }, /passes: "short" is not a pass id/],
    [{ revoked: { [jti]: 0 }, passes: {} }, /revoked a{32}: the exp 0 is not a time in seconds within 31 days/],
    [{ revoked: {}, passes: { [jti]: NOW_MS } }, /passes a{32}: the exp \d+ is not a time/],
    [{ revoked: {}, passes: { [jti]: NOW_S + 31 * DAY_S + 1 } }, /is not a time in seconds within 31 days/],
    [{ revoked: { [jti]: 1.5 }, passes: {} }, /the exp 1.5 is not/],
    [{ revoked: { [jti]: "1" }, passes: {} }, /the exp "1" is not/],
    [{ revoked: [], passes: {} }, /revoked is not an object/],
    [{ revoked: {}, passes: null }, /passes is not an object/],
    [{ revoked: {} }, /missing field "passes"/],
  ];
  for (const [fields, error] of cases) {
    const answer = await w.call("POST", "/import", { rev_seq: 1, timestamp_us: 1, ...fields }, "t-owner");
    assert.equal(answer.status, 400, JSON.stringify(fields));
    assert.match(answer.body.error, error);
  }
  const edge = await w.call("POST", "/import", {
    rev_seq: 1,
    timestamp_us: 1,
    revoked: { [jti]: 1 },
    passes: { [jti]: NOW_S + 31 * DAY_S },
  }, "t-owner");
  assert.equal(edge.status, 200, "1 and now + 31 days are in bounds");
});

test("import: more than 24 listed revocations after it is a 409 and nothing is stored; expired ones do not count", async () => {
  const w = world();
  const jtis = (from: number, n: number) => Array.from({ length: n }, (_, i) => (from + i).toString(16).padStart(32, "0"));
  const unexpired = (ids: string[]) => Object.fromEntries(ids.map((id) => [id, NOW_S + DAY_S]));
  const expired = Object.fromEntries(jtis(500, 40).map((id) => [id, NOW_S - DAY_S - 1]));
  const first = await w.call("POST", "/import", {
    rev_seq: 3,
    timestamp_us: 30,
    revoked: { ...unexpired(jtis(1, 20)), ...expired },
    passes: {},
  }, "t-owner");
  assert.equal(first.status, 200);
  assert.equal(first.body.revoked_stored, 60);
  const over = await w.call("POST", "/import", {
    rev_seq: 9,
    timestamp_us: 90,
    revoked: unexpired(jtis(100, 5)),
    passes: unexpired(jtis(200, 3)),
  }, "t-owner");
  assert.deepEqual(over, {
    status: 409,
    body: { error: "after the import 25 unexpired revoked passes would be listed, over the 24 one owner record holds; nothing was stored" },
  });
  assert.deepEqual(w.state.owner, { revSeq: 3, timestampUs: 30 });
  assert.equal(w.state.imported.size, 60);
  assert.equal(w.state.importedPasses.size, 0);
  const fits = await w.call("POST", "/import", { rev_seq: 9, timestamp_us: 90, revoked: unexpired(jtis(100, 4)), passes: {} }, "t-owner");
  assert.equal(fits.status, 200, "20 + 4 = 24 fits");
});

test("an imported pass: only the owner with a second factor revokes it, and it is listed from then on", async () => {
  const w = world();
  const macPass = "c".repeat(32);
  const imported = await w.call("POST", "/import", {
    rev_seq: 2,
    timestamp_us: 20,
    revoked: {},
    passes: { [macPass]: NOW_S + 7 * DAY_S },
  }, "t-owner");
  assert.equal(imported.body.passes_stored, 1);
  const byUser = await w.call("POST", "/revoke", { jti: macPass }, "t-anna");
  const missing = await w.call("POST", "/revoke", { jti: "d".repeat(32) }, "t-anna");
  assert.equal(byUser.status, 404);
  assert.equal(byUser.body.error.replace(macPass, "<jti>"), missing.body.error.replace("d".repeat(32), "<jti>"));
  assert.deepEqual(await w.call("POST", "/revoke", { jti: macPass }, "t-owner-aal1"), {
    status: 403,
    body: { error: SECOND_FACTOR },
  });
  assert.equal(w.state.importedPasses.get(macPass)?.revoked, false);
  assert.equal(w.puts.length, 0);

  const byOwner = await w.call("POST", "/revoke", { jti: macPass }, "t-owner");
  assert.equal(byOwner.status, 200);
  assert.equal(byOwner.body.rev_seq, 3);
  assert.equal(w.state.importedPasses.get(macPass)?.revoked, true);
  assert.deepEqual(w.puts[0].body.slice(72), buildRecord(unb64(vectors.owner_key)!, ownerEntries(3, [macPass])));
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const annaPass = await w.call("POST", "/pass", passBody());
  await w.call("POST", "/revoke", { jti: annaPass.body.jti });
  assert.deepEqual(w.puts.at(-1)!.body.slice(72), buildRecord(unb64(vectors.owner_key)!, ownerEntries(4, [annaPass.body.jti, macPass].sort())));
});

test("the owner revoking a jti the issuer does not know: 404 naming import for a pass the Mac granted after it", async () => {
  const w = world();
  const unknown = "d".repeat(32);
  assert.deepEqual(await w.call("POST", "/revoke", { jti: unknown }, "t-owner"), {
    status: 404,
    body: {
      error: `${unknown} is not a pass this issuer granted or imported; a pass granted on the Mac after device-access ` +
        "import is unknown to the issuer until device-access import runs again",
    },
  });
  assert.equal(w.puts.length, 0);
  assert.equal(w.gets.length, 0, "the board is not read");
});

// ---- POST /sign-invite

function inviteBody(overrides: Record<string, unknown> = {}) {
  return {
    invite: {
      ...vectors.invite,
      exp: Math.floor(NOW_MS / 1000) + DAY_S,
      ...overrides,
    },
  };
}

test("sign-invite signs the CLI's invite as wire.Sign does, after its checks", async () => {
  const w = world();
  // The vector's exp is about 1.1 days after the test clock: the endpoint gives Go's blob byte for byte.
  const signed = await w.call("POST", "/sign-invite", { invite: vectors.invite }, "t-owner");
  assert.deepEqual(signed, { status: 200, body: { blob: vectors.invite_blob } });
  const ok = await w.call("POST", "/sign-invite", inviteBody(), "t-owner");
  assert.equal(ok.status, 200);
  const payload = await openPass(ok.body.blob);
  assert.deepEqual(Object.keys(payload), ["v", "typ", "name", "owner_key", "invite_seed", "gateways", "relays", "kinds", "exp"]);
  assert.deepEqual(payload, inviteBody().invite);
  const row = w.state.audit.at(-1);
  assert.equal(row?.action, "sign_invite");
  assert.ok(!JSON.stringify(row).includes(vectors.invite.invite_seed), "the invite seed is not audited");
});

test("sign-invite refuses a wrong owner_key, typ, v, exp, field or caller", async () => {
  const w = world();
  const cases: Array<[Record<string, unknown>, RegExp]> = [
    [inviteBody({ owner_key: b64(new Uint8Array(32)) }), /owner_key is not the issuer's/],
    [inviteBody({ typ: "token" }), /not an invite of contract v3/],
    [inviteBody({ v: 2 }), /not an invite of contract v3/],
    [inviteBody({ exp: Math.floor(NOW_MS / 1000) + 8 * DAY_S }), /within the next 7 days/],
    [inviteBody({ exp: Math.floor(NOW_MS / 1000) - 1 }), /within the next 7 days/],
    [inviteBody({ name: "bad name" }), /name/],
    [inviteBody({ invite_seed: "x" }), /invite_seed/],
    [inviteBody({ relays: ["https://not-a-relay"] }), /relays/],
    [inviteBody({ kinds: ["root"] }), /unknown kind/],
    [inviteBody({ extra: true }), /unknown field "invite.extra"/],
  ];
  for (const [body, error] of cases) {
    const answer = await w.call("POST", "/sign-invite", body, "t-owner");
    assert.equal(answer.status, 400, JSON.stringify(body));
    assert.match(answer.body.error, error);
  }
  assert.equal((await w.call("POST", "/sign-invite", inviteBody(), "t-anna")).status, 403);
});

// ---- the other routes, configuration and authentication

test("owner-key answers the issuer's public key to any user", async () => {
  const w = world();
  assert.deepEqual(await w.call("GET", "/owner-key", undefined, "t-bob"), {
    status: 200,
    body: { owner_key: vectors.owner_key },
  });
});

test("devices: the owner registers a device, and the next pass names its key", async () => {
  const w = world();
  const key = b64(new Uint8Array(32).fill(3));
  assert.equal((await w.call("POST", "/devices", { name: "nas", key }, "t-anna")).status, 403);
  assert.equal((await w.call("POST", "/devices", { name: "nas", key: "short" }, "t-owner")).status, 400);
  assert.deepEqual(await w.call("POST", "/devices", { name: "nas", key }, "t-owner"), { status: 200, body: { ok: true } });
  const granted = await w.call("POST", "/pass", passBody({ devices: ["nas"], sub: "ops" }), "t-owner");
  assert.deepEqual((await openPass(granted.body.pass)).hosts, [{ name: "nas", key }]);
});

test("a missing secret is a 500 that names it, on every route", async () => {
  for (const name of ["OWNER_SEED", "ISSUER_ADMINS", "PKARR_GATEWAYS", "SUPABASE_URL", "SUPABASE_SECRET_KEYS"]) {
    const w = world({ env: { ...ENV, [name]: undefined } });
    const answer = await w.call("GET", "/owner-key");
    assert.deepEqual(answer, { status: 500, body: { error: `issuer misconfigured: ${name} is not set` } });
    assert.match(w.logs[0], new RegExp(`-> 500 .*misconfigured: ${name} is not set`));
  }
});

test("no token or a token Auth does not take is a 401; an unknown route a 404; a wrong method a 405", async () => {
  const w = world();
  const none = await w.call("POST", "/pass", passBody(), null);
  assert.equal(none.status, 401);
  assert.match(none.body.error, /log in/);
  assert.equal((await w.call("POST", "/pass", passBody(), "t-stolen")).status, 401);
  assert.equal((await w.call("GET", "/nothing")).status, 404);
  assert.equal((await w.call("GET", "/pass")).status, 405);
  assert.equal(w.state.audit.length, 0, "nothing is audited for a caller nobody knows");
});

// ---- the member flow (design §3.11): members, every device, members who add devices, GET /me

function memberBody(email: string, overrides: Record<string, unknown> = {}) {
  return { email, devices: ["*"], kinds: ["info", "exec"], max_days: 7, may_add_devices: true, ...overrides };
}

test("member-add creates the user and the rule; only the owner may; a second add updates and keeps the sub", async () => {
  const w = world();
  const body = memberBody("Dora.Lee+team@example.test");
  assert.equal((await w.call("POST", "/member-add", body, "t-anna")).status, 403);
  assert.deepEqual(await w.call("POST", "/member-add", body, "t-owner-aal1"), { status: 403, body: { error: SECOND_FACTOR } });
  assert.deepEqual(w.created, [], "a refused call creates no user");

  const added = await w.call("POST", "/member-add", body, "t-owner");
  assert.equal(added.status, 200);
  const userId = added.body.user_id;
  assert.deepEqual(added.body, {
    email: "dora.lee+team@example.test",
    user_id: userId,
    user_created: true,
    rule: "added",
    sub: "dora-lee-team",
    devices: ["*"],
    kinds: ["info", "exec"],
    max_days: 7,
    may_add_devices: true,
  });
  assert.deepEqual(w.created, ["dora.lee+team@example.test"]);
  assert.deepEqual(w.state.rules.get(userId), {
    sub: "dora-lee-team",
    devices: ["*"],
    kinds: ["info", "exec"],
    maxDays: 7,
    mayAddDevices: true,
  });
  assert.deepEqual(w.state.audit.at(-1), {
    userId: OWNER.id,
    action: "member_add",
    detail: { user_id: userId, outcome: "added", sub: "dora-lee-team" },
  });

  const updated = await w.call("POST", "/member-add", { ...body, devices: ["jetson"], may_add_devices: false }, "t-owner");
  assert.equal(updated.body.rule, "updated");
  assert.equal(updated.body.user_created, false);
  assert.equal(updated.body.sub, "dora-lee-team", "the sub stays: the name devices see and renewals use");
  assert.deepEqual(w.created, ["dora.lee+team@example.test"], "an existing user is not created again");

  // An existing user (anna, no rule yet) gets a rule; the subs stay unique.
  w.state.rules.set(BOB.id, { ...ANNA_RULE, sub: "anna" });
  const anna = await w.call("POST", "/member-add", memberBody("anna@example.test"), "t-owner");
  assert.deepEqual([anna.body.user_id, anna.body.user_created, anna.body.sub], [ANNA.id, false, "anna-2"]);

  const unknown = await w.call("POST", "/member-add", memberBody("eve@example.test", { devices: ["jetson", "nas"] }), "t-owner");
  assert.equal(unknown.status, 404);
  assert.match(unknown.body.error, /unknown device nas/);
  for (const bad of [
    memberBody("not-an-email"),
    memberBody("eve@example.test", { devices: ["*", "jetson"] }),
    memberBody("eve@example.test", { devices: [] }),
    memberBody("eve@example.test", { max_days: 31 }),
    memberBody("eve@example.test", { kinds: ["root"] }),
    memberBody("eve@example.test", { may_add_devices: "yes" }),
    { email: "eve@example.test" },
  ]) {
    assert.equal((await w.call("POST", "/member-add", bad, "t-owner")).status, 400, JSON.stringify(bad));
  }
  assert.ok(!w.created.includes("eve@example.test"), "bad input creates no user");
});

test("members lists the rules; member-remove deletes the rule and revokes the member's live passes in one record", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  w.state.rules.set(BOB.id, { ...ANNA_RULE, sub: "bob" });
  const annas = [(await w.call("POST", "/pass", passBody())).body.jti, (await w.call("POST", "/pass", passBody())).body.jti];
  const bobs = (await w.call("POST", "/pass", passBody(), "t-bob")).body.jti;

  assert.equal((await w.call("GET", "/members", undefined, "t-anna")).status, 403);
  assert.deepEqual((await w.call("GET", "/members", undefined, "t-owner")).body, {
    members: [
      { email: ANNA.email, sub: "anna", devices: ["jetson"], kinds: ["info", "exec"], max_days: 3, may_add_devices: false },
      { email: BOB.email, sub: "bob", devices: ["jetson"], kinds: ["info", "exec"], max_days: 3, may_add_devices: false },
    ],
  });

  assert.equal((await w.call("POST", "/member-remove", { email: ANNA.email }, "t-anna")).status, 403);
  assert.equal(w.puts.length, 0);
  const removed = await w.call("POST", "/member-remove", { email: "ANNA@example.test" }, "t-owner");
  assert.equal(removed.status, 200, JSON.stringify(removed.body));
  assert.equal(removed.body.rule_deleted, true);
  assert.deepEqual(removed.body.revoked, [...annas].sort());
  assert.equal(removed.body.rev_seq, 1);
  assert.deepEqual(w.puts[0].body.slice(72), buildRecord(unb64(vectors.owner_key)!, ownerEntries(1, [...annas].sort())));
  for (const jti of annas) assert.equal(w.state.passes.get(jti)?.revoked, true);
  assert.equal(w.state.passes.get(bobs)?.revoked, false, "another member's pass stays");
  assert.ok(!w.state.rules.has(ANNA.id));
  assert.equal((await w.call("POST", "/pass", passBody())).status, 202, "no rule: a request waits for approval");
  assert.ok(w.state.audit.some((row) => row.action === "publish" && row.userId === OWNER.id));

  // No live pass: the rule goes, the owner record does not change.
  const puts = w.puts.length;
  w.state.passes.get(bobs)!.revoked = true;
  assert.deepEqual(await w.call("POST", "/member-remove", { email: BOB.email }, "t-owner"), {
    status: 200,
    body: { email: BOB.email, rule_deleted: true, revoked: [] },
  });
  assert.equal(w.puts.length, puts);
  assert.equal((await w.call("POST", "/member-remove", { email: "nobody@example.test" }, "t-owner")).status, 404);
});

test("a member who may add devices signs an invite and registers a new device; without the flag, or a stranger, may not", async () => {
  const w = world();
  w.state.rules.set(CAROL.id, { ...ANNA_RULE, sub: "carol", devices: ["*"], mayAddDevices: true });
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const key = b64(new Uint8Array(32).fill(3));
  const invite = inviteBody({ name: "pi-7" });
  for (const token of ["t-anna", "t-bob"]) {
    assert.equal((await w.call("POST", "/sign-invite", invite, token)).status, 403, token);
    const refused = await w.call("POST", "/devices", { name: "pi-7", key }, token);
    assert.deepEqual(refused, {
      status: 403,
      body: { error: "/devices is for the owner and for the members who may add devices" },
    }, token);
  }
  assert.ok(!w.state.devices.has("pi-7"));

  assert.equal((await w.call("POST", "/sign-invite", invite, "t-carol")).status, 200);
  assert.deepEqual(await w.call("POST", "/devices", { name: "pi-7", key }, "t-carol"), { status: 200, body: { ok: true } });
  assert.equal(w.state.devices.get("pi-7"), key);
  assert.deepEqual(
    w.state.audit.filter((row) => ["sign_invite", "device"].includes(row.action)).map((row) => [row.action, row.userId, row.detail.by_owner]),
    [["sign_invite", CAROL.id, false], ["device", CAROL.id, false]],
  );
  // The same device again is fine (an enroll after a failed add); another key under a name the issuer holds is not,
  // nor an invite for that name: only the owner re-pins a device.
  assert.equal((await w.call("POST", "/devices", { name: "pi-7", key }, "t-carol")).status, 200);
  const repin = await w.call("POST", "/devices", { name: "jetson", key }, "t-carol");
  assert.equal(repin.status, 409);
  assert.match(repin.body.error, /jetson is registered with another node key: only the owner re-pins a device/);
  assert.equal(w.state.devices.get("jetson"), JETSON_KEY);
  assert.equal((await w.call("POST", "/sign-invite", inviteBody({ name: "jetson" }), "t-carol")).status, 409);
  assert.equal((await w.call("POST", "/devices", { name: "jetson", key }, "t-owner")).status, 200, "the owner re-pins");

  // The pass by rule (every device) names the device carol added.
  const granted = await w.call("POST", "/pass", passBody({ devices: ["*"] }), "t-carol");
  assert.deepEqual((await openPass(granted.body.pass)).hosts.map((host: { name: string }) => host.name), ["jetson", "pi-2", "pi-7"]);
});

test("device-remove: the owner removes any device, a member who may add devices only one he added", async () => {
  const w = world();
  w.state.rules.set(CAROL.id, { ...ANNA_RULE, sub: "carol", devices: ["*"], mayAddDevices: true });
  w.state.rules.set(ANNA.id, { ...ANNA_RULE, devices: ["*"] });
  const key = b64(new Uint8Array(32).fill(3));
  await w.call("POST", "/devices", { name: "pi-7", key }, "t-carol");

  assert.equal((await w.call("POST", "/device-remove", { name: "pi-7" }, "t-anna")).status, 403);
  const notCarols = await w.call("POST", "/device-remove", { name: "jetson" }, "t-carol");
  assert.deepEqual(notCarols, { status: 403, body: { error: "jetson was not added by you: only the owner removes it" } });
  assert.deepEqual(await w.call("POST", "/device-remove", { name: "pi-7" }, "t-carol"), { status: 200, body: { removed: "pi-7" } });
  assert.deepEqual(await w.call("POST", "/device-remove", { name: "jetson" }, "t-owner"), { status: 200, body: { removed: "jetson" } });
  assert.equal((await w.call("POST", "/device-remove", { name: "jetson" }, "t-owner")).status, 404);
  assert.deepEqual([...w.state.devices.keys()], ["pi-2"]);
  assert.deepEqual(
    w.state.audit.filter((row) => row.action === "device_remove").map((row) => [row.userId, row.detail]),
    [[CAROL.id, { name: "pi-7", by_owner: false }], [OWNER.id, { name: "jetson", by_owner: true }]],
  );
  // A new pass no longer names it; a request naming it is a 404.
  assert.equal((await w.call("POST", "/pass", passBody({ devices: ["jetson"] }))).status, 404);
  const all = await w.call("POST", "/pass", passBody({ devices: ["*"] }));
  assert.deepEqual((await openPass(all.body.pass)).hosts, [{ name: "pi-2", key: PI_KEY }]);
});

test("a rule of every device (*) covers a device registered after the rule was written", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, { ...ANNA_RULE, devices: ["*"] });
  assert.equal((await w.call("POST", "/pass", passBody({ devices: ["nas"] }))).status, 404, "not registered yet");
  const key = b64(new Uint8Array(32).fill(3));
  assert.equal((await w.call("POST", "/devices", { name: "nas", key }, "t-owner")).status, 200);
  const granted = await w.call("POST", "/pass", passBody({ devices: ["nas", "jetson"] }));
  assert.equal(granted.status, 200);
  assert.equal(granted.body.via, "rule");
  assert.deepEqual((await openPass(granted.body.pass)).hosts, [{ name: "nas", key }, { name: "jetson", key: JETSON_KEY }]);
});

test("a request for * gets exactly the registered devices, by name; none registered is 404, over 64 a 400", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, { ...ANNA_RULE, devices: ["*"] });
  w.state.devices.set("aaa", b64(new Uint8Array(32).fill(4)));
  const granted = await w.call("POST", "/pass", passBody({ devices: ["*"] }));
  assert.equal(granted.status, 200);
  assert.deepEqual((await openPass(granted.body.pass)).hosts, [
    { name: "aaa", key: b64(new Uint8Array(32).fill(4)) },
    { name: "jetson", key: JETSON_KEY },
    { name: "pi-2", key: PI_KEY },
  ]);
  // With a rule of named devices, * names every registered device too, so it is outside the rule and waits.
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const pending = await w.call("POST", "/pass", passBody({ devices: ["*"] }));
  assert.equal(pending.status, 202);
  assert.deepEqual(w.state.requests.at(-1)?.devices, ["aaa", "jetson", "pi-2"], "the stored request names the devices");

  assert.equal((await w.call("POST", "/pass", passBody({ devices: ["*", "jetson"] }))).status, 400);
  for (let i = 0; i < 62; i++) w.state.devices.set(`d${i}`, b64(new Uint8Array(32).fill(5)));
  const over = await w.call("POST", "/pass", passBody({ devices: ["*"] }));
  assert.deepEqual(over, {
    status: 400,
    body: { error: "65 devices are registered, more than the 64 one pass names: name the devices you need" },
  });
  w.state.devices.clear();
  const none = await w.call("POST", "/pass", passBody({ devices: ["*"] }));
  assert.equal(none.status, 404);
  assert.match(none.body.error, /no device is registered yet/);
});

test("GET /me answers the caller's rule, whether he is the owner, and the registered devices his rule covers", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  w.state.rules.set(CAROL.id, { ...ANNA_RULE, sub: "carol", devices: ["*"], maxDays: 7, mayAddDevices: true });
  const jetson = { name: "jetson", node_key: JETSON_KEY };
  const pi = { name: "pi-2", node_key: PI_KEY };
  assert.deepEqual(await w.call("GET", "/me", undefined, "t-anna"), {
    status: 200,
    body: {
      email: ANNA.email,
      admin: false,
      rule: { sub: "anna", devices: ["jetson"], kinds: ["info", "exec"], max_days: 3, may_add_devices: false },
      registered: [jetson],
    },
  });
  const carol = await w.call("GET", "/me", undefined, "t-carol");
  assert.deepEqual(carol.body.rule.devices, ["*"]);
  assert.deepEqual(carol.body.registered, [jetson, pi]);
  assert.deepEqual((await w.call("GET", "/me", undefined, "t-bob")).body, { email: BOB.email, admin: false, rule: null, registered: [] });
  assert.deepEqual((await w.call("GET", "/me", undefined, "t-owner-aal1")).body, {
    email: OWNER.email,
    admin: true,
    rule: null,
    registered: [jetson, pi],
  });
});

// ---- the real deps' wire: what they send to Auth and PostgREST

test("the real deps call Auth with the caller's token and PostgREST with the secret key as apikey only", async () => {
  const sent: Array<{ url: string; init: RequestInit }> = [];
  const fakeFetch = async (url: string, init: RequestInit) => {
    sent.push({ url, init });
    if (url.endsWith("/auth/v1/user")) return Response.json({ id: ANNA.id, email: ANNA.email });
    return Response.json({ outcome: "granted" });
  };
  const user = await supabaseAuth(ENV, fakeFetch).user("access-token");
  assert.deepEqual(user, { id: ANNA.id, email: ANNA.email, verifiedFactor: false });
  assert.equal(sent[0].url, "https://ref.supabase.test/auth/v1/user");
  assert.deepEqual(sent[0].init.headers, { apikey: "sb_secret_test", Authorization: "Bearer access-token" });

  const outcome = await postgrestDb(ENV, fakeFetch).grant({
    userId: ANNA.id,
    requestId: null,
    jti: "a".repeat(32),
    sub: "anna",
    senderKey: SENDER_KEY,
    hosts: [{ name: "jetson", key: JETSON_KEY }],
    kinds: ["info"],
    exp: 1,
    via: "rule",
  });
  assert.equal(outcome, "granted");
  assert.equal(sent[1].url, "https://ref.supabase.test/rest/v1/rpc/issuer_grant");
  assert.equal(sent[1].init.method, "POST");
  assert.deepEqual(sent[1].init.headers, {
    apikey: "sb_secret_test",
    "Content-Type": "application/json",
    Accept: "application/json",
  });
  assert.deepEqual(Object.keys(JSON.parse(sent[1].init.body as string)), [
    "p_user_id", "p_request_id", "p_jti", "p_sub", "p_sender_key", "p_hosts", "p_kinds", "p_exp", "p_via",
  ]);

  // revoke_and_next, issuer_import and owner_record as the review fixes migration has them.
  const answers: Record<string, unknown> = {
    "rpc/revoke_and_next": { outcome: "too_many", count: 17, limit: 16, limit_of: "users" },
    "rpc/issuer_import": {
      outcome: "imported",
      applied: true,
      rev_seq: 4,
      timestamp_us: 40,
      revoked_stored: 1,
      passes_stored: 2,
    },
    "owner_record?select=rev_seq,timestamp_us&id=eq.1": [{ rev_seq: 4, timestamp_us: 40 }],
  };
  const calls: Array<{ path: string; body: unknown }> = [];
  const db = postgrestDb(ENV, async (url, init) => {
    const path = url.replace("https://ref.supabase.test/rest/v1/", "");
    calls.push({ path, body: init.body === undefined ? undefined : JSON.parse(init.body as string) });
    return Response.json(answers[path]);
  });
  assert.deepEqual(await db.revokeAndNext("a".repeat(32), ANNA.id, false), {
    outcome: "too_many",
    count: 17,
    limit: 16,
    limitOf: "users",
  });
  assert.deepEqual(calls[0], { path: "rpc/revoke_and_next", body: { p_jti: "a".repeat(32), p_by: ANNA.id, p_by_owner: false } });
  assert.deepEqual(await db.importOwnerRecord(OWNER.id, 4, 40, { ["b".repeat(32)]: 9 }, { ["c".repeat(32)]: 8 }), {
    outcome: "imported",
    applied: true,
    revSeq: 4,
    timestampUs: 40,
    revokedStored: 1,
    passesStored: 2,
  });
  assert.deepEqual(calls[1].body, {
    p_by: OWNER.id,
    p_rev_seq: 4,
    p_timestamp_us: 40,
    p_revoked: { ["b".repeat(32)]: 9 },
    p_passes: { ["c".repeat(32)]: 8 },
  });
  assert.deepEqual(await db.ownerRecord(), { revSeq: 4, timestampUs: 40 });
  answers["rpc/revoke_and_next"] = { outcome: "too_many", count: 25, limit: 24 };
  await assert.rejects(db.revokeAndNext("a".repeat(32), OWNER.id, true), /too_many with limit_of undefined/);
  answers["rpc/issuer_import"] = { applied: true };
  await assert.rejects(db.importOwnerRecord(OWNER.id, 1, 1, {}, {}), /issuer_import answered the outcome undefined/);

  const rejected = await supabaseAuth(ENV, async () => new Response('{"msg":"bad_jwt"}', { status: 403 })).user("x");
  assert.equal(rejected, null);
  await assert.rejects(postgrestDb(ENV, async () => new Response("boom", { status: 500 })).rule(ANNA.id), /answered 500/);
});

test("the real deps read the user's factors, create a user through Auth's admin API, and call the member flow's SQL", async () => {
  // GET /auth/v1/user answers the factors (supabase/auth internal/models/user.go Factors, omitempty): only a verified one
  // counts.
  const factors = (list: unknown) => async () => Response.json({ id: ANNA.id, email: ANNA.email, factors: list });
  const auth = (list: unknown) => supabaseAuth(ENV, factors(list)).user("t");
  assert.equal((await auth([{ id: "f1", status: "unverified", factor_type: "totp" }]))?.verifiedFactor, false);
  assert.equal((await auth([{ id: "f1", status: "verified", factor_type: "totp" }]))?.verifiedFactor, true);
  await assert.rejects(auth("not a list"), /factors is not a list/);

  const sent: Array<{ url: string; init: RequestInit }> = [];
  const created = await supabaseAuth(ENV, async (url, init) => {
    sent.push({ url, init });
    return Response.json({ id: CAROL.id, email: CAROL.email });
  }).createUser("carol@example.test");
  assert.equal(created, CAROL.id);
  assert.equal(sent[0].url, "https://ref.supabase.test/auth/v1/admin/users");
  assert.equal(sent[0].init.method, "POST");
  assert.deepEqual(sent[0].init.headers, { apikey: "sb_secret_test", "Content-Type": "application/json" });
  assert.deepEqual(JSON.parse(sent[0].init.body as string), { email: "carol@example.test", email_confirm: true });
  const exists = supabaseAuth(ENV, async () => Response.json({ code: 422, error_code: "email_exists" }, { status: 422 }));
  await assert.rejects(exists.createUser("carol@example.test"), /answered 422/);

  const calls: Array<{ path: string; body: unknown }> = [];
  const answers: Record<string, unknown> = {
    "rpc/issuer_user_id": null,
    "rpc/issuer_member_add": { outcome: "added", sub: "carol" },
    "rpc/issuer_member_remove": { outcome: "removed", rule_deleted: true },
    "rpc/issuer_add_device": { outcome: "taken" },
    "rpc/issuer_remove_device": { outcome: "not_yours" },
  };
  const db = postgrestDb(ENV, async (url, init) => {
    const path = url.replace("https://ref.supabase.test/rest/v1/", "");
    calls.push({ path, body: init.body === undefined ? undefined : JSON.parse(init.body as string) });
    const name = path.split("?")[0];
    return Response.json(Object.hasOwn(answers, name) ? answers[name] : []);
  });
  assert.equal(await db.userIdByEmail("carol@example.test"), null);
  const member = { by: OWNER.id, userId: CAROL.id, userCreated: true, subBase: "carol", devices: ["*"], kinds: ["info"], maxDays: 7, mayAddDevices: true };
  assert.deepEqual(await db.addMember(member), { outcome: "added", sub: "carol" });
  assert.deepEqual(await db.removeMember(OWNER.id, CAROL.id), { outcome: "removed", ruleDeleted: true });
  assert.equal(await db.addDevice(CAROL.id, "pi-7", JETSON_KEY), "taken");
  assert.equal(await db.removeDevice(CAROL.id, "jetson", false), "not_yours");
  answers.passes = [{ jti: "d".repeat(32), exp: NOW_S + 60 }];
  assert.deepEqual(await db.livePasses(CAROL.id, NOW_S), [{ jti: "d".repeat(32), exp: NOW_S + 60 }]);
  assert.deepEqual(calls.map((call) => [call.path, call.body]), [
    ["rpc/issuer_user_id", { p_email: "carol@example.test" }],
    ["rpc/issuer_member_add", {
      p_by: OWNER.id, p_user_id: CAROL.id, p_user_created: true, p_sub_base: "carol", p_devices: ["*"], p_kinds: ["info"],
      p_max_days: 7, p_may_add_devices: true,
    }],
    ["rpc/issuer_member_remove", { p_by: OWNER.id, p_user_id: CAROL.id }],
    ["rpc/issuer_add_device", { p_by: CAROL.id, p_name: "pi-7", p_key: JETSON_KEY }],
    ["rpc/issuer_remove_device", { p_by: CAROL.id, p_name: "jetson", p_by_owner: false }],
    [`passes?select=jti,exp&user_id=eq.${CAROL.id}&revoked_at=is.null&exp=gt.${NOW_S}&order=exp.asc,jti.asc`, undefined],
  ]);
});
