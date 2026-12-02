// The issuer's HTTP contract (design §3.3, with the changes of §3.8, §3.11 and §3.12) through handle(request, deps):
// Auth, the database and the gateways are fakes; the fake database keeps the semantics of the SQL functions in
// supabase/migrations/ (as *_issuer_rules_only.sql leaves them; supabase/tests/issuer_rules_test.sql checks the real
// ones on Postgres), the fake gateways those of a Pkarr relay.
// Run: node --test supabase/functions/issuer/*.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { handle } from "./handlers.ts";
import type { Db, DeviceOutcome, Deps, NewPass, Rule, User } from "./handlers.ts";
import { postgrestDb, supabaseAuth } from "./deps.ts";
import {
  b64,
  buildRecord,
  DAY_S,
  importSeed,
  keyURL,
  MAX_DEVICES,
  MAX_LISTED_BY_REVOKE,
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
const NO_RULE = "you have no rule in this group, so no pass: ask the owner to add you with device-access member add " +
  "<your email>";
/** handlers.ts revokeFullText: a revoke that adds a jti over the 16 listed. */
const revokeFull = (count: number) =>
  `the owner record has no room for this revoke: ${count} revoked passes would be listed, over the 16 a revoke may ` +
  "list (one record holds 24; the other 8 are kept for device-access member remove); a place frees a day after a " +
  "listed pass expires; nothing was stored";

const ENV = {
  SUPABASE_URL: "https://ref.supabase.test",
  SUPABASE_SECRET_KEYS: '{"default":"sb_secret_test"}',
  OWNER_SEED: vectors.owner_seed, // the contract's test vector (bytes 00..1f), not a real key
  ISSUER_ADMINS: OWNER.id,
  PKARR_GATEWAYS: GATEWAYS.join(","),
};

// ---- the fake database: the SQL functions' semantics, in memory

type PassRow = NewPass & { revoked: boolean; released: boolean; issuedAt: number };
type ImportedPassRow = { exp: number; revoked: boolean };

function fakeDb(clock: { nowMs: number }) {
  const state = {
    rules: new Map<string, Rule>(),
    devices: new Map<string, string>([["jetson", JETSON_KEY], ["pi-2", PI_KEY]]),
    addedBy: new Map<string, string>(), // devices.added_by: a member's device (issuer_add_device)
    retired: new Map<string, string | null>(), // retired_keys: node key -> who had added it
    passes: new Map<string, PassRow>(),
    imported: new Map<string, number>(), // imported_revocations: jti -> exp
    importedPasses: new Map<string, ImportedPassRow>(),
    owner: { revSeq: 0, timestampUs: 0 },
    audit: [] as Array<{ userId: string; action: string; detail: Record<string, unknown> }>,
  };
  // auth.users: id -> email; Auth's admin API adds to it (world's auth.createUser), a test may delete one.
  const emails = new Map([OWNER, ANNA, BOB, CAROL].map((user) => [user.id, user.email]));
  const nowS = () => Math.floor(clock.nowMs / 1000);
  const cutoff = () => nowS() - DAY_S;
  const isLive = (pass: PassRow) => !pass.revoked && pass.exp > nowS();
  /** The trigger devices_retire_key: a key that leaves the list is remembered. */
  function retire(name: string): void {
    state.retired.set(state.devices.get(name) as string, state.addedBy.get(name) ?? null);
  }
  /** issuer_listed: revoked and exp later than a day ago, from the three tables. */
  function listed(): Set<string> {
    const out = new Set<string>();
    for (const [id, pass] of state.passes) if (pass.revoked && pass.exp > cutoff()) out.add(id);
    for (const [id, pass] of state.importedPasses) if (pass.revoked && pass.exp > cutoff()) out.add(id);
    for (const [id, exp] of state.imported) if (exp > cutoff()) out.add(id);
    return out;
  }
  /** issuer_rule_covers for a stored pass: its devices (the rule's, or added by userId), kinds and whole days. */
  function covers(rule: Rule | undefined, userId: string | null, pass: PassRow): boolean {
    if (rule === undefined) return false;
    const names = pass.hosts.map((host) => host.name);
    const days = Math.round((pass.exp - pass.issuedAt) / DAY_S);
    return (rule.devices[0] === "*" || names.every((name) => rule.devices.includes(name) || state.addedBy.get(name) === userId)) &&
      pass.kinds.every((kind) => rule.kinds.includes(kind)) && days <= rule.maxDays;
  }
  /** issuer_member_ids: the Auth user, and every user a pass of that email (not via owner) names. */
  function memberIds(userId: string | null, email: string): Set<string> {
    const ids = new Set(userId === null ? [] : [userId]);
    for (const pass of state.passes.values()) if (pass.email === email && pass.via !== "owner") ids.add(pass.userId);
    return ids;
  }
  const memberPasses = (ids: Set<string>) =>
    [...state.passes].filter(([, pass]) => ids.has(pass.userId) && pass.via !== "owner");
  function nextState() {
    state.owner = { revSeq: state.owner.revSeq + 1, timestampUs: Math.max(clock.nowMs * 1000, state.owner.timestampUs + 1) };
  }
  const db: Db = {
    async rule(userId) {
      const rule = state.rules.get(userId);
      if (rule === undefined) return null;
      const added = [...state.addedBy].filter(([, adder]) => adder === userId).map(([name]) => name).sort();
      return { ...rule, added };
    },
    async devices(names) {
      return names.filter((name) => state.devices.has(name)).map((name) => ({
        name,
        nodeKey: state.devices.get(name) as string,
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
      const row: PassRow = {
        ...pass,
        email: pass.email?.toLowerCase() ?? null,
        revoked: false,
        released: false,
        issuedAt: nowS(),
      };
      if (pass.via === "rule") {
        const rule = state.rules.get(pass.userId);
        if (rule === undefined) return "no_rule";
        if (pass.sub.split("_")[0] !== rule.sub || !covers(rule, pass.userId, row)) return "outside_rule";
        const live = [...state.passes.values()].filter((other) => other.userId === pass.userId && other.via !== "owner")
          .filter((other) => isLive(other) && !other.released);
        if (live.length >= MAX_LIVE_PASSES_PER_USER) return "too_many_passes";
      }
      state.passes.set(pass.jti, row);
      state.audit.push({ userId: pass.userId, action: "grant", detail: { jti: pass.jti, via: pass.via } });
      return "granted";
    },
    async revokeAndNext(jti, by, byOwner) {
      if (!state.passes.has(jti) && !state.importedPasses.has(jti) && !state.imported.has(jti)) {
        return { outcome: "unknown" };
      }
      if (!byOwner && state.passes.get(jti)?.userId !== by) return { outcome: "not_yours" };
      const jtis = listed();
      const exp = state.passes.get(jti)?.exp ?? state.importedPasses.get(jti)?.exp ?? 0;
      const adds = !jtis.has(jti) && exp > cutoff();
      if (adds) jtis.add(jti);
      if (adds && jtis.size > MAX_LISTED_BY_REVOKE) {
        return { outcome: "too_many", count: jtis.size, limit: MAX_LISTED_BY_REVOKE };
      }
      for (const row of [state.passes.get(jti), state.importedPasses.get(jti)]) if (row !== undefined) row.revoked = true;
      nextState();
      state.audit.push({ userId: by, action: "revoke", detail: { jti, by_owner: byOwner } });
      return { outcome: "revoked", ...state.owner, jtis: [...jtis].sort() };
    },
    async release(jti, by) {
      const pass = state.passes.get(jti);
      if (pass === undefined || pass.userId !== by) return "not_yours";
      if (!pass.released) state.audit.push({ userId: by, action: "release", detail: { jti } });
      pass.released = true;
      return "released";
    },
    async upsertDevice(by, name, nodeKey): Promise<DeviceOutcome> {
      const holder = [...state.devices].find(([other, key]) => key === nodeKey && other !== name)?.[0];
      if (holder !== undefined) return { outcome: "key_taken", holder };
      if (!state.devices.has(name) && state.devices.size >= MAX_DEVICES) return { outcome: "full" };
      if (state.devices.has(name) && state.devices.get(name) !== nodeKey) {
        retire(name);
        state.addedBy.delete(name); // a re-pin makes it the owner's
      }
      state.devices.set(name, nodeKey);
      state.audit.push({ userId: by, action: "device", detail: { name, by_owner: true } });
      return { outcome: "stored" };
    },
    async importOwnerRecord(by, revSeq, timestampUs, revoked, passes) {
      const after = listed();
      for (const [jti, exp] of Object.entries(revoked)) if (exp > cutoff()) after.add(jti);
      if (after.size > MAX_LISTED_BY_REVOKE) return { outcome: "too_many", count: after.size, limit: MAX_LISTED_BY_REVOKE };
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
    // ---- the member flow, as *_issuer_lab_members.sql and *_issuer_rules_only.sql have it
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
      const uncovered = memberPasses(new Set([member.userId]))
        .filter(([, pass]) => isLive(pass) && !covers(state.rules.get(member.userId), member.userId, pass)).length;
      state.audit.push({ userId: member.by, action: "member_add", detail: { user_id: member.userId, outcome, sub, uncovered } });
      return { outcome, sub, uncovered };
    },
    async members() {
      return [...state.rules].map(([userId, rule]) => ({ email: emails.get(userId) ?? null, ...rule }))
        .sort((a, b) => a.sub < b.sub ? -1 : 1);
    },
    async livePasses(userId) {
      return [...state.passes].filter(([, pass]) => pass.userId === userId && isLive(pass) && !pass.released)
        .map(([jti, pass]) => ({ jti, exp: pass.exp }))
        .sort((a, b) => a.exp - b.exp || (a.jti < b.jti ? -1 : 1));
    },
    async removeMember(by, userId, email) {
      const ids = memberIds(userId, email);
      const rule = userId === null ? undefined : state.rules.get(userId);
      const ruleDeleted = userId !== null && state.rules.delete(userId);
      const devicesRemoved = [...state.addedBy].filter(([, adder]) => ids.has(adder)).map(([name]) => name).sort();
      for (const name of devicesRemoved) {
        retire(name);
        state.devices.delete(name);
        state.addedBy.delete(name);
      }
      const mine = memberPasses(ids);
      const subs = new Set([...(rule === undefined ? [] : [rule.sub]), ...mine.map(([, pass]) => pass.sub.split("_")[0])]);
      const ownerPasses = [...state.passes]
        .filter(([, pass]) => pass.via === "owner" && isLive(pass) && subs.has(pass.sub.split("_")[0]))
        .map(([jti, pass]) => ({ jti, sub: pass.sub, exp: pass.exp }));
      state.audit.push({ userId: by, action: "member_remove", detail: { user_id: userId, rule_deleted: ruleDeleted } });
      return {
        found: ids.size > 0,
        ruleDeleted,
        devicesRemoved,
        live: mine.filter(([, pass]) => isLive(pass)).length,
        listed: mine.filter(([, pass]) => pass.revoked && pass.exp > cutoff()).length,
        ownerPasses,
      };
    },
    async revokeMember(by, userId, email, remove) {
      const ids = memberIds(userId, email);
      const rule = userId === null ? undefined : state.rules.get(userId);
      const mine = memberPasses(ids);
      const byExp = ([a, x]: [string, PassRow], [b, y]: [string, PassRow]) => x.exp - y.exp || (a < b ? -1 : 1);
      const uncovered = mine.filter(([, pass]) => isLive(pass) && !covers(rule, userId, pass)).sort(byExp);
      const live = uncovered.filter(([, pass]) => !pass.released);
      const released = uncovered.filter(([, pass]) => pass.released)
        .sort(([a, x], [b, y]) => y.exp - x.exp || (a < b ? -1 : 1)); // the latest to expire first
      const mineListed = mine.filter(([, pass]) => pass.revoked && pass.exp > cutoff()).length;
      if (uncovered.length === 0 && mineListed === 0) return { outcome: "nothing" };
      const jtis = listed();
      for (const [jti] of live) jtis.add(jti);
      const limit = remove ? MAX_REVOKED_IN_RECORD : MAX_LISTED_BY_REVOKE;
      const fit = released.slice(0, Math.max(0, limit - jtis.size));
      if (jtis.size > limit || (live.length + fit.length === 0 && mineListed === 0)) {
        return {
          outcome: "too_many",
          count: jtis.size + released.length,
          limit,
          live: uncovered.map(([jti, pass]) => ({ jti, exp: pass.exp })),
        };
      }
      for (const [jti, pass] of [...live, ...fit]) {
        pass.revoked = true;
        jtis.add(jti);
      }
      nextState();
      const revoked = [...live, ...fit].map(([jti]) => jti).sort();
      const left = released.slice(fit.length).sort(byExp).map(([jti, pass]) => ({ jti, exp: pass.exp }));
      state.audit.push({ userId: by, action: "revoke", detail: { member: userId, revoked, by_owner: true } });
      return { outcome: "revoked", revoked, left, ...state.owner, jtis: [...jtis].sort() };
    },
    async addDevice(by, name, nodeKey): Promise<DeviceOutcome> {
      const held = state.devices.get(name);
      if (held !== undefined && held !== nodeKey) return { outcome: "taken", retired: false };
      if (held === undefined) {
        if ([...state.devices.values()].includes(nodeKey)) return { outcome: "key_taken", holder: null };
        if (state.retired.has(nodeKey) && state.retired.get(nodeKey) !== by) return { outcome: "taken", retired: true };
        if (state.devices.size >= MAX_DEVICES) return { outcome: "full" };
        state.devices.set(name, nodeKey);
        state.addedBy.set(name, by);
      }
      state.audit.push({ userId: by, action: "device", detail: { name, by_owner: false } });
      return { outcome: "stored" };
    },
    async removeDevice(by, name, byOwner) {
      if (!state.devices.has(name)) return "unknown";
      if (!byOwner && state.addedBy.get(name) !== by) return "not_yours";
      retire(name);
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
  return { state, db, clock, board, puts, gets, logs, accepted, emails, created, call, deps };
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

test("a request outside the rule is a 403 naming the member add that widens it; without a rule, a 403", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const widen = (what: string, command: string) =>
    `${what}: outside your rule; a pass comes only from your rule, so ask the owner to widen it: device-access member ` +
    `add <your email> ${command}`;
  assert.deepEqual(await w.call("POST", "/pass", passBody({ days: 4 })), {
    status: 403,
    body: { error: widen("4 days (your rule gives up to 3)", "--devices jetson --kinds info,exec --days 4 --no-add") },
  });
  // A device the rule does not name gets the same answer whether it is registered (pi-2) or not (nas).
  const registered = await w.call("POST", "/pass", passBody({ devices: ["jetson", "pi-2"] }));
  const unregistered = await w.call("POST", "/pass", passBody({ devices: ["jetson", "nas"] }));
  assert.equal(registered.status, 403);
  assert.equal(registered.body.error, widen("the device pi-2", "--devices jetson,pi-2 --kinds info,exec --days 3 --no-add"));
  assert.equal(unregistered.body.error.replaceAll("nas", "pi-2"), registered.body.error);
  w.state.rules.set(ANNA.id, { ...ANNA_RULE, devices: ["*"], kinds: ["info"], mayAddDevices: true });
  assert.equal(
    (await w.call("POST", "/pass", passBody({ kinds: ["exec", "info"], days: 9 }))).body.error,
    widen("the kind exec, 9 days (your rule gives up to 3)", "--devices all --kinds info,exec --days 9"),
  );
  assert.deepEqual(await w.call("POST", "/pass", passBody(), "t-bob"), { status: 403, body: { error: NO_RULE } });
  assert.deepEqual(await w.call("POST", "/pass", passBody(), "t-owner"), { status: 403, body: { error: NO_RULE } });
  assert.equal(w.state.passes.size, 0);
  assert.deepEqual(w.state.audit.map((row) => row.action), Array(6).fill("refuse"));
  assert.ok(w.logs.every((line) => !line.includes("@")), "no email in the log lines");
});

test("the 200 answer says via, as the grant's audit row does: rule or owner", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const grantVia = (jti: string) => w.state.audit.find((row) => row.action === "grant" && row.detail.jti === jti)?.detail.via;
  const byRule = await w.call("POST", "/pass", passBody());
  assert.equal(byRule.status, 200);
  assert.deepEqual(Object.keys(byRule.body).sort(), ["exp", "jti", "pass", "sub", "via"]);
  assert.equal(byRule.body.via, "rule");
  assert.equal(grantVia(byRule.body.jti), "rule");
  const byOwner = await w.call("POST", "/pass", passBody({ sub: "ci-agent" }), "t-owner");
  assert.equal(byOwner.status, 200);
  assert.equal(byOwner.body.via, "owner");
  assert.equal(grantVia(byOwner.body.jti), "owner");
  assert.deepEqual(w.state.passes.get(byRule.body.jti)?.email, ANNA.email, "the pass keeps the holder's email");
});

test("a rule changed between the read and the grant: 409, nothing granted (the database reads it again)", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const grant = w.db.grant;
  w.db.grant = async (pass) => {
    w.state.rules.delete(ANNA.id); // a member remove commits meanwhile
    return await grant(pass);
  };
  assert.deepEqual(await w.call("POST", "/pass", passBody()), {
    status: 409,
    body: { error: "your rule changed while the pass was being signed: run the command again" },
  });
  assert.equal(w.state.passes.size, 0);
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

  // The owner's own passes are not counted: not as such, and not against his passes by rule (finding 10).
  for (let i = 0; i < MAX_LIVE_PASSES_PER_USER + 1; i++) {
    const owners = await w.call("POST", "/pass", passBody({ sub: "ci-agent" }), "t-owner");
    assert.equal(owners.status, 200, `owner's pass ${i + 1}`);
  }
  w.state.rules.set(OWNER.id, { ...ANNA_RULE, sub: "owner" });
  for (let i = 0; i < MAX_LIVE_PASSES_PER_USER; i++) {
    assert.equal((await w.call("POST", "/pass", passBody(), "t-owner")).status, 200, `owner's pass by rule ${i + 1}`);
  }
  assert.equal((await w.call("POST", "/pass", passBody(), "t-owner")).status, 409, "the ninth by rule");
});

test("release: the user's own pass leaves his live passes and the cap with nothing published; again, or revoked, is 200", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const jtis: string[] = [];
  for (let i = 0; i < MAX_LIVE_PASSES_PER_USER; i++) jtis.push((await w.call("POST", "/pass", passBody())).body.jti);
  assert.equal((await w.call("POST", "/pass", passBody())).status, 409, "at the cap");
  assert.deepEqual(await w.call("POST", "/release", { jti: jtis[0] }), { status: 200, body: { released: jtis[0] } });
  assert.deepEqual([w.puts.length, w.gets.length, w.state.owner.revSeq], [0, 0, 0], "the board is neither read nor written");
  assert.ok(!(await w.call("GET", "/me")).body.live.includes(jtis[0]), "no longer live");
  assert.equal((await w.call("POST", "/pass", passBody())).status, 200, "its place is free");
  assert.equal((await w.call("POST", "/release", { jti: jtis[0] })).status, 200, "released again");
  assert.equal((await w.call("POST", "/revoke", { jti: jtis[1] })).status, 200);
  assert.equal((await w.call("POST", "/release", { jti: jtis[1] })).status, 200, "a revoked pass");
  assert.deepEqual(w.state.audit.filter((row) => row.action === "release").map((row) => row.detail.jti), [jtis[0], jtis[1]]);
  const notYours = { status: 404, body: { error: `${jtis[2]} is not a pass of yours` } };
  assert.deepEqual(await w.call("POST", "/release", { jti: jtis[2] }, "t-bob"), notYours);
  assert.deepEqual(await w.call("POST", "/release", { jti: jtis[2] }, "t-owner"), notYours, "the owner revokes instead");
  assert.equal((await w.call("POST", "/release", { jti: "f".repeat(32) })).status, 404);
  assert.equal((await w.call("POST", "/release", { jti: "nope" })).status, 400);
  assert.equal(w.state.passes.get(jtis[2])?.released, false);
  // The pass stays valid on the devices until its exp, so member remove revokes it as any other.
  const removed = await w.call("POST", "/member-remove", { email: ANNA.email }, "t-owner");
  assert.ok(removed.body.revoked.includes(jtis[0]), JSON.stringify(removed.body));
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
        "and frees a place; device-access logout on a machine you no longer use releases the passes it holds and frees " +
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
      "again; device-access logout on a machine you no longer use releases the passes it holds and frees their places now",
  );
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

test("an unknown device inside the rule is a 404, and bad input a 400", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, { ...ANNA_RULE, devices: ["*"] });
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
  const revoked = await w.call("POST", "/revoke", { jti: granted.body.jti }, "t-owner");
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

  const again = await w.call("POST", "/revoke", { jti: granted.body.jti }, "t-owner");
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
  const failed = await w.call("POST", "/revoke", { jti: granted.body.jti }, "t-owner");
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
  const retried = await w.call("POST", "/revoke", { jti: granted.body.jti }, "t-owner");
  assert.equal(retried.status, 200);
  assert.equal(retried.body.rev_seq, 2);
});

test("a user's revoke is answered without the gateways' internals: no results, no read-back, no gateway text", async () => {
  let fail = false;
  const w = world({ gateway: (call, board) => (fail ? new Response("unavailable", { status: 503 }) : board(call)) });
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const granted = await w.call("POST", "/pass", passBody());
  const revoked = await w.call("POST", "/revoke", { jti: granted.body.jti });
  assert.deepEqual(revoked, { status: 200, body: { rev_seq: 1, timestamp_us: NOW_MS * 1000 } });
  fail = true;
  const second = await w.call("POST", "/pass", passBody());
  assert.deepEqual(await w.call("POST", "/revoke", { jti: second.body.jti }), {
    status: 502,
    body: {
      error: "no gateway answered the read of the owner record; nothing was stored or published: revoke " +
        `${second.body.jti} again`,
    },
  });
  const owners = await w.call("POST", "/revoke", { jti: second.body.jti }, "t-owner");
  assert.match(owners.body.error, /^no gateway answered the read of the owner record \(https:\/\/gw-one\.test: 503 /);
  const publish = w.state.audit.find((row) => row.action === "publish");
  assert.ok(Array.isArray(publish?.detail.results) && Array.isArray(publish?.detail.read_back), "the audit keeps them");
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

test("revoke refuses, storing nothing, when the revoked passes would be more than 16 listed", async () => {
  const w = world();
  const revoked: Record<string, number> = {};
  for (let i = 0; i < MAX_LISTED_BY_REVOKE; i++) revoked[i.toString(16).padStart(32, "0")] = NOW_S + DAY_S;
  const imported = await w.call("POST", "/import", { rev_seq: 7, timestamp_us: 5, revoked, passes: {} }, "t-owner");
  assert.equal(imported.status, 200);
  const granted = await w.call("POST", "/pass", passBody({ sub: "x" }), "t-owner");
  const refused = await w.call("POST", "/revoke", { jti: granted.body.jti }, "t-owner");
  assert.deepEqual(refused, { status: 409, body: { error: revokeFull(17) } });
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

// ---- the owner record's places: 16 for revokes, the last 8 for member remove (design §3.12.3)

test("every revoke stops at 16 listed, the owner's too; member remove lists one member's 8 live passes in the last 8", async () => {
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
  // Each self-revocation right after its grant: a revoked pass no longer counts against the 8 live passes.
  for (let i = 0; i < MAX_LISTED_BY_REVOKE; i++) {
    const jti = await grantTo("t-anna");
    assert.equal((await w.call("POST", "/revoke", { jti })).status, 200, `user revoke of ${jti}`);
  }
  const bobs = [await grantTo("t-bob"), await grantTo("t-bob")];
  const putsBefore = w.puts.length;
  for (const token of ["t-bob", "t-owner"]) {
    const refused = await w.call("POST", "/revoke", { jti: bobs[0] }, token);
    assert.deepEqual(refused, { status: 409, body: { error: revokeFull(17) } }, token);
  }
  assert.equal(w.state.passes.get(bobs[0])?.revoked, false, "nothing stored");
  assert.equal(w.state.owner.revSeq, MAX_LISTED_BY_REVOKE);
  assert.equal(w.puts.length, putsBefore, "nothing published");

  // Member remove: bob's rule goes, and his live passes go into the places kept for it.
  for (let i = 2; i < MAX_LIVE_PASSES_PER_USER; i++) bobs.push(await grantTo("t-bob"));
  const removed = await w.call("POST", "/member-remove", { email: BOB.email }, "t-owner");
  assert.equal(removed.status, 200, JSON.stringify(removed.body));
  assert.deepEqual(removed.body.revoked, [...bobs].sort());
  const record = w.puts.at(-1)!.body.slice(72);
  assert.deepEqual(record, buildRecord(unb64(vectors.owner_key)!, ownerEntries(17, [...jtis].sort())));
  assert.equal(jtis.length, MAX_REVOKED_IN_RECORD);
  // A jti listed already adds nothing: its revoke republishes over 16.
  assert.equal((await w.call("POST", "/revoke", { jti: jtis[0] })).status, 200);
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
  const revoked = await w.call("POST", "/revoke", { jti: first.body.jti }, "t-owner");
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
  const refused = await w.call("POST", "/revoke", { jti: granted.body.jti }, "t-owner");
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
  const one = await w.call("POST", "/revoke", { jti: first.body.jti }, "t-owner");
  assert.equal(one.status, 200, "gw-two serves it");
  assert.deepEqual(one.body.read_back, [
    { gateway: "https://gw-one.test", timestamp_us: null },
    { gateway: "https://gw-two.test", timestamp_us: NOW_MS * 1000 },
  ]);

  ignoring.add("https://gw-two.test");
  const second = await w.call("POST", "/pass", passBody());
  const notRead = await w.call("POST", "/revoke", { jti: second.body.jti }, "t-owner");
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
  const again = await w.call("POST", "/revoke", { jti: second.body.jti }, "t-owner");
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
  const refused = await w.call("POST", "/revoke", { jti: granted.body.jti }, "t-owner");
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
  const again = await w.call("POST", "/revoke", { jti: granted.body.jti }, "t-owner");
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
        later ??= w.call("POST", "/revoke", { jti: jtis[1] }, "t-owner");
        await later;
      }
      return board(call);
    },
  });
  w.state.rules.set(ANNA.id, ANNA_RULE);
  for (let i = 0; i < 2; i++) jtis.push((await w.call("POST", "/pass", passBody())).body.jti);
  const earlier = await w.call("POST", "/revoke", { jti: jtis[0] }, "t-owner");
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
    w.state.rules.set(CAROL.id, { ...ANNA_RULE, sub: "carol" });
    const annaPass = await w.call("POST", "/pass", passBody());
    return [
      ["GET /members", await w.call("GET", "/members", undefined, token)],
      ["POST /member-add", await w.call("POST", "/member-add", memberBody("dora@example.test"), token)],
      ["POST /member-remove", await w.call("POST", "/member-remove", { email: CAROL.email }, token)],
      ["POST /sign-invite", await w.call("POST", "/sign-invite", inviteBody(), token)],
      ["POST /devices", await w.call("POST", "/devices", { name: "nas", key: b64(new Uint8Array(32).fill(3)) }, token)],
      ["POST /device-remove", await w.call("POST", "/device-remove", { name: "pi-2" }, token)],
      ["POST /import", await w.call("POST", "/import", { rev_seq: 1, timestamp_us: 1, revoked: {}, passes: {} }, token)],
      ["POST /pass with sub", await w.call("POST", "/pass", passBody({ sub: "cloud-agent" }), token)],
      ["POST /revoke of another's pass", await w.call("POST", "/revoke", { jti: annaPass.body.jti }, token)],
    ] as const;
  }

  const aal1 = world();
  const refusedRoutes = await ownerCalls(aal1, "t-owner-aal1");
  for (const [route, answer] of refusedRoutes) {
    assert.deepEqual(answer, { status: 403, body: { error: SECOND_FACTOR } }, route);
  }
  assert.equal(aal1.state.passes.size, 1, "only anna's own pass");
  assert.ok(!aal1.state.devices.has("nas") && aal1.state.devices.has("pi-2"));
  assert.ok(aal1.state.rules.has(CAROL.id), "carol stays a member");
  assert.deepEqual(aal1.created, [], "no user created");
  assert.equal(aal1.state.owner.revSeq, 0);
  assert.equal(aal1.puts.length, 0);
  assert.ok(!aal1.state.audit.some((row) => row.action !== "grant" && row.action !== "refuse"));
  assert.equal(aal1.state.audit.filter((row) => row.action === "refuse").length, refusedRoutes.length);
  assert.match(aal1.logs.at(-1)!, new RegExp(`user=${OWNER.id} aal=aal1 -> 403`));

  const aal2 = world();
  for (const [route, answer] of await ownerCalls(aal2, "t-owner")) assert.equal(answer.status, 200, route);

  // No verified factor at all: the owner's aal1 session is enough, and the owner counts as the owner.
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
  assert.deepEqual(await w.call("GET", "/members", undefined, noAal), { status: 403, body: { error: SECOND_FACTOR } });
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
  assert.equal(w.state.imported.size + w.state.importedPasses.size, 0, "nothing stored");
  assert.deepEqual(w.state.owner, { revSeq: 0, timestampUs: 0 });
  assert.ok(!w.state.audit.some((row) => row.action === "import"));
  const edge = await w.call("POST", "/import", {
    rev_seq: 1,
    timestamp_us: 1,
    revoked: { [jti]: 1 },
    passes: { [jti]: NOW_S + 31 * DAY_S },
  }, "t-owner");
  assert.equal(edge.status, 200, "1 and now + 31 days are in bounds");
});

test("import: more than 16 listed revocations after it is a 409 and nothing is stored; expired ones do not count", async () => {
  const w = world();
  const jtis = (from: number, n: number) => Array.from({ length: n }, (_, i) => (from + i).toString(16).padStart(32, "0"));
  const unexpired = (ids: string[]) => Object.fromEntries(ids.map((id) => [id, NOW_S + DAY_S]));
  const expired = Object.fromEntries(jtis(500, 40).map((id) => [id, NOW_S - DAY_S - 1]));
  const first = await w.call("POST", "/import", {
    rev_seq: 3,
    timestamp_us: 30,
    revoked: { ...unexpired(jtis(1, 12)), ...expired },
    passes: {},
  }, "t-owner");
  assert.equal(first.status, 200);
  assert.equal(first.body.revoked_stored, 52);
  const over = await w.call("POST", "/import", {
    rev_seq: 9,
    timestamp_us: 90,
    revoked: unexpired(jtis(100, 5)),
    passes: unexpired(jtis(200, 3)),
  }, "t-owner");
  assert.deepEqual(over, {
    status: 409,
    body: {
      error: "after the import 17 unexpired revoked passes would be listed, over the 16 an import may list (one " +
        "record holds 24; the other 8 are kept for device-access member remove); nothing was stored",
    },
  });
  assert.deepEqual(w.state.owner, { revSeq: 3, timestampUs: 30 });
  assert.equal(w.state.imported.size, 52);
  assert.equal(w.state.importedPasses.size, 0);
  const fits = await w.call("POST", "/import", { rev_seq: 9, timestamp_us: 90, revoked: unexpired(jtis(100, 4)), passes: {} }, "t-owner");
  assert.equal(fits.status, 200, "12 + 4 = 16 fits");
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
  const routes: Array<[string, string]> = [
    ["GET", "/owner-key"], ["GET", "/me"], ["POST", "/pass"], ["POST", "/revoke"], ["POST", "/sign-invite"],
    ["POST", "/devices"], ["POST", "/device-remove"], ["POST", "/import"], ["GET", "/members"], ["POST", "/member-add"],
    ["POST", "/member-remove"],
  ];
  for (const name of ["OWNER_SEED", "ISSUER_ADMINS", "PKARR_GATEWAYS", "SUPABASE_URL", "SUPABASE_SECRET_KEYS"]) {
    const w = world({ env: { ...ENV, [name]: undefined } });
    for (const [method, route] of routes) {
      const answer = await w.call(method, route, method === "POST" ? {} : undefined);
      assert.deepEqual(answer, { status: 500, body: { error: `issuer misconfigured: ${name} is not set` } }, route);
    }
    assert.match(w.logs[0], new RegExp(`-> 500 .*misconfigured: ${name} is not set`));
    assert.equal(w.state.audit.length, 0);
  }
});

test("a bad ISSUER_ADMINS entry is named by its place, never by its text (the answer reaches callers without a token)", async () => {
  const w = world({ env: { ...ENV, ISSUER_ADMINS: `${OWNER.id},secret-looking-value` } });
  const answer = await w.call("GET", "/owner-key", undefined, null);
  assert.deepEqual(answer, {
    status: 500,
    body: { error: "issuer misconfigured: ISSUER_ADMINS: entry 2 is not a user id (a uuid)" },
  });
  assert.ok(!w.logs[0].includes("secret-looking-value"));
});

test("a body declared over the limit is refused before it is read", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const request = new Request("https://ref.supabase.test/functions/v1/issuer/pass", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Content-Length": String(3 * 64 * 1024 + 1),
      Authorization: `Bearer ${SESSIONS["t-anna"].token}`,
    },
    body: JSON.stringify(passBody()),
  });
  const response = await handle(request, w.deps);
  assert.equal(response.status, 413);
  assert.equal(request.bodyUsed, false, "the body was not read");
  assert.equal(w.state.passes.size, 0);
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
    revoked: [],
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
    detail: { user_id: userId, outcome: "added", sub: "dora-lee-team", uncovered: 0 },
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

test("member-add of a narrower rule revokes the live passes it no longer covers, in one record; a wider one none", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, { ...ANNA_RULE, devices: ["*"], maxDays: 7 });
  const kept = (await w.call("POST", "/pass", passBody())).body.jti;
  const onPi = (await w.call("POST", "/pass", passBody({ devices: ["pi-2"] }))).body.jti;
  const exec = (await w.call("POST", "/pass", passBody({ kinds: ["exec"] }))).body.jti;
  const long = (await w.call("POST", "/pass", passBody({ days: 7 }))).body.jti;
  const narrowed = await w.call(
    "POST",
    "/member-add",
    memberBody(ANNA.email!, { devices: ["jetson"], kinds: ["info"], max_days: 3 }),
    "t-owner",
  );
  assert.equal(narrowed.status, 200, JSON.stringify(narrowed.body));
  assert.equal(narrowed.body.rule, "updated");
  assert.deepEqual(narrowed.body.revoked, [onPi, exec, long].sort());
  assert.equal(narrowed.body.rev_seq, 1);
  assert.deepEqual(w.puts[0].body.slice(72), buildRecord(unb64(vectors.owner_key)!, ownerEntries(1, [onPi, exec, long].sort())));
  assert.equal(w.state.passes.get(kept)?.revoked, false, "a pass inside the new rule stays");
  const puts = w.puts.length;
  const widened = await w.call("POST", "/member-add", memberBody(ANNA.email!), "t-owner");
  assert.deepEqual([widened.status, widened.body.revoked, w.puts.length], [200, [], puts], "nothing revoked or published");

  // A narrowed rule stops at 16 listed, as every revoke but member remove: the 8 places stay member remove's.
  for (let i = 0; i < MAX_LISTED_BY_REVOKE; i++) w.state.imported.set(i.toString(16).padStart(32, "f"), NOW_S + DAY_S);
  const narrowedAgain = await w.call("POST", "/member-add", memberBody(ANNA.email!, { kinds: ["exec"] }), "t-owner");
  assert.equal(narrowedAgain.status, 409);
  assert.match(narrowedAgain.body.error, /^the rule is written; 1 live passes wider than it are not revoked yet: they do not fit the owner record now \(20 would be listed, at most 16; a narrowed rule stops at 16/); // 16, the 3 above, kept
  assert.deepEqual(narrowedAgain.body.not_revoked, [{ jti: kept, exp: NOW_S + DAY_S }]);
  assert.equal(w.state.rules.get(ANNA.id)?.kinds.join(), "exec", "the rule is written all the same");
});

test("member-remove: the rule and the member's devices go first; his live passes are revoked in one record", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, { ...ANNA_RULE, mayAddDevices: true });
  w.state.rules.set(BOB.id, { ...ANNA_RULE, sub: "bob" });
  const annas = [(await w.call("POST", "/pass", passBody())).body.jti, (await w.call("POST", "/pass", passBody())).body.jti];
  const bobs = (await w.call("POST", "/pass", passBody(), "t-bob")).body.jti;
  await w.call("POST", "/devices", { name: "annas-box", key: b64(new Uint8Array(32).fill(6)) });
  const ownersForAnna = (await w.call("POST", "/pass", passBody({ sub: "anna_ci" }), "t-owner")).body;

  assert.equal((await w.call("GET", "/members", undefined, "t-anna")).status, 403);
  assert.deepEqual((await w.call("GET", "/members", undefined, "t-owner")).body, {
    members: [
      { email: ANNA.email, sub: "anna", devices: ["jetson"], kinds: ["info", "exec"], max_days: 3, may_add_devices: true },
      { email: BOB.email, sub: "bob", devices: ["jetson"], kinds: ["info", "exec"], max_days: 3, may_add_devices: false },
    ],
  });

  assert.equal((await w.call("POST", "/member-remove", { email: ANNA.email }, "t-anna")).status, 403);
  assert.equal(w.puts.length, 0);
  const removed = await w.call("POST", "/member-remove", { email: "ANNA@example.test" }, "t-owner");
  assert.equal(removed.status, 200, JSON.stringify(removed.body));
  assert.deepEqual(
    [removed.body.rule_deleted, removed.body.devices_removed, removed.body.revoked, removed.body.rev_seq],
    [true, ["annas-box"], [...annas].sort(), 1],
  );
  assert.deepEqual(removed.body.owner_passes, [{ jti: ownersForAnna.jti, sub: "anna_ci", exp: ownersForAnna.exp }]);
  assert.equal(w.state.passes.get(ownersForAnna.jti)?.revoked, false, "the owner's pass is named, not revoked");
  assert.deepEqual(w.puts[0].body.slice(72), buildRecord(unb64(vectors.owner_key)!, ownerEntries(1, [...annas].sort())));
  for (const jti of annas) assert.equal(w.state.passes.get(jti)?.revoked, true);
  assert.equal(w.state.passes.get(bobs)?.revoked, false, "another member's pass stays");
  assert.ok(!w.state.rules.has(ANNA.id) && !w.state.devices.has("annas-box"));
  assert.deepEqual(await w.call("POST", "/pass", passBody()), { status: 403, body: { error: NO_RULE } });

  // No live pass and none listed: the rule goes, the owner record does not change.
  const puts = w.puts.length;
  w.state.passes.get(bobs)!.revoked = true;
  w.state.passes.get(bobs)!.exp = NOW_S - 2 * DAY_S; // it left the record
  assert.deepEqual(await w.call("POST", "/member-remove", { email: BOB.email }, "t-owner"), {
    status: 200,
    body: { email: BOB.email, rule_deleted: true, devices_removed: [], owner_passes: [], revoked: [] },
  });
  assert.equal(w.puts.length, puts);
  assert.equal((await w.call("POST", "/member-remove", { email: "nobody@example.test" }, "t-owner")).status, 404);
});

test("member-remove revokes the unreleased passes, then released ones while room remains, and names the rest", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const released: string[] = [];
  for (let i = 0; i < 3; i++) {
    released.push((await w.call("POST", "/pass", passBody())).body.jti);
    w.clock.nowMs += 1000;
  }
  for (const jti of released) assert.equal((await w.call("POST", "/release", { jti })).status, 200);
  const live: string[] = [];
  for (let i = 0; i < MAX_LIVE_PASSES_PER_USER; i++) live.push((await w.call("POST", "/pass", passBody())).body.jti);
  for (let i = 0; i < 15; i++) w.state.imported.set(i.toString(16).padStart(32, "e"), NOW_S + DAY_S);
  const removed = await w.call("POST", "/member-remove", { email: ANNA.email }, "t-owner");
  assert.equal(removed.status, 200, JSON.stringify(removed.body));
  assert.deepEqual(removed.body.revoked, [...live, released[2]].sort(), "15 listed and 8 leave room for one");
  const left = released.slice(0, 2).map((jti) => ({ jti, exp: w.state.passes.get(jti)!.exp }));
  assert.deepEqual(removed.body.not_revoked, left);
});

test("member-remove that did not publish publishes when run again (review: it answered removed, published nothing)", async () => {
  let fail = true;
  const w = world({ gateway: (call, board) => (fail && call.method === "PUT" ? new Response("down", { status: 503 }) : board(call)) });
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const jti = (await w.call("POST", "/pass", passBody())).body.jti;
  const first = await w.call("POST", "/member-remove", { email: ANNA.email }, "t-owner");
  assert.equal(first.status, 502);
  assert.match(first.body.error, /rev_seq 1 is stored: run the same device-access member remove again to publish it$/);
  assert.deepEqual([first.body.rule_deleted, first.body.revoked], [true, [jti]]);
  fail = false;
  const again = await w.call("POST", "/member-remove", { email: ANNA.email }, "t-owner");
  assert.equal(again.status, 200, JSON.stringify(again.body));
  assert.deepEqual([again.body.rule_deleted, again.body.revoked, again.body.rev_seq], [false, [], 2]);
  assert.deepEqual(w.puts.at(-1)!.body.slice(72), buildRecord(unb64(vectors.owner_key)!, ownerEntries(2, [jti])));
});

test("member-remove deletes the rule when the board cannot be read or the record is full; the passes say why", async () => {
  let down = true;
  const w = world({ gateway: (call, board) => (down ? new Response("down", { status: 503 }) : board(call)) });
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const jti = (await w.call("POST", "/pass", passBody())).body.jti;
  const unread = await w.call("POST", "/member-remove", { email: ANNA.email }, "t-owner");
  assert.equal(unread.status, 502);
  assert.match(unread.body.error, /^the rule is deleted; the member's live passes are not revoked yet: no gateway answered/);
  assert.deepEqual([unread.body.rule_deleted, unread.body.revoked], [true, []]);
  assert.ok(!w.state.rules.has(ANNA.id), "the rule is deleted all the same: no new pass");
  assert.equal(w.state.passes.get(jti)?.revoked, false);

  down = false;
  // The places kept for member remove held by another member remove's passes: 24 listed already.
  for (let i = 0; i < MAX_REVOKED_IN_RECORD; i++) w.state.imported.set(i.toString(16).padStart(32, "f"), NOW_S + DAY_S);
  const noRoom = await w.call("POST", "/member-remove", { email: ANNA.email }, "t-owner");
  assert.equal(noRoom.status, 409);
  assert.match(noRoom.body.error, /they do not fit the owner record now \(25 would be listed, at most 24;/);
  assert.deepEqual(noRoom.body.not_revoked, [{ jti, exp: NOW_S + DAY_S }]);
  assert.equal(w.state.passes.get(jti)?.revoked, false, "nothing stored");
});

test("member-remove of a user deleted in the dashboard finds his passes by the email kept on them", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  const jti = (await w.call("POST", "/pass", passBody())).body.jti;
  w.emails.delete(ANNA.id); // the Auth user is deleted; his rule goes with him (on delete cascade)
  w.state.rules.delete(ANNA.id);
  const removed = await w.call("POST", "/member-remove", { email: ANNA.email }, "t-owner");
  assert.equal(removed.status, 200, JSON.stringify(removed.body));
  assert.deepEqual([removed.body.rule_deleted, removed.body.revoked], [false, [jti]]);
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
  // One node key, one name: neither a member nor the owner registers pi-7's key under another name.
  for (const token of ["t-carol", "t-owner"]) {
    const twice = await w.call("POST", "/devices", { name: "pi-8", key }, token);
    assert.equal(twice.status, 409, token);
    assert.match(twice.body.error, /that node key is registered under another name/);
  }
  assert.match((await w.call("POST", "/devices", { name: "pi-8", key }, "t-owner")).body.error, /\(pi-7\)/);
  const newKey = b64(new Uint8Array(32).fill(8));
  assert.equal((await w.call("POST", "/devices", { name: "jetson", key: newKey }, "t-owner")).status, 200, "the owner re-pins");
  assert.equal((await w.call("POST", "/devices", { name: "pi-7", key: b64(new Uint8Array(32).fill(9)) }, "t-owner")).status, 200);
  assert.ok(!w.state.addedBy.has("pi-7"), "a re-pin with a new key makes the device the owner's");

  // The pass by rule (every device) names the device carol added.
  const granted = await w.call("POST", "/pass", passBody({ devices: ["*"] }), "t-carol");
  assert.deepEqual(((await openPass(granted.body.pass)).hosts as Array<{ name: string }>).map((host) => host.name), ["jetson", "pi-2", "pi-7"]);
});

test("at most 64 devices: the 65th is refused, at the invite and at the registration; a re-pin is not a new one", async () => {
  const w = world();
  w.state.rules.set(CAROL.id, { ...ANNA_RULE, sub: "carol", devices: ["*"], mayAddDevices: true });
  for (let i = 0; w.state.devices.size < MAX_DEVICES; i++) w.state.devices.set(`d${i}`, b64(new Uint8Array(32).fill(i + 10)));
  const full = `${MAX_DEVICES} devices are registered, the most one pass names: remove one first (device-access remove)`;
  for (const token of ["t-carol", "t-owner"]) {
    assert.deepEqual(await w.call("POST", "/sign-invite", inviteBody({ name: "one-more" }), token), {
      status: 409,
      body: { error: full },
    }, token);
    assert.deepEqual(await w.call("POST", "/devices", { name: "one-more", key: b64(new Uint8Array(32).fill(2)) }, token), {
      status: 409,
      body: { error: full },
    }, token);
  }
  assert.equal((await w.call("POST", "/sign-invite", inviteBody({ name: "jetson" }), "t-owner")).status, 200);
  assert.equal((await w.call("POST", "/devices", { name: "jetson", key: b64(new Uint8Array(32).fill(2)) }, "t-owner")).status, 200);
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

test("a node key the issuer held is not a member's to register again unless he added it; the owner re-pins it", async () => {
  const w = world();
  w.state.rules.set(CAROL.id, { ...ANNA_RULE, sub: "carol", mayAddDevices: true });
  w.state.rules.set(ANNA.id, { ...ANNA_RULE, mayAddDevices: true });
  assert.equal((await w.call("POST", "/device-remove", { name: "pi-2" }, "t-owner")).status, 200);
  const retired = { status: 409, body: { error: "that node key was registered before: only the owner re-pins a device" } };
  assert.deepEqual(await w.call("POST", "/devices", { name: "carols-pi", key: PI_KEY }, "t-carol"), retired);
  const key = b64(new Uint8Array(32).fill(5));
  assert.equal((await w.call("POST", "/devices", { name: "pi-9", key }, "t-carol")).status, 200);
  assert.equal((await w.call("POST", "/device-remove", { name: "pi-9" }, "t-carol")).status, 200);
  assert.deepEqual(await w.call("POST", "/devices", { name: "annas-pi", key }), retired, "anna did not add it");
  assert.equal((await w.call("POST", "/devices", { name: "pi-9", key }, "t-carol")).status, 200, "carol did");
  assert.equal((await w.call("POST", "/devices", { name: "pi-2", key: PI_KEY }, "t-owner")).status, 200, "the owner");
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

test("a member's rule covers the devices he added besides its list; kinds and days stay the rule's", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, { ...ANNA_RULE, kinds: ["info"], mayAddDevices: true });
  w.state.rules.set(CAROL.id, { ...ANNA_RULE, sub: "carol" });
  const key = b64(new Uint8Array(32).fill(3));
  assert.equal((await w.call("POST", "/devices", { name: "pi-7", key })).status, 200);
  const jetson = { name: "jetson", node_key: JETSON_KEY };
  assert.deepEqual((await w.call("GET", "/me")).body.registered, [jetson, { name: "pi-7", node_key: key }]);
  assert.deepEqual((await w.call("GET", "/me", undefined, "t-carol")).body.registered, [jetson], "not another member's");
  const own = await w.call("POST", "/pass", passBody({ devices: ["pi-7"] }));
  assert.equal(own.status, 200, JSON.stringify(own.body));
  const all = await w.call("POST", "/pass", passBody({ devices: ["*"] }));
  assert.deepEqual((await openPass(all.body.pass)).hosts, [{ name: "jetson", key: JETSON_KEY }, { name: "pi-7", key }]);
  assert.equal((await w.call("POST", "/pass", passBody({ devices: ["pi-7"], kinds: ["exec"] }))).status, 403, "kinds");
  assert.equal((await w.call("POST", "/pass", passBody({ devices: ["pi-7"], days: 4 }))).status, 403, "days");
  assert.equal((await w.call("POST", "/pass", passBody({ devices: ["pi-7"] }), "t-carol")).status, 403, "carol's rule");
  // A narrowed rule revokes the pass that names jetson, not the one for pi-7 alone.
  const narrowed = await w.call("POST", "/member-add", memberBody(ANNA.email!, { devices: ["pi-2"], kinds: ["info"] }), "t-owner");
  assert.deepEqual([narrowed.status, narrowed.body.revoked], [200, [all.body.jti]]);
  assert.equal(w.state.passes.get(own.body.jti)?.revoked, false);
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
  // With a rule of named devices, * names the registered devices the rule names.
  w.state.rules.set(ANNA.id, { ...ANNA_RULE, devices: ["pi-2", "jetson", "nas"] });
  const named = await w.call("POST", "/pass", passBody({ devices: ["*"] }));
  assert.equal(named.status, 200);
  assert.deepEqual(((await openPass(named.body.pass)).hosts as Array<{ name: string }>).map((host) => host.name), ["jetson", "pi-2"]);
  w.state.rules.set(ANNA.id, { ...ANNA_RULE, devices: ["*"] });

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

test("GET /me answers the rule, the registered devices it covers, every device for the owner, and the live passes", async () => {
  const w = world();
  w.state.rules.set(ANNA.id, ANNA_RULE);
  w.state.rules.set(CAROL.id, { ...ANNA_RULE, sub: "carol", devices: ["*"], maxDays: 7, mayAddDevices: true });
  w.state.rules.set(OWNER.id, { ...ANNA_RULE, sub: "owner", devices: ["pi-2"] });
  const jetson = { name: "jetson", node_key: JETSON_KEY };
  const pi = { name: "pi-2", node_key: PI_KEY };
  const live = (await w.call("POST", "/pass", passBody())).body.jti;
  const revoked = (await w.call("POST", "/pass", passBody())).body.jti;
  await w.call("POST", "/revoke", { jti: revoked });
  assert.deepEqual(await w.call("GET", "/me", undefined, "t-anna"), {
    status: 200,
    body: {
      email: ANNA.email,
      admin: false,
      rule: { sub: "anna", devices: ["jetson"], kinds: ["info", "exec"], max_days: 3, may_add_devices: false },
      registered: [jetson],
      live: [live],
    },
  });
  const carol = await w.call("GET", "/me", undefined, "t-carol");
  assert.deepEqual(carol.body.rule.devices, ["*"]);
  assert.deepEqual(carol.body.registered, [jetson, pi]);
  assert.deepEqual((await w.call("GET", "/me", undefined, "t-bob")).body, {
    email: BOB.email,
    admin: false,
    rule: null,
    registered: [],
    live: [],
  });
  // The owner's registered devices follow his rule as anyone's do (finding 11); every device is all_devices.
  const owner = await w.call("GET", "/me", undefined, "t-owner-aal1");
  assert.deepEqual([owner.body.admin, owner.body.registered, owner.body.all_devices], [true, [pi], [jetson, pi]]);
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
    email: ANNA.email,
    jti: "a".repeat(32),
    sub: "anna",
    senderKey: SENDER_KEY,
    hosts: [{ name: "jetson", key: JETSON_KEY }],
    kinds: ["info"],
    days: 1,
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
    "p_user_id", "p_email", "p_jti", "p_sub", "p_sender_key", "p_hosts", "p_kinds", "p_days", "p_exp", "p_via",
  ]);

  // revoke_and_next, issuer_import and owner_record as *_issuer_rules_only.sql has them.
  const answers: Record<string, unknown> = {
    "rpc/revoke_and_next": { outcome: "too_many", count: 17, limit: 16 },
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
  assert.deepEqual(await db.revokeAndNext("a".repeat(32), ANNA.id, false), { outcome: "too_many", count: 17, limit: 16 });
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
  answers["rpc/revoke_and_next"] = { outcome: "pending" };
  await assert.rejects(db.revokeAndNext("a".repeat(32), OWNER.id, true), /revoke_and_next answered the outcome "pending"/);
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
    "rpc/issuer_member_add": { outcome: "added", sub: "carol", uncovered: 2 },
    "rpc/issuer_member_remove": {
      outcome: "removed",
      found: true,
      rule_deleted: true,
      devices_removed: ["pi-7"],
      live: 1,
      listed: 0,
      owner_passes: [{ jti: "e".repeat(32), sub: "carol_ci", exp: 9 }],
    },
    "rpc/issuer_revoke_member": { outcome: "too_many", count: 25, limit: 24, live: [{ jti: "d".repeat(32), exp: 7 }] },
    "rpc/issuer_add_device": { outcome: "key_taken" },
    "rpc/issuer_upsert_device": { outcome: "key_taken", name: "jetson" },
    "rpc/issuer_remove_device": { outcome: "not_yours" },
    "rpc/issuer_release": { outcome: "released" },
  };
  const db = postgrestDb(ENV, async (url, init) => {
    const path = url.replace("https://ref.supabase.test/rest/v1/", "");
    calls.push({ path, body: init.body === undefined ? undefined : JSON.parse(init.body as string) });
    const name = path.split("?")[0];
    return Response.json(Object.hasOwn(answers, name) ? answers[name] : []);
  });
  assert.equal(await db.userIdByEmail("carol@example.test"), null);
  const member = { by: OWNER.id, userId: CAROL.id, userCreated: true, subBase: "carol", devices: ["*"], kinds: ["info"], maxDays: 7, mayAddDevices: true };
  assert.deepEqual(await db.addMember(member), { outcome: "added", sub: "carol", uncovered: 2 });
  assert.deepEqual(await db.removeMember(OWNER.id, null, "carol@example.test"), {
    found: true,
    ruleDeleted: true,
    devicesRemoved: ["pi-7"],
    live: 1,
    listed: 0,
    ownerPasses: [{ jti: "e".repeat(32), sub: "carol_ci", exp: 9 }],
  });
  assert.deepEqual(await db.revokeMember(OWNER.id, CAROL.id, "carol@example.test", true), {
    outcome: "too_many",
    count: 25,
    limit: 24,
    live: [{ jti: "d".repeat(32), exp: 7 }],
  });
  assert.deepEqual(await db.addDevice(CAROL.id, "pi-7", JETSON_KEY), { outcome: "key_taken", holder: null });
  assert.deepEqual(await db.upsertDevice(OWNER.id, "pi-7", JETSON_KEY), { outcome: "key_taken", holder: "jetson" });
  assert.equal(await db.removeDevice(CAROL.id, "jetson", false), "not_yours");
  assert.equal(await db.release("d".repeat(32), CAROL.id), "released");
  answers.passes = [{ jti: "d".repeat(32), exp: NOW_S + 60 }];
  assert.deepEqual(await db.livePasses(CAROL.id, NOW_S), [{ jti: "d".repeat(32), exp: NOW_S + 60 }]);
  answers.rules = [{ sub: "carol", devices: ["jetson"], kinds: ["info"], max_days: 3, may_add_devices: true }];
  answers.devices = [{ name: "pi-7" }];
  assert.deepEqual(await db.rule(CAROL.id), {
    sub: "carol",
    devices: ["jetson"],
    kinds: ["info"],
    maxDays: 3,
    mayAddDevices: true,
    added: ["pi-7"],
  });
  assert.deepEqual(calls.map((call) => [call.path, call.body]), [
    ["rpc/issuer_user_id", { p_email: "carol@example.test" }],
    ["rpc/issuer_member_add", {
      p_by: OWNER.id, p_user_id: CAROL.id, p_user_created: true, p_sub_base: "carol", p_devices: ["*"], p_kinds: ["info"],
      p_max_days: 7, p_may_add_devices: true,
    }],
    ["rpc/issuer_member_remove", { p_by: OWNER.id, p_user_id: null, p_email: "carol@example.test" }],
    ["rpc/issuer_revoke_member", { p_by: OWNER.id, p_user_id: CAROL.id, p_email: "carol@example.test", p_remove: true }],
    ["rpc/issuer_add_device", { p_by: CAROL.id, p_name: "pi-7", p_key: JETSON_KEY }],
    ["rpc/issuer_upsert_device", { p_by: OWNER.id, p_name: "pi-7", p_key: JETSON_KEY }],
    ["rpc/issuer_remove_device", { p_by: CAROL.id, p_name: "jetson", p_by_owner: false }],
    ["rpc/issuer_release", { p_jti: "d".repeat(32), p_by: CAROL.id }],
    [
      `passes?select=jti,exp&user_id=eq.${CAROL.id}&revoked_at=is.null&released_at=is.null&exp=gt.${NOW_S}` +
      "&order=exp.asc,jti.asc",
      undefined,
    ],
    [`rules?select=sub,devices,kinds,max_days,may_add_devices&user_id=eq.${CAROL.id}`, undefined],
    [`devices?select=name&added_by=eq.${CAROL.id}&order=name.asc`, undefined],
  ]);
  const left = [{ jti: "e".repeat(32), exp: 9 }];
  answers["rpc/issuer_revoke_member"] = { outcome: "revoked", revoked: ["d".repeat(32)], left, rev_seq: 5, timestamp_us: 50, jtis: ["d".repeat(32)] };
  assert.deepEqual(await db.revokeMember(OWNER.id, CAROL.id, "carol@example.test", true), {
    outcome: "revoked",
    revoked: ["d".repeat(32)],
    left,
    revSeq: 5,
    timestampUs: 50,
    jtis: ["d".repeat(32)],
  });
  answers["rpc/issuer_add_device"] = { outcome: "taken", retired: true };
  assert.deepEqual(await db.addDevice(CAROL.id, "pi-7", JETSON_KEY), { outcome: "taken", retired: true });
});
