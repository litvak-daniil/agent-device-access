// The function hub's routes (CONTRACT.md "The function hub"): one router, handle(request, deps), over handlers that
// reach the world only through deps (Auth, the database, the clock, random bytes, the log), so the tests run them
// without a network. index.ts gives the real deps of deps.ts on the Supabase Edge Runtime.
import {
  b64,
  devicesProblem,
  echoed,
  EMAIL_PATTERN,
  hex,
  hubProblem,
  importSeed,
  INVITE_LIFE_S,
  isKey32,
  isObject,
  jwtClaims,
  KINDS,
  kindsProblem,
  makeInvite,
  makeOrder,
  Misconfigured,
  NAME_PATTERN,
  ORDER_LIFE_S,
  OWNER_RULE,
  OWNER_SUB,
  readConfig,
  ruleNamesDevice,
  sha256Hex,
  signBlob,
  utf8,
} from "./lib.ts";
import type { Config, Env, Rule } from "./lib.ts";

// ---- what the handlers need from the world; times are Unix seconds

/** verifiedFactor: the user has a verified TOTP factor, so his calls need a session that used it (aal2). */
export type User = { id: string; email: string | null; verifiedFactor: boolean };
/** email: the email the member was added with; his login's email may have changed since. */
export type Member = { userId: string; email: string; name: string; devices: string[]; kinds: string[]; addedAt: number };
/** A member as GET /members lists him: loginEmail is the email his Auth user has now, null when it has none. */
export type ListedMember = Member & { loginEmail: string | null };
export type Device = {
  name: string;
  userId: string;
  nodeKey: string;
  kinds: string[];
  lastSeen: number | null;
  nodeVersion: string | null;
};
export type Invite = { name: string; kinds: string[]; exp: number; used: boolean };
/** member: the member's name the order was signed for; null for the owner. */
export type NewOrder = {
  by: string;
  member: string | null;
  orderId: string;
  device: string;
  nodeKey: string;
  sub: string;
  kind: string;
  signed: string;
  exp: number;
};
export type NewMember = { userId: string; email: string; name: string; devices: string[]; kinds: string[] };
export type AuditAction = "refuse" | "device_remove" | "member_remove";

// The answers of the SQL functions behind Db, one list per function: Db's types and deps.ts's allow lists are made
// of them.

/** What hub_order_add answers; nothing is stored for any but granted. */
export const ORDER_OUTCOMES = [
  "granted",
  "changed", // the member, his rule or the device changed since the handler read them
  "too_many", // the caller stored ORDERS_PER_MINUTE orders in the last minute
  "day_orders_full", // ORDERS_PER_DAY in the last 24 hours
  // his orders of the last 24 hours with their answers, and this one, would pass ORDER_BYTES_PER_DAY, an order whose
  // answer is due counting ANSWER_RESERVE_BYTES for it
  "day_bytes_full",
] as const;
/** What hub_invite_add answers. */
export const INVITE_OUTCOMES = [
  "added", // the earlier unused invites of that name are deleted
  "taken",
] as const;
/** What hub_join answers. */
export const JOIN_OUTCOMES = [
  "joined",
  "unknown", // no such invite, or used, or expired
  "taken", // a device of that name exists
] as const;
/** What hub_member_add answers. */
export const MEMBER_OUTCOMES = ["added", "updated", "name_taken"] as const;
export type OrderOutcome = (typeof ORDER_OUTCOMES)[number];
export type InviteOutcome = (typeof INVITE_OUTCOMES)[number];
export type JoinOutcome = (typeof JOIN_OUTCOMES)[number];
export type MemberOutcome = (typeof MEMBER_OUTCOMES)[number];

/** The database: reads, and every write of more than one row through one SQL function of the migration. */
export type Db = {
  member(userId: string): Promise<Member | null>;
  members(): Promise<ListedMember[]>;
  /** The member whose login has that email now, else the member added with it; null when none. */
  memberIdByEmail(email: string): Promise<string | null>;
  device(name: string): Promise<Device | null>;
  devices(): Promise<Device[]>;
  invite(tokenSha256: string): Promise<Invite | null>;
  userIdByEmail(email: string): Promise<string | null>;
  addOrder(order: NewOrder): Promise<OrderOutcome>;
  addInvite(by: string, tokenSha256: string, name: string, kinds: string[], exp: number): Promise<InviteOutcome>;
  /** Deletes the unused invites of that name; how many it deleted. */
  voidInvites(name: string): Promise<number>;
  join(tokenSha256: string, userId: string, nodeKey: string): Promise<JoinOutcome>;
  addMember(by: string, member: NewMember): Promise<MemberOutcome>;
  audit(actor: string, action: AuditAction, detail: Record<string, unknown>): Promise<void>;
};

/** Supabase Auth: the user of an access token (null when Auth does not take it), and its admin API. */
export type Auth = {
  user(accessToken: string): Promise<User | null>;
  createUser(email: string, password: string): Promise<{ id: string; email: string }>;
  deleteUser(id: string): Promise<void>;
};

export type Deps = {
  env: Env;
  db: Db;
  auth: Auth;
  nowMs: () => number;
  randomBytes: (length: number) => Uint8Array;
  log: (line: string) => void;
};

/** A refusal the caller gets as {"error": message} with this status. The message names no email. */
export class Refusal extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

const MAX_BODY_BYTES = 64 * 1024;
const MAX_ARGS_BYTES = 16 * 1024;
const ORDERS_PER_MINUTE = 60; // hub_order_add's limit, supabase/migrations/20261203140000_hub_limits.sql
// hub_order_add's limits per caller in the last 24 hours, supabase/migrations/20261203180000_hub_day_budget.sql
const ORDERS_PER_DAY = 500;
const ORDER_BYTES_PER_DAY = 12 * 1024 * 1024; // signed orders with their answers
const ANSWER_RESERVE_BYTES = 256 * 1024; // what an order counts while its answer is due (hub_answer_due, 930 s)
const MAX_EMAIL_CHARS = 254;
const HUB_KEY_PATTERN = /^[A-Za-z0-9_.-]{1,1024}$/; // a publishable key, or a legacy anon JWT
const SECOND_FACTOR_TEXT =
  "your login has a second factor, so the hub takes only a session that used it: log in again with your TOTP code";
const UNKNOWN_INVITE_TEXT = "the invite is unknown, used or expired: ask the owner for a new one";

// ---- the router

type Caller = { id: string; email: string | null; aal: string | null; owner: boolean; factorOK: boolean };
type Call = { caller: Caller; config: Config; body: Record<string, unknown>; note: string[] };
// none: /join, whose token is the credential; user: any logged-in user; owner: a HUB_OWNERS user.
type Route = { method: "GET" | "POST"; access: "none" | "user" | "owner"; run: (call: Call, deps: Deps) => Promise<unknown> };

const ROUTES: Record<string, Route> = {
  "/order": { method: "POST", access: "user", run: orderRoute },
  "/me": { method: "GET", access: "user", run: meRoute },
  "/devices/add": { method: "POST", access: "owner", run: deviceAddRoute },
  "/devices/remove": { method: "POST", access: "owner", run: deviceRemoveRoute },
  "/join": { method: "POST", access: "none", run: joinRoute },
  "/members/add": { method: "POST", access: "owner", run: memberAddRoute },
  "/members/remove": { method: "POST", access: "owner", run: memberRemoveRoute },
  "/members": { method: "GET", access: "owner", run: membersRoute },
};

const NO_CALLER: Caller = { id: "-", email: null, aal: null, owner: false, factorOK: false };

/** One request in, one response out, one log line without secrets, tokens, blobs or emails. */
export async function handle(request: Request, deps: Deps): Promise<Response> {
  const started = deps.nowMs();
  const line = { route: "?", user: "-", note: [] as string[] };
  let response: Response;
  try {
    response = json(200, await dispatch(request, deps, line));
  } catch (error) {
    response = failure(error, line.note);
  }
  const note = line.note.length > 0 ? " " + line.note.join(" ").slice(0, 300) : "";
  deps.log(`hub ${request.method} ${line.route} user=${line.user} -> ${response.status} in ${deps.nowMs() - started} ms${note}`);
  return response;
}

async function dispatch(request: Request, deps: Deps, line: { route: string; user: string; note: string[] }) {
  const path = routePath(request.url);
  line.route = path;
  const config = readConfig(deps.env);
  const route = Object.hasOwn(ROUTES, path) ? ROUTES[path] : undefined;
  if (route === undefined) {
    throw new Refusal(404, `no route ${echoed(path)}; the routes are ${Object.keys(ROUTES).join(" ")}`);
  }
  if (request.method !== route.method) throw new Refusal(405, `${path} takes ${route.method}`);
  const caller = route.access === "none" ? NO_CALLER : await authenticate(request, deps, config);
  if (caller !== NO_CALLER) line.user = `${caller.id} aal=${caller.aal ?? "-"}`;
  const call: Call = { caller, config, body: {}, note: line.note };
  try {
    // The same rule as the policies of hub_orders and hub_answers: session_meets_second_factor, in
    // 20261204090000_hub_second_factor_reads.sql.
    if (caller !== NO_CALLER && !caller.factorOK) throw new Refusal(403, SECOND_FACTOR_TEXT);
    if (route.access === "owner" && !caller.owner) throw new Refusal(403, `${path} is for the owner only`);
    if (route.method === "POST") call.body = await readBody(request);
    return await route.run(call, deps);
  } catch (error) {
    if (error instanceof Refusal && caller !== NO_CALLER) {
      // Best effort: a failed audit write goes to the log line, the refusal still goes out. The trigger
      // hub_audit_refusal_bound (20261203180000_hub_day_budget.sql) drops the rows past 60 per caller in the last
      // minute or 250 in the last 24 hours.
      await deps.db.audit(caller.id, "refuse", { route: path, status: error.status, reason: error.message })
        .catch((auditError) => line.note.push(`audit-write-failed: ${errorText(auditError)}`));
    }
    throw error;
  }
}

/** The path after the function's name: /hub/order, or /functions/v1/hub/order as the gateway URL has it. */
function routePath(url: string): string {
  const path = new URL(url).pathname.replace(/^\/functions\/v1(?=\/)/, "");
  return path.startsWith("/hub/") ? path.slice("/hub".length) : path;
}

/**
 * The caller: Auth checks the token (GET /auth/v1/user); only then is its payload read for the claim aal ("aal1", or
 * "aal2" after a second factor), which /auth/v1/user does not answer.
 */
async function authenticate(request: Request, deps: Deps, config: Config): Promise<Caller> {
  const match = /^Bearer (\S+)$/.exec(request.headers.get("authorization") ?? "");
  if (match === null) throw new Refusal(401, "no access token: log in with device-access login");
  const user = await deps.auth.user(match[1]);
  if (user === null) throw new Refusal(401, "the access token is not valid or has expired: log in again");
  const id = user.id.toLowerCase();
  const claims = jwtClaims(match[1]);
  if (claims === null || typeof claims.sub !== "string" || claims.sub.toLowerCase() !== id) {
    throw new Refusal(401, "the access token Auth took is not a JWT of that user: log in again");
  }
  const aal = typeof claims.aal === "string" ? claims.aal : null;
  return { id, email: user.email, aal, owner: config.owners.has(id), factorOK: aal === "aal2" || !user.verifiedFactor };
}

/** The length is checked before the body is read, as /join reads it without a session. */
async function readBody(request: Request): Promise<Record<string, unknown>> {
  const length = request.headers.get("content-length");
  if (length === null || !/^\d+$/.test(length) || Number(length) > MAX_BODY_BYTES) {
    throw new Refusal(400, `the body needs a Content-Length of at most ${MAX_BODY_BYTES} bytes`);
  }
  const text = await request.text();
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    throw new Refusal(400, "the body is not JSON");
  }
  if (!isObject(body)) throw new Refusal(400, "the body is not a JSON object");
  return body;
}

function failure(error: unknown, note: string[]): Response {
  if (error instanceof Refusal) {
    note.push(`refused: ${error.message}`);
    return json(error.status, { error: error.message });
  }
  if (error instanceof Misconfigured) {
    note.push(`misconfigured: ${error.message}`);
    return json(500, { error: `hub misconfigured: ${error.message}` });
  }
  note.push(`error: ${errorText(error)}`);
  return json(500, { error: "hub internal error; the function log has the cause" });
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

// ---- reading the body's fields

function check(problem: string | null): void {
  if (problem !== null) throw new Refusal(400, problem);
}

function nameField(body: Record<string, unknown>, field: string): string {
  const value = body[field];
  if (typeof value !== "string" || !NAME_PATTERN.test(value)) {
    throw new Refusal(400, `${field} is not a name of 1-64 letters, digits, _ or -`);
  }
  return value;
}

function emailField(body: Record<string, unknown>): string {
  const email = body.email;
  if (typeof email !== "string" || email.length > MAX_EMAIL_CHARS || !EMAIL_PATTERN.test(email)) {
    throw new Refusal(400, "email is not an email address");
  }
  return email.toLowerCase();
}

/** Who orders: the sender his orders carry, his member name (null for the owner) and his rule. */
type Orderer = { sender: string; memberName: string | null; rule: Rule };

/**
 * null for a login that is neither the owner nor a member. The owner flag goes first, so an owner who also has a
 * member row orders as the owner.
 */
async function ordererOf(caller: Caller, db: Db): Promise<Orderer | null> {
  if (caller.owner) return { sender: OWNER_SUB, memberName: null, rule: OWNER_RULE };
  const member = await db.member(caller.id);
  if (member === null) return null;
  return { sender: member.name, memberName: member.name, rule: { devices: member.devices, kinds: member.kinds } };
}

const nowS = (deps: Deps) => Math.floor(deps.nowMs() / 1000);

// ---- POST /order (a member or the owner)

async function orderRoute(call: Call, deps: Deps) {
  const deviceName = nameField(call.body, "device");
  const kind = call.body.kind;
  if (typeof kind !== "string" || !KINDS.includes(kind)) throw new Refusal(400, `kind is not one of ${KINDS.join(" ")}`);
  const args = call.body.args;
  if (!isObject(args)) throw new Refusal(400, "args is not a JSON object");
  if (utf8(JSON.stringify(args)).length > MAX_ARGS_BYTES) {
    throw new Refusal(400, `args is over ${MAX_ARGS_BYTES} bytes of JSON`);
  }
  const agent = call.body.agent === undefined || call.body.agent === null ? null : nameField(call.body, "agent");

  const orderer = await ordererOf(call.caller, deps.db);
  if (orderer === null) throw new Refusal(403, "you are not a member of this hub: ask the owner to add you");
  // The rule before the device, so a member does not learn which devices outside his rule exist.
  if (!ruleNamesDevice(orderer.rule, deviceName)) {
    throw new Refusal(403, `your rule does not name the device ${deviceName}`);
  }
  if (!orderer.rule.kinds.includes(kind)) throw new Refusal(403, `your rule does not allow ${kind}`);
  const device = await deps.db.device(deviceName);
  if (device === null) throw new Refusal(404, `no device ${deviceName}`);
  if (!device.kinds.includes(kind)) throw new Refusal(403, `the device ${deviceName} does not allow ${kind}`);

  const sub = agent === null ? orderer.sender : `${orderer.sender}/${agent}`;
  const orderId = hex(deps.randomBytes(16));
  const issuedAt = nowS(deps);
  const exp = issuedAt + ORDER_LIFE_S;
  const owner = await importSeed(call.config.ownerSeed);
  const signed = await signBlob(
    owner.privateKey,
    makeOrder({ orderId, sub, host: device.name, hostKey: device.nodeKey, kind, args, issuedAt, exp }),
  );
  const outcome = await deps.db.addOrder({
    by: call.caller.id,
    member: orderer.memberName,
    orderId,
    device: device.name,
    nodeKey: device.nodeKey,
    sub,
    kind,
    signed,
    exp,
  });
  if (outcome === "changed") throw new Refusal(403, "your rule or the device changed a moment ago: nothing was ordered");
  if (outcome === "too_many") {
    const text = `you placed ${ORDERS_PER_MINUTE} orders in the last minute, the most the hub takes: try again in a minute`;
    throw new Refusal(429, text);
  }
  if (outcome === "day_orders_full") {
    const text = `you placed ${ORDERS_PER_DAY} orders in the last 24 hours, the most the hub takes from one login; ` +
      "the share frees as those orders pass 24 hours: try again later";
    throw new Refusal(429, text);
  }
  if (outcome === "day_bytes_full") {
    const text = "with this order, your orders of the last 24 hours and their answers would pass " +
      `${ORDER_BYTES_PER_DAY / (1024 * 1024)} MiB, the most the hub keeps for one login; an order still waiting for ` +
      `its answer counts ${ANSWER_RESERVE_BYTES / 1024} KiB until it is answered or its answer is no longer due, so ` +
      "waiting for those answers frees room, and the share frees as the orders pass 24 hours: try again later";
    throw new Refusal(429, text);
  }
  call.note.push(`order=${orderId} device=${device.name} kind=${kind}`);
  return { order_id: orderId, exp, host_key: device.nodeKey, last_seen: device.lastSeen };
}

// ---- GET /me (anyone logged in)

async function meRoute(call: Call, deps: Deps) {
  const { caller } = call;
  const orderer = await ordererOf(caller, deps.db);
  const all = await deps.db.devices();
  const shown = orderer === null ? [] : all.filter((device) => ruleNamesDevice(orderer.rule, device.name));
  return {
    user_id: caller.id,
    email: caller.email,
    name: orderer?.sender ?? null,
    owner: caller.owner,
    aal: caller.aal,
    kinds: orderer?.rule.kinds ?? [],
    devices: shown.map((device) => ({
      name: device.name,
      node_key: device.nodeKey,
      kinds: device.kinds,
      last_seen: device.lastSeen,
      node_version: device.nodeVersion,
    })),
  };
}

// ---- POST /devices/add and /devices/remove (the owner)

async function deviceAddRoute(call: Call, deps: Deps) {
  const name = nameField(call.body, "name");
  check(kindsProblem(call.body.kinds));
  const kinds = call.body.kinds as string[];
  check(hubProblem(call.body.hub, call.config.supabaseUrl));
  const hub = call.body.hub as string;
  const hubKey = call.body.hub_key;
  if (typeof hubKey !== "string" || !HUB_KEY_PATTERN.test(hubKey)) throw new Refusal(400, "hub_key is not a publishable key");

  const token = b64(deps.randomBytes(32));
  const exp = nowS(deps) + INVITE_LIFE_S;
  const outcome = await deps.db.addInvite(call.caller.id, await sha256Hex(token), name, kinds, exp);
  if (outcome === "taken") throw new Refusal(409, `a device named ${name} exists: remove it first`);
  const owner = await importSeed(call.config.ownerSeed);
  const invite = await signBlob(
    owner.privateKey,
    makeInvite({ name, ownerKey: owner.publicKeyB64, hub, hubKey, token, kinds, exp }),
  );
  call.note.push(`device=${name}`);
  return { invite, exp };
}

/**
 * The unused invites of the name go first, so none joins under it later, also of a device that has not joined yet;
 * deleting the device's Auth user deletes its row and its orders and ends its sessions.
 */
async function deviceRemoveRoute(call: Call, deps: Deps) {
  const name = nameField(call.body, "name");
  const voided = await deps.db.voidInvites(name);
  const device = await deps.db.device(name);
  if (device === null && voided === 0) throw new Refusal(404, `no device ${name}`);
  if (device !== null) await deps.auth.deleteUser(device.userId);
  await deps.db.audit(call.caller.id, "device_remove", { name, user_id: device === null ? null : device.userId });
  call.note.push(`device=${name}`);
  return { removed: name };
}

// ---- POST /join (no session; the invite's token is the credential)

async function joinRoute(call: Call, deps: Deps) {
  const token = call.body.token;
  if (!isKey32(token)) throw new Refusal(400, "token is not b64 of 32 bytes");
  const nodeKey = call.body.node_key;
  if (!isKey32(nodeKey)) throw new Refusal(400, "node_key is not b64 of 32 bytes");
  const tokenSha256 = await sha256Hex(token);
  const invite = await deps.db.invite(tokenSha256);
  if (invite === null || invite.used || invite.exp <= nowS(deps)) throw new Refusal(401, UNKNOWN_INVITE_TEXT);

  const password = b64(deps.randomBytes(32));
  const user = await deps.auth.createUser(`device-${invite.name}-${hex(deps.randomBytes(4))}@devices.invalid`, password);
  // hub_join checks the invite again and marks it used together with the device's row.
  const outcome = await deps.db.join(tokenSha256, user.id, nodeKey);
  if (outcome !== "joined") {
    await deps.auth.deleteUser(user.id);
    if (outcome === "taken") throw new Refusal(409, `a device named ${invite.name} exists: the owner removes it first`);
    throw new Refusal(401, UNKNOWN_INVITE_TEXT);
  }
  call.note.push(`joined device=${invite.name} user=${user.id}`);
  return { name: invite.name, email: user.email, password };
}

// ---- POST /members/add, /members/remove and GET /members (the owner)

async function memberAddRoute(call: Call, deps: Deps) {
  const email = emailField(call.body);
  const name = nameField(call.body, "name");
  if (name.toLowerCase() === OWNER_SUB) {
    throw new Refusal(400, `name ${OWNER_SUB}, in any case, is the sender of the owner's orders: give the member another name`);
  }
  check(devicesProblem(call.body.devices));
  check(kindsProblem(call.body.kinds));
  const devices = call.body.devices as string[];
  const kinds = call.body.kinds as string[];
  const password = call.body.password;
  if (password !== undefined && (typeof password !== "string" || password.length < 8 || utf8(password).length > 72)) {
    throw new Refusal(400, "password is not 8 to 72 bytes");
  }

  // A member found by his row gets the new rule; else the email's Auth user, made with password (or a random one,
  // returned once) when missing, becomes a member.
  const memberId = await deps.db.memberIdByEmail(email);
  const member = memberId === null ? null : await deps.db.member(memberId);
  const loginId = await deps.db.userIdByEmail(email);
  if (member !== null && loginId !== null && loginId !== member.userId) {
    const next = `use the email member list shows for ${member.name}`;
    throw new Refusal(409, `the member ${member.name} was added with that email, which another login has now: ${next}`);
  }
  let userId = member === null ? loginId : member.userId;
  if (userId !== null && call.config.owners.has(userId)) {
    throw new Refusal(403, "that is an owner's user: an owner may use every device and takes no rule");
  }
  const created = userId === null;
  const generated = created && password === undefined ? b64(deps.randomBytes(32)) : null;
  if (userId === null) userId = (await deps.auth.createUser(email, (password as string | undefined) ?? generated!)).id;
  const outcome = await deps.db.addMember(call.caller.id, { userId, email, name, devices, kinds });
  if (outcome === "name_taken") {
    if (created) await deps.auth.deleteUser(userId);
    throw new Refusal(409, `the name ${name} is taken by another member`);
  }
  call.note.push(`member=${name} ${outcome}${created ? " user created" : ""}`);
  return { user_id: userId, email, name, ...(generated === null ? {} : { password: generated }) };
}

/** Deleting the member's Auth user deletes his row and his orders. */
async function memberRemoveRoute(call: Call, deps: Deps) {
  const email = emailField(call.body);
  const userId = await deps.db.memberIdByEmail(email);
  const member = userId === null ? null : await deps.db.member(userId);
  if (userId === null || member === null) throw new Refusal(404, "no member has that email");
  if (call.config.owners.has(userId)) throw new Refusal(403, "that is an owner's user: take it out of HUB_OWNERS first");
  await deps.auth.deleteUser(userId);
  await deps.db.audit(call.caller.id, "member_remove", { user_id: userId, name: member.name });
  call.note.push(`member=${member.name}`);
  return { removed: email };
}

/** email is the one the member's login has now; added_email, the one he was added with, only when it differs. */
async function membersRoute(_call: Call, deps: Deps) {
  return (await deps.db.members()).map((member) => {
    const email = member.loginEmail ?? member.email;
    return {
      email,
      name: member.name,
      devices: member.devices,
      kinds: member.kinds,
      added_at: member.addedAt,
      ...(email.toLowerCase() === member.email.toLowerCase() ? {} : { added_email: member.email }),
    };
  });
}
