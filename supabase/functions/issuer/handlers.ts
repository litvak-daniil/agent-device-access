// The issuer's HTTP contract (docs/design/supabase-issuer.md §3.3): one router, `handle(request, deps)`, over handlers
// that reach the world only through `deps` (env, db, auth, fetch, clock, random bytes, log), so the tests run them
// without a network. index.ts gives the real deps (deps.ts) on the Supabase Edge Runtime.
import {
  AGENT_PATTERN,
  ALL_DEVICES,
  buildRecord,
  DAY_S,
  EMAIL_PATTERN,
  hex,
  ID_PATTERN,
  IMPORT_EXP_AHEAD_S,
  importSeed,
  INVITE_MAX_S,
  isAllDevices,
  isObject,
  jwtClaims,
  key32,
  keyURL,
  KINDS,
  kindsProblem,
  makeInvite,
  makeToken,
  MAX_DAYS,
  MAX_DEVICES,
  MAX_EMAIL_CHARS,
  MAX_LISTED_BY_REVOKE,
  MAX_LIVE_PASSES_PER_USER,
  MAX_REVOKED_IN_RECORD,
  Misconfigured,
  NAME_PATTERN,
  ownerEntries,
  readConfig,
  signBlob,
  signedPacket,
  subBaseFromEmail,
  subFor,
  urlsProblem,
  verifiedTimestamp,
  VERSION,
} from "./lib.ts";
import type { Config, Env, HostEntry, OwnerKey } from "./lib.ts";

// ---- what the handlers need from the world

/** verifiedFactor: the user has a verified second factor, so his owner's calls need a session that used it (aal2). */
export type User = { id: string; email: string | null; verifiedFactor: boolean };
/** A member's rule: devices ["*"] is every device (ALL_DEVICES); mayAddDevices lets him add devices (design §3.11). */
export type Rule = { sub: string; devices: string[]; kinds: string[]; maxDays: number; mayAddDevices: boolean };
/** added: the devices he added (devices.added_by), which his rule covers too. */
export type CallerRule = Rule & { added: string[] };
export type Member = Rule & { email: string | null };
export type NewMember = {
  by: string;
  userId: string;
  userCreated: boolean;
  subBase: string;
  devices: string[];
  kinds: string[];
  maxDays: number;
  mayAddDevices: boolean;
};
/** A live pass the owner signed with `pass` for a member's name (<sub> or <sub>_<agent>); member remove names it. */
export type OwnerPass = { jti: string; sub: string; exp: number };
/**
 * Step 1 of member remove (issuer_member_remove): the rule and the devices the member added are gone; what step 2 has
 * to do (live: his live passes; listed: his revoked passes still listed), and the owner's passes for his name. found:
 * the email names a user or a pass.
 */
export type MemberRemoval = {
  found: boolean;
  ruleDeleted: boolean;
  devicesRemoved: string[];
  live: number;
  listed: number;
  ownerPasses: OwnerPass[];
};
/** Step 2 of member remove and of a narrowed member add (issuer_revoke_member). */
export type MemberRevocation =
  | { outcome: "nothing" } // nothing to revoke and none of his revoked passes listed: nothing stored
  // left: released passes the owner record had no room for; they stay valid until their exp.
  | { outcome: "revoked"; revoked: string[]; left: LivePass[]; revSeq: number; timestampUs: number; jtis: string[] }
  | { outcome: "too_many"; count: number; limit: number; live: LivePass[] }; // nothing stored
export type Device = { name: string; nodeKey: string };
export type NewPass = {
  userId: string;
  email: string | null;
  jti: string;
  sub: string;
  senderKey: string;
  hosts: HostEntry[];
  kinds: string[];
  days: number;
  exp: number;
  via: "owner" | "rule";
};
/** no_rule, outside_rule: the rule, read again under the user's lock, is gone or no longer covers the pass. */
export type GrantOutcome = "granted" | "too_many_passes" | "no_rule" | "outside_rule";
export type RevokeOutcome =
  | { outcome: "revoked"; revSeq: number; timestampUs: number; jtis: string[] }
  // A revoke that adds a jti stops at MAX_LISTED_BY_REVOKE listed (design §3.12.3).
  | { outcome: "too_many"; count: number; limit: number }
  | { outcome: "unknown" }
  | { outcome: "not_yours" };
export type ImportOutcome =
  | {
    outcome: "imported";
    applied: boolean;
    revSeq: number;
    timestampUs: number;
    revokedStored: number;
    passesStored: number;
  }
  | { outcome: "too_many"; count: number; limit: number };
export type OwnerRecordState = { revSeq: number; timestampUs: number };
/** A pass of the user that is neither revoked nor expired: its jti and exp (unix seconds). */
export type LivePass = { jti: string; exp: number };
/** key_taken: another name holds the node key (holder, for the owner); full: MAX_DEVICES are registered. */
export type DeviceOutcome =
  | { outcome: "stored" }
  | { outcome: "taken"; retired: boolean } // a name held with another key, or a key retired from another's device
  | { outcome: "key_taken"; holder: string | null }
  | { outcome: "full" };

/**
 * The database, through the SQL functions of supabase/migrations/ (one transaction each); revoke_and_next, issuer_import
 * and the member functions are the ones of *_issuer_rules_only.sql, issuer_grant and issuer_release of
 * *_issuer_own_devices_release.sql.
 */
export type Db = {
  rule(userId: string): Promise<CallerRule | null>;
  devices(names: string[]): Promise<Device[]>;
  /** null: no such pass; userId null: a pass or a revocation imported from the owner's Mac (the owner's). */
  passOwner(jti: string): Promise<{ userId: string | null } | null>;
  /** The owner record state last stored (owner_record). */
  ownerRecord(): Promise<OwnerRecordState>;
  /** Via "rule": the rule read again under the user's lock must cover it, and the cap counts passes not via "owner". */
  grant(pass: NewPass): Promise<GrantOutcome>;
  /** byOwner: an ISSUER_ADMINS user with a second factor; anyone else revokes only his own pass. */
  revokeAndNext(jti: string, by: string, byOwner: boolean): Promise<RevokeOutcome>;
  /** The user's own pass no longer counts as live; released or revoked before is "released" too. */
  release(jti: string, by: string): Promise<"released" | "not_yours">;
  /** The owner registers or re-pins a device; a re-pin with another key makes it the owner's. */
  upsertDevice(by: string, name: string, nodeKey: string): Promise<DeviceOutcome>;
  importOwnerRecord(
    by: string,
    revSeq: number,
    timestampUs: number,
    revoked: Record<string, number>,
    passes: Record<string, number>,
  ): Promise<ImportOutcome>;
  audit(userId: string, action: "refuse" | "publish" | "sign_invite", detail: Record<string, unknown>): Promise<void>;
  // ---- the member flow (design §3.11, §3.12)
  /** Every registered device, by name. */
  allDevices(): Promise<Device[]>;
  /** The Auth user of the email (any case), or null. */
  userIdByEmail(email: string): Promise<string | null>;
  /**
   * Writes the rule; a new one gets the first free sub of subBase, subBase-2, ...; an existing one keeps its sub.
   * uncovered: the member's live passes (not via "owner") the rule as written does not cover.
   */
  addMember(member: NewMember): Promise<{ outcome: "added" | "updated"; sub: string; uncovered: number }>;
  members(): Promise<Member[]>;
  /** The user's passes neither revoked nor released that expire after nowS, the first to expire first. */
  livePasses(userId: string, nowS: number): Promise<LivePass[]>;
  /** Step 1 of member remove: the rule and the member's devices; userId null when the Auth user is gone. */
  removeMember(by: string, userId: string | null, email: string): Promise<MemberRemoval>;
  /**
   * Step 2: revokes the member's live passes his rule does not cover (all without a rule); remove (member remove) may
   * list up to 24, into the places kept for it, a narrowed rule up to 16 as every other revoke.
   */
  revokeMember(by: string, userId: string | null, email: string, remove: boolean): Promise<MemberRevocation>;
  /** A member's device: a new name with a new key, or the same name with the same key. */
  addDevice(by: string, name: string, nodeKey: string): Promise<DeviceOutcome>;
  /** byOwner removes any device; anyone else only one he added with addDevice. */
  removeDevice(by: string, name: string, byOwner: boolean): Promise<"removed" | "unknown" | "not_yours">;
};

/**
 * Supabase Auth: the user an access token belongs to, or null when the token is not (or no longer) valid; and, with
 * the secret key, its admin API's new user: confirmed, no password, the id it answers.
 */
export type Auth = { user(accessToken: string): Promise<User | null>; createUser(email: string): Promise<string> };

export type Deps = {
  env: Env;
  db: Db;
  auth: Auth;
  fetch: (url: string, init: RequestInit) => Promise<Response>; // the gateways
  nowMs: () => number;
  randomBytes: (length: number) => Uint8Array;
  log: (line: string) => void;
};

/**
 * A refusal the caller gets as {"error": message} with this status; fields go into the same answer (what was done
 * before the step that refused, as member remove says it). The message reaches the log line: it names no email.
 */
export class Refusal extends Error {
  status: number;
  fields: Record<string, unknown>;
  constructor(status: number, message: string, fields: Record<string, unknown> = {}) {
    super(message);
    this.status = status;
    this.fields = fields;
  }
}

const MAX_BODY_CHARS = 64 * 1024;
const FULL_TEXT = `${MAX_DEVICES} devices are registered, the most one pass names: remove one first (device-access remove)`;
const MAX_BODY_BYTES = 3 * MAX_BODY_CHARS; // a JavaScript character is at most 3 bytes of UTF-8
const GATEWAY_TIMEOUT_MS = 10_000; // each PUT and GET to a gateway

// The refusals whose text the design fixes (§3.8.2, §3.8.4, §3.12); SECOND_FACTOR_TEXT goes to a user with a verified
// factor who calls from a session that did not use it (§3.11).
const SECOND_FACTOR_TEXT =
  "the owner's commands need a second factor: run device-access mfa enroll, then log in again";
// A pass comes only from the caller's rule (§3.12.1); the refusal names the command that would widen it. The email is
// the caller's own, written as a placeholder: the text reaches the log line, which names no email.
const NO_RULE_TEXT =
  "you have no rule in this group, so no pass: ask the owner to add you with device-access member add <your email>";
const RULE_CHANGED_TEXT = "your rule changed while the pass was being signed: run the command again";
/** A revoke that would list more than MAX_LISTED_BY_REVOKE (design §3.12.3): the same text for the owner and users. */
const revokeFullText = (count: number, limit: number) =>
  `the owner record has no room for this revoke: ${count} revoked passes would be listed, over the ${limit} a revoke ` +
  `may list (one record holds ${MAX_REVOKED_IN_RECORD}; the other ${MAX_REVOKED_IN_RECORD - limit} are kept for ` +
  "device-access member remove); a place frees a day after a listed pass expires; nothing was stored";
/**
 * The 409 of a grant at the cap (§3.9): when a place frees by itself, the exp of the user's first live pass to expire
 * (null when none was live by the time it was read), and how to free one now. Every machine the user logged in on holds
 * passes of its own key, whose jtis the user does not know here; `logout` there releases them (cli/logout.go).
 */
const tooManyPassesText = (firstExp: number | null) =>
  `you hold ${MAX_LIVE_PASSES_PER_USER} live passes, the most one user may hold: ` +
  (firstExp === null
    ? "one of them ran out or was revoked a moment ago, so request again; "
    : `the first of them expires at ${utcText(firstExp)} and frees a place; `) +
  "device-access logout on a machine you no longer use releases the passes it holds and frees their places now";
const boardNewerText = (timestampUs: number) =>
  `the board holds an owner record newer than the issuer's (timestamp ${timestampUs}): import the state of the Mac ` +
  "that published it with device-access import";
const unknownPassText = (jti: string) =>
  `${jti} is not a pass this issuer granted or imported; a pass granted on the Mac after device-access import is ` +
  "unknown to the issuer until device-access import runs again";

type Call = {
  user: User;
  admin: boolean; // in ISSUER_ADMINS
  // The second factor is optional and enforced once enrolled (design §3.11): a user with a verified factor calls the
  // owner's routes, and a member's adding of devices, only from a session that used it (aal "aal2"); one without any
  // verified factor from any session.
  factorOK: boolean;
  byOwner: boolean; // admin and factorOK: the owner; requireOwner says which lacks
  config: Config;
  owner: OwnerKey;
  body: Record<string, unknown>;
  note: string[]; // what the log line says about the call: jti, request id, refusal; never a secret, a pass or an email
};

// user: any user of the project; owner: requireOwner; adder: the owner or a member who may add devices (requireAdder).
type Access = "user" | "owner" | "adder";
type Route = { method: "GET" | "POST"; access: Access; run: (call: Call, deps: Deps) => Promise<Response> };

const ROUTES: Record<string, Route> = {
  "/owner-key": { method: "GET", access: "user", run: ownerKeyRoute },
  "/me": { method: "GET", access: "user", run: meRoute },
  "/pass": { method: "POST", access: "user", run: passRoute },
  "/revoke": { method: "POST", access: "user", run: revokeRoute },
  "/release": { method: "POST", access: "user", run: releaseRoute },
  "/sign-invite": { method: "POST", access: "adder", run: signInviteRoute },
  "/devices": { method: "POST", access: "adder", run: devicesRoute },
  "/device-remove": { method: "POST", access: "adder", run: deviceRemoveRoute },
  "/import": { method: "POST", access: "owner", run: importRoute },
  "/members": { method: "GET", access: "owner", run: membersRoute },
  "/member-add": { method: "POST", access: "owner", run: memberAddRoute },
  "/member-remove": { method: "POST", access: "owner", run: memberRemoveRoute },
};

// ---- the router

/** One request in, one response out, one log line without secrets, tokens or pass blobs. */
export async function handle(request: Request, deps: Deps): Promise<Response> {
  const started = deps.nowMs();
  const line = { route: "?", user: "-", note: [] as string[] };
  let response: Response;
  try {
    response = await dispatch(request, deps, line);
  } catch (error) {
    response = failure(error, line.note);
  }
  const note = line.note.length > 0 ? " " + shortText(line.note.join(" ")) : ""; // a refusal may quote the input
  deps.log(
    `issuer ${request.method} ${line.route} user=${line.user} -> ${response.status} in ${deps.nowMs() - started} ms${note}`,
  );
  return response;
}

async function dispatch(request: Request, deps: Deps, line: { route: string; user: string; note: string[] }) {
  const config = readConfig(deps.env);
  const path = routePath(request.url);
  line.route = path;
  const route = Object.hasOwn(ROUTES, path) ? ROUTES[path] : undefined;
  if (route === undefined) throw new Refusal(404, `no route ${path}; the routes are ${Object.keys(ROUTES).join(" ")}`);
  if (request.method !== route.method) throw new Refusal(405, `${path} takes ${route.method}`);
  const { user, aal } = await authenticate(request, deps);
  line.user = `${user.id} aal=${aal ?? "-"}`;
  const owner = await importSeed(config.ownerSeed);
  const admin = config.admins.has(user.id);
  const factorOK = aal === "aal2" || !user.verifiedFactor;
  const call: Call = { user, admin, factorOK, byOwner: admin && factorOK, config, owner, body: {}, note: line.note };
  try {
    if (route.access === "owner") requireOwner(call, `${path} is for the owner (ISSUER_ADMINS) only`);
    if (route.access === "adder") await requireAdder(call, deps, path);
    if (route.method === "POST") call.body = await readBody(request);
    return await route.run(call, deps);
  } catch (error) {
    if (error instanceof Refusal) {
      const reason = shortText(error.message);
      await auditBestEffort(call, deps, "refuse", { route: path, status: error.status, reason });
    }
    throw error;
  }
}

/**
 * The owner's rule, in this order: an ISSUER_ADMINS user (else 403 notAdminText), with a session that used his second
 * factor when he has a verified one (§3.11).
 */
function requireOwner(call: Call, notAdminText: string): void {
  if (!call.admin) throw new Refusal(403, notAdminText);
  if (!call.factorOK) throw new Refusal(403, SECOND_FACTOR_TEXT);
}

/** Adding and removing devices: the owner, or a member whose rule says may_add_devices; the factor rule alike. */
async function requireAdder(call: Call, deps: Deps, path: string): Promise<void> {
  if (!call.admin) {
    const rule = await deps.db.rule(call.user.id);
    if (rule === null || !rule.mayAddDevices) {
      throw new Refusal(403, `${path} is for the owner and for the members who may add devices`);
    }
  }
  if (!call.factorOK) throw new Refusal(403, SECOND_FACTOR_TEXT);
}

/** The path after the function's name: /issuer/pass, or /functions/v1/issuer/pass as the gateway URL has it. */
function routePath(url: string): string {
  const path = new URL(url).pathname.replace(/^\/functions\/v1(?=\/)/, "");
  return path.startsWith("/issuer/") ? path.slice("/issuer".length) : path;
}

/**
 * The caller and the assurance level of his session. Auth checks the token (GET /auth/v1/user); only then is its
 * payload decoded for the claim `aal` ("aal1", or "aal2" after a second factor), which /auth/v1/user does not answer.
 */
async function authenticate(request: Request, deps: Deps): Promise<{ user: User; aal: string | null }> {
  const match = /^Bearer (\S+)$/.exec(request.headers.get("authorization") ?? "");
  if (match === null) throw new Refusal(401, "no access token: log in with device-access login");
  const user = await deps.auth.user(match[1]);
  if (user === null) throw new Refusal(401, "the access token is not valid or has expired: log in again");
  const id = user.id.toLowerCase();
  const claims = jwtClaims(match[1]);
  if (claims === null || typeof claims.sub !== "string" || claims.sub.toLowerCase() !== id) {
    throw new Refusal(401, "the access token Auth took is not a JWT of that user: log in again");
  }
  return { user: { ...user, id }, aal: typeof claims.aal === "string" ? claims.aal : null };
}

async function readBody(request: Request): Promise<Record<string, unknown>> {
  if (!(request.headers.get("content-type") ?? "").toLowerCase().startsWith("application/json")) {
    throw new Refusal(415, "send the body as Content-Type: application/json");
  }
  // A declared length over the limit is refused before the body is read; a body without one (chunked) after.
  const declared = Number(request.headers.get("content-length") ?? "0");
  if (declared > MAX_BODY_BYTES) throw new Refusal(413, `the body is over ${MAX_BODY_CHARS} characters`);
  const text = await request.text();
  if (text.length > MAX_BODY_CHARS) throw new Refusal(413, `the body is over ${MAX_BODY_CHARS} characters`);
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    throw new Refusal(400, "the body is not JSON");
  }
  if (!isObject(body)) throw new Refusal(400, "the body is not a JSON object");
  return body;
}

/** Refusals and publications are audited best-effort: a failed write goes to the log line, the answer still goes out. */
async function auditBestEffort(
  call: Call,
  deps: Deps,
  action: "refuse" | "publish",
  detail: Record<string, unknown>,
): Promise<void> {
  try {
    await deps.db.audit(call.user.id, action, detail);
  } catch (error) {
    call.note.push(`audit-write-failed: ${errorText(error)}`);
  }
}

function failure(error: unknown, note: string[]): Response {
  if (error instanceof Refusal) {
    note.push(`refused: ${error.message}`);
    return json(error.status, { ...error.fields, error: error.message });
  }
  if (error instanceof Misconfigured) {
    note.push(`misconfigured: ${error.message}`);
    return json(500, { error: `issuer misconfigured: ${error.message}` });
  }
  note.push(`error: ${errorText(error)}`);
  return json(500, { error: "issuer internal error; the function log has the cause" });
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

// ---- GET /owner-key (any user)

async function ownerKeyRoute(call: Call): Promise<Response> {
  return json(200, { owner_key: call.owner.publicKeyB64 });
}

// ---- GET /me (any user): what the caller may do, for the CLI's pass by rule, `status` and `devices` (design §3.11)

/**
 * The caller's email, whether he is in ISSUER_ADMINS, his rule (null without one), `registered`: the registered devices
 * his rule covers now (the ones he added too), with their node keys (none without a rule, the owner alike),
 * `all_devices` for the owner only (every registered device, for `devices`), and `live`: the jtis of his passes that are
 * neither revoked, released nor expired.
 * The CLI checks a pass from the issuer against `live` and `registered` before an order (design §3.12.5).
 */
async function meRoute(call: Call, deps: Deps): Promise<Response> {
  const rule = await deps.db.rule(call.user.id);
  const all = sortedDevices(await deps.db.allDevices());
  const live = await deps.db.livePasses(call.user.id, Math.floor(deps.nowMs() / 1000));
  const shown = (devices: Device[]) => devices.map((device) => ({ name: device.name, node_key: device.nodeKey }));
  return json(200, {
    email: call.user.email,
    admin: call.admin,
    rule: rule === null ? null : ruleJSON(rule),
    registered: rule === null ? [] : shown(all.filter((device) => covers(rule, device.name))),
    ...(call.admin ? { all_devices: shown(all) } : {}),
    live: live.map((pass) => pass.jti),
  });
}

function ruleJSON(rule: Rule) {
  return {
    sub: rule.sub,
    devices: rule.devices,
    kinds: rule.kinds,
    max_days: rule.maxDays,
    may_add_devices: rule.mayAddDevices,
  };
}

/** The rule names the device, or every device, or its member added the device (issuer_rule_covers). */
function covers(rule: CallerRule, device: string): boolean {
  return isAllDevices(rule.devices) || rule.devices.includes(device) || rule.added.includes(device);
}

function sortedDevices(devices: Device[]): Device[] {
  return [...devices].sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
}

// ---- POST /pass

type PassInput = {
  senderKey: string;
  devices: string[];
  kinds: string[];
  days: number;
  agent: string | null;
  sub: string | null;
};

/**
 * A pass comes from the caller's rule, or from the owner naming the sub (his own `pass`); nothing waits (design §3.12.1).
 * A user's request outside his rule is a 403 naming the `member add` that would widen it; a device the rule does not
 * name gets that same answer whether it is registered or not, so a member learns nothing of other devices.
 */
async function passRoute(call: Call, deps: Deps): Promise<Response> {
  const asked = passInput(call.body);
  if (asked.sub !== null) {
    requireOwner(call, "only the owner names sub; a user's sub comes from the user's rule");
    const hosts = isAllDevices(asked.devices) ? await allHosts(deps) : await hostsFor(asked.devices, deps);
    return await grant(call, deps, { ...asked, devices: hosts.map((host) => host.name) }, hosts, asked.sub, "owner");
  }
  const rule = await deps.db.rule(call.user.id);
  if (rule === null) throw new Refusal(403, NO_RULE_TEXT);
  const outside = outsideRule(rule, asked);
  if (outside !== null) throw new Refusal(403, outside);
  // A request for "*" is every registered device the rule covers (design §3.11.4).
  const hosts = isAllDevices(asked.devices) ? await ruleHosts(rule, deps) : await hostsFor(asked.devices, deps);
  const input = { ...asked, devices: hosts.map((host) => host.name) };
  return await grant(call, deps, input, hosts, subFor(rule.sub, input.agent), "rule");
}

/**
 * What of the request the rule does not cover, with the `member add` that would cover it, or null: every named device
 * (any for a rule of "*"; a request for "*" is cut to the rule), every kind, and at most max_days. The suggested command
 * repeats the whole rule widened, because member add writes every field it is given or its default.
 */
function outsideRule(rule: CallerRule, asked: PassInput): string | null {
  const devices = isAllDevices(asked.devices) ? [] : asked.devices.filter((device) => !covers(rule, device));
  const kinds = asked.kinds.filter((kind) => !rule.kinds.includes(kind));
  const parts = [
    ...devices.map((device) => `the device ${device}`),
    ...kinds.map((kind) => `the kind ${kind}`),
    ...(asked.days > rule.maxDays ? [`${asked.days} days (your rule gives up to ${rule.maxDays})`] : []),
  ];
  if (parts.length === 0) return null;
  const wantedDevices = isAllDevices(rule.devices) ? "all" : [...new Set([...rule.devices, ...devices])].join(",");
  const wantedKinds = KINDS.filter((kind) => rule.kinds.includes(kind) || kinds.includes(kind)).join(",");
  const widen = `device-access member add <your email> --devices ${wantedDevices} --kinds ${wantedKinds} ` +
    `--days ${Math.max(rule.maxDays, asked.days)}${rule.mayAddDevices ? "" : " --no-add"}`;
  return `${parts.join(", ")}: outside your rule; a pass comes only from your rule, so ask the owner to widen it: ${widen}`;
}

function passInput(body: Record<string, unknown>): PassInput {
  onlyFields(body, ["sender_key", "devices", "kinds", "days"], ["agent", "sub"]);
  if (key32(body.sender_key) === null) throw new Refusal(400, "sender_key is not b64 of a 32-byte public key");
  const devices = devicesInput(body.devices);
  const kinds = kindsInput(body.kinds);
  const days = daysInput(body.days, "days");
  const agent = body.agent ?? null;
  if (agent !== null && (typeof agent !== "string" || !AGENT_PATTERN.test(agent))) {
    throw new Refusal(400, "agent is 1-23 letters, digits or -");
  }
  const sub = body.sub ?? null;
  if (sub !== null && (typeof sub !== "string" || !NAME_PATTERN.test(sub))) {
    throw new Refusal(400, "sub is not a name: 1-64 letters, digits, - or _");
  }
  if (sub !== null && agent !== null) throw new Refusal(400, "give sub or agent, not both: sub is the whole name");
  const senderKey = body.sender_key as string;
  return { senderKey, devices, kinds, days, agent: agent as string | null, sub: sub as string | null };
}

/** A list of 1 to MAX_DEVICES device names, none twice, or exactly ["*"]; else a 400. */
function devicesInput(devices: unknown): string[] {
  if (!Array.isArray(devices) || devices.length === 0 || devices.length > MAX_DEVICES) {
    throw new Refusal(400, `devices is not a list of 1 to ${MAX_DEVICES} names, or ["${ALL_DEVICES}"]`);
  }
  if (isAllDevices(devices)) return devices;
  for (const device of devices) {
    if (typeof device !== "string" || !NAME_PATTERN.test(device)) {
      throw new Refusal(
        400,
        `the device ${JSON.stringify(device)} is not a name: 1-64 letters, digits, - or _ (or "${ALL_DEVICES}" alone)`,
      );
    }
  }
  if (new Set(devices).size !== devices.length) throw new Refusal(400, "a device is named twice");
  return devices as string[];
}

/** A name of NAME_PATTERN; else a 400 that names the field (what). */
function nameInput(value: unknown, what: string): string {
  if (typeof value !== "string" || !NAME_PATTERN.test(value)) {
    throw new Refusal(400, `${what} is not 1-64 letters, digits, - or _`);
  }
  return value;
}

/** Kinds of wire.CheckKinds, none twice; else a 400 with kindsProblem's reason after prefix. */
function kindsInput(value: unknown, prefix = ""): string[] {
  const problem = kindsProblem(value);
  if (problem !== null) throw new Refusal(400, prefix + problem);
  return value as string[];
}

/** A whole number of days from 1 to MAX_DAYS; else a 400 that names the field (what). */
function daysInput(value: unknown, what: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1 || value > MAX_DAYS) {
    throw new Refusal(400, `${what} is a whole number from 1 to ${MAX_DAYS}`);
  }
  return value;
}

/** Every registered device, by name: what a request for "*" names. None is a 404, more than one pass names a 400. */
async function allHosts(deps: Deps): Promise<HostEntry[]> {
  const devices = sortedDevices(await deps.db.allDevices());
  if (devices.length === 0) throw new Refusal(404, "no device is registered yet: device-access add registers one");
  if (devices.length > MAX_DEVICES) {
    throw new Refusal(
      400,
      `${devices.length} devices are registered, more than the ${MAX_DEVICES} one pass names: name the devices you need`,
    );
  }
  return devices.map((device) => ({ name: device.name, key: device.nodeKey }));
}

/** Every device named, with the node key pinned for it; an unknown one is a 404 before any rule is read. */
async function hostsFor(names: string[], deps: Deps): Promise<HostEntry[]> {
  const known = new Map((await deps.db.devices(names)).map((device) => [device.name, device.nodeKey]));
  const unknown = names.filter((name) => !known.has(name));
  if (unknown.length > 0) {
    throw new Refusal(404, `unknown device ${unknown.join(", ")}: the owner registers a device with device-access add`);
  }
  return names.map((name) => ({ name, key: known.get(name) as string }));
}

/** Every registered device the rule covers, by name: a request for "*"; none is a 404, more than one pass names a 400. */
async function ruleHosts(rule: CallerRule, deps: Deps): Promise<HostEntry[]> {
  if (isAllDevices(rule.devices)) return await allHosts(deps);
  const devices = sortedDevices(await deps.db.devices([...new Set([...rule.devices, ...rule.added])]));
  if (devices.length === 0) throw new Refusal(404, "no device your rule names is registered yet");
  return devices.map((device) => ({ name: device.name, key: device.nodeKey }));
}

/**
 * Sign the pass, record it with its audit row, and only then return it. A grant via "rule" is checked again in the
 * database under the user's lock: the rule may have changed or gone since it was read here (no_rule, outside_rule).
 */
async function grant(
  call: Call,
  deps: Deps,
  input: PassInput,
  hosts: HostEntry[],
  sub: string,
  via: NewPass["via"],
): Promise<Response> {
  const exp = Math.floor(deps.nowMs() / 1000) + input.days * DAY_S;
  const jti = hex(deps.randomBytes(16));
  const token = makeToken({ sub, senderKey: input.senderKey, hosts, kinds: input.kinds, exp, jti });
  const blob = await signBlob(call.owner.privateKey, token);
  const outcome = await deps.db.grant({
    userId: call.user.id,
    email: call.user.email,
    jti,
    sub,
    senderKey: input.senderKey,
    hosts,
    kinds: input.kinds,
    days: input.days,
    exp,
    via,
  });
  if (outcome === "no_rule" || outcome === "outside_rule") throw new Refusal(409, RULE_CHANGED_TEXT);
  if (outcome === "too_many_passes") {
    const live = await deps.db.livePasses(call.user.id, Math.floor(deps.nowMs() / 1000));
    throw new Refusal(409, tooManyPassesText(live.length === 0 ? null : live[0].exp));
  }
  call.note.push(`jti=${jti} via=${via}`);
  return json(200, { pass: blob, jti, exp, sub, via });
}

// ---- POST /revoke

type GatewayResult = { gateway: string; status: number; detail: string };
/** One gateway's answer to GET <gateway>/<owner key>: status 0 is no answer; timestampUs only for a verified record. */
type BoardRead = { gateway: string; status: number; timestampUs: number | null; detail: string };

/**
 * The owner revokes any pass, a user his own (design §3.3.5), in this order:
 * 1. Who: a pass that is not the caller's needs the owner (requireOwner's factor rule, §3.11).
 * 2. One writer (§3.8.2): checkBoard, before anything is stored.
 * 3. revoke_and_next stores the next state (§3.12.3: a revoke that adds a jti stops at 16 listed, for the owner and
 *    users alike; the last 8 places are member remove's).
 * 4. publishState: through every gateway, then read back (§3.8.3).
 */
async function revokeRoute(call: Call, deps: Deps): Promise<Response> {
  onlyFields(call.body, ["jti"]);
  const jti = call.body.jti;
  if (typeof jti !== "string" || !ID_PATTERN.test(jti)) {
    throw new Refusal(400, "jti is not a pass id (32 lowercase hex characters)");
  }
  call.note.push(`jti=${jti}`);
  const holder = await deps.db.passOwner(jti);
  const own = holder !== null && holder.userId === call.user.id;
  // A user gets the same answer for another user's pass, an imported one and a missing one.
  if (holder === null || (!own && !call.admin)) {
    throw new Refusal(404, call.admin ? unknownPassText(jti) : `${jti} is not a pass of yours`);
  }
  // Another's pass, so the caller is an admin here: the owner's rule asks only the factor rule.
  if (!own && !call.byOwner) throw new Refusal(403, SECOND_FACTOR_TEXT);

  const board = await checkBoard(call, deps, `revoke ${jti} again`);
  const state = await deps.db.revokeAndNext(jti, call.user.id, call.byOwner);
  if (state.outcome === "unknown") throw new Refusal(404, `${jti} is not a pass this issuer granted or imported`);
  if (state.outcome === "not_yours") throw new Refusal(404, `${jti} is not a pass of yours`);
  if (state.outcome === "too_many") throw new Refusal(409, revokeFullText(state.count, state.limit));
  return await publishState(call, deps, state, board, `revoke ${jti} again to publish it`, { jti }, {});
}

// ---- POST /release (a user, his own pass): logout's; nothing is published, so a leaked pass still needs a revoke

async function releaseRoute(call: Call, deps: Deps): Promise<Response> {
  onlyFields(call.body, ["jti"]);
  const jti = call.body.jti;
  if (typeof jti !== "string" || !ID_PATTERN.test(jti)) {
    throw new Refusal(400, "jti is not a pass id (32 lowercase hex characters)");
  }
  call.note.push(`jti=${jti}`);
  if (await deps.db.release(jti, call.user.id) === "not_yours") throw new Refusal(404, `${jti} is not a pass of yours`);
  return json(200, { released: jti });
}

/**
 * One writer (§3.8.2), before anything is stored: read the board; no answer from any gateway is a 502, a verified
 * owner record newer than the stored state another writer's (the Mac), a 409. The board is read before the stored
 * state, so a record this issuer published meanwhile is already in the state read after it and is never taken for
 * another writer's. again: what to run to try again. Returns what each gateway served, for the audit.
 */
async function checkBoard(call: Call, deps: Deps, again: string): Promise<BoardRead[]> {
  const board = await readBoard(call, deps);
  call.note.push(`board=${board.map(boardText).join(",")}`);
  if (!board.some(answered)) {
    throw new Refusal(
      502,
      `no gateway answered the read of the owner record${gatewayDetails(call, board)}; nothing was stored or ` +
        `published: ${again}`,
    );
  }
  const newest = newestOf(board);
  const stored = await deps.db.ownerRecord();
  if (newest !== null && newest > stored.timestampUs) throw new Refusal(409, boardNewerText(newest));
  return board;
}

/**
 * Publish the owner record of a state just stored, through every gateway, then read it back (§3.8.3). The newest
 * verified record served decides, and a gateway that answered the PUT 409 counts through the record it serves: one
 * newer than the new state is this issuer's own later revoke when the stored state reached it, 200 (revoke_and_next
 * built that record under the row lock after this state was stored, so it lists these jtis); else another writer's,
 * 409, the state stays stored and nothing more is published. With nothing newer: 502 when no gateway took it or none
 * serves it. republish: what publishes the stored state again. audited: what the publish row says the call was;
 * answered: fields the answer carries besides the publication's.
 */
async function publishState(
  call: Call,
  deps: Deps,
  state: { revSeq: number; timestampUs: number; jtis: string[] },
  board: BoardRead[] | null,
  republish: string,
  audited: Record<string, unknown>,
  answered: Record<string, unknown>,
): Promise<Response> {
  const jtis = [...state.jtis].sort();
  const record = buildRecord(call.owner.publicKey, ownerEntries(state.revSeq, jtis));
  const payload = await signedPacket(call.owner.privateKey, state.timestampUs, record);
  const results = await Promise.all(
    call.config.gateways.map((gateway) => putRecord(deps, gateway, keyURL(gateway, call.owner.publicKey), payload)),
  );
  const readBack = await readBoard(call, deps);
  // Each gateway's answer goes to the owner only; a user gets the outcome (review: no gateway internals for users).
  const answer = {
    ...answered,
    rev_seq: state.revSeq,
    timestamp_us: state.timestampUs,
    ...(call.admin
      ? { results, read_back: readBack.map((read) => ({ gateway: read.gateway, timestamp_us: read.timestampUs })) }
      : {}),
  };
  // The audit keeps each gateway's whole answer, before (board) and after (read_back) the PUT.
  await auditBestEffort(call, deps, "publish", {
    ...audited,
    by_owner: call.byOwner,
    rev_seq: state.revSeq,
    timestamp_us: state.timestampUs,
    results,
    board,
    read_back: readBack,
  });
  const taken = results.filter((result) => result.status >= 200 && result.status < 300).length;
  const served = readBack.filter((read) => read.timestampUs === state.timestampUs).length;
  call.note.push(`rev_seq=${state.revSeq} gateways=${taken}/${results.length} read_back=${served}/${readBack.length}`);
  const newer = newestOf(readBack);
  if (newer !== null && newer > state.timestampUs) {
    const stored = await deps.db.ownerRecord();
    call.note.push(`read_back_newer=${newer} stored=${stored.timestampUs}`);
    if (stored.timestampUs < newer) return json(409, { error: boardNewerText(newer), ...answer });
    return json(200, answer);
  }
  const storedHint = `rev_seq ${state.revSeq} is stored: ${republish}`;
  if (taken === 0) return json(502, { error: `no gateway took the owner record; ${storedHint}`, ...answer });
  if (served === 0) {
    const why = `published but not read back: no gateway serves timestamp ${state.timestampUs}` +
      gatewayDetails(call, readBack);
    return json(502, { error: `${why}; ${storedHint}`, ...answer });
  }
  return json(200, answer);
}

/** What each gateway answered, " (...)", for the owner; "" for anyone else. */
function gatewayDetails(call: Call, reads: BoardRead[]): string {
  return call.admin ? ` (${reads.map(boardDetail).join("; ")})` : "";
}

/**
 * One call to a gateway: its status and body, or status 0 with why no answer came (the error, short). A 3xx is an
 * answer like a refusal (CONTRACT.md Board 2, E26); each call waits at most GATEWAY_TIMEOUT_MS.
 */
async function gatewayFetch(
  deps: Deps,
  url: string,
  init: { method: "GET" | "PUT"; body?: Uint8Array },
): Promise<{ status: number; body: Uint8Array; failure: string }> {
  try {
    const response = await deps.fetch(url, { ...init, redirect: "manual", signal: AbortSignal.timeout(GATEWAY_TIMEOUT_MS) });
    return { status: response.status, body: new Uint8Array(await response.arrayBuffer()), failure: "" };
  } catch (error) {
    return { status: 0, body: new Uint8Array(), failure: shortText(errorText(error)) };
  }
}

async function putRecord(deps: Deps, gateway: string, url: string, payload: Uint8Array): Promise<GatewayResult> {
  const answer = await gatewayFetch(deps, url, { method: "PUT", body: payload });
  if (answer.status === 0) return { gateway, status: 0, detail: answer.failure };
  const ok = answer.status >= 200 && answer.status < 300; // Response.ok
  return { gateway, status: answer.status, detail: ok ? "" : shortText(new TextDecoder().decode(answer.body)) };
}

/** The owner record each gateway serves (CONTRACT.md Board 3: every reader reads every gateway, checks the signature). */
function readBoard(call: Call, deps: Deps): Promise<BoardRead[]> {
  return Promise.all(
    call.config.gateways.map((gateway) => getRecord(deps, gateway, keyURL(gateway, call.owner.publicKey), call.owner)),
  );
}

async function getRecord(deps: Deps, gateway: string, url: string, owner: OwnerKey): Promise<BoardRead> {
  const answer = await gatewayFetch(deps, url, { method: "GET" });
  if (answer.status === 0) return { gateway, status: 0, timestampUs: null, detail: answer.failure };
  if (answer.status === 404) return { gateway, status: 404, timestampUs: null, detail: "no record" };
  if (answer.status !== 200) {
    return { gateway, status: answer.status, timestampUs: null, detail: shortText(new TextDecoder().decode(answer.body)) };
  }
  try {
    return { gateway, status: 200, timestampUs: await verifiedTimestamp(owner.publicKey, answer.body), detail: "" };
  } catch (error) {
    return { gateway, status: 200, timestampUs: null, detail: `not taken: ${errorText(error)}` };
  }
}

/** A gateway answered the read: it served a verified record, or said it holds none (404). */
function answered(read: BoardRead): boolean {
  return read.timestampUs !== null || read.status === 404;
}

function newestOf(reads: BoardRead[]): number | null {
  const timestamps = reads.flatMap((read) => read.timestampUs === null ? [] : [read.timestampUs]);
  return timestamps.length === 0 ? null : Math.max(...timestamps);
}

function boardText(read: BoardRead): string {
  return read.timestampUs !== null ? String(read.timestampUs) : read.status === 404 ? "none" : `fail(${read.status})`;
}

function boardDetail(read: BoardRead): string {
  const what = read.timestampUs !== null ? `timestamp ${read.timestampUs}` : read.detail;
  return `${read.gateway}: ${read.status} ${what}`.trim();
}

// ---- POST /sign-invite (the owner): the one payload the CLI builds, signed after the checks of §3.3.6

const INVITE_FIELDS = ["v", "typ", "name", "owner_key", "invite_seed", "gateways", "relays", "kinds", "exp"];

async function signInviteRoute(call: Call, deps: Deps): Promise<Response> {
  onlyFields(call.body, ["invite"]);
  const invite = call.body.invite;
  if (!isObject(invite)) throw new Refusal(400, "invite is not a JSON object");
  onlyFields(invite, INVITE_FIELDS, [], "invite.");
  if (invite.v !== VERSION || invite.typ !== "invite") throw new Refusal(400, "this is not an invite of contract v3");
  if (invite.owner_key !== call.owner.publicKeyB64) {
    throw new Refusal(400, "the invite's owner_key is not the issuer's owner key (GET /owner-key)");
  }
  const name = nameInput(invite.name, "the invite's name");
  if (key32(invite.invite_seed) === null) throw new Refusal(400, "the invite's invite_seed is not b64 of 32 bytes");
  const urlsError = urlsProblem("the invite's gateways", invite.gateways, ["http://", "https://"]) ??
    urlsProblem("the invite's relays", invite.relays, ["ws://", "wss://"]);
  if (urlsError !== null) throw new Refusal(400, urlsError);
  const kinds = kindsInput(invite.kinds, "the invite: ");
  const now = Math.floor(deps.nowMs() / 1000);
  const exp = invite.exp;
  if (typeof exp !== "number" || !Number.isInteger(exp) || exp <= now || exp > now + INVITE_MAX_S) {
    throw new Refusal(400, "the invite's exp is not a time within the next 7 days");
  }
  // A member adds new devices only: POST /devices would refuse him another key under a name the issuer holds. A new
  // name when MAX_DEVICES are registered would be refused there too, after the device joined: refused here first.
  const held = (await deps.db.devices([name])).length > 0;
  if (!call.admin && held) throw new Refusal(409, `a device named ${name} is registered already: pick another name`);
  if (!held && (await deps.db.allDevices()).length >= MAX_DEVICES) throw new Refusal(409, FULL_TEXT);
  const blob = await signBlob(
    call.owner.privateKey,
    makeInvite({
      name,
      ownerKey: call.owner.publicKeyB64, // checked equal above
      inviteSeed: invite.invite_seed as string,
      gateways: invite.gateways as string[],
      relays: invite.relays as string[],
      kinds,
      exp,
    }),
  );
  // Audited before the blob leaves; the invite seed (a secret until the device enrolls) is not in the row.
  await deps.db.audit(call.user.id, "sign_invite", { name, kinds, exp, by_owner: call.admin });
  call.note.push(`invite=${name}`);
  return json(200, { blob });
}

// ---- POST /devices and /device-remove (the owner, or a member who may add devices: requireAdder)

/**
 * The owner registers or re-pins a device. A member registers a new device only: a name the issuer holds keeps its
 * node key, so a member cannot point the passes of a device he did not add at a node of his own.
 */
async function devicesRoute(call: Call, deps: Deps): Promise<Response> {
  onlyFields(call.body, ["name", "key"]);
  const name = nameInput(call.body.name, "name");
  const key = call.body.key;
  if (key32(key) === null) throw new Refusal(400, "key is not b64 of a 32-byte node key");
  const stored = call.admin
    ? await deps.db.upsertDevice(call.user.id, name, key as string)
    : await deps.db.addDevice(call.user.id, name, key as string);
  switch (stored.outcome) {
    case "taken":
      throw new Refusal(
        409,
        stored.retired
          ? "that node key was registered before: only the owner re-pins a device"
          : `${name} is registered with another node key: only the owner re-pins a device`,
      );
    case "key_taken": {
      const holder = call.admin && stored.holder !== null ? ` (${stored.holder})` : "";
      throw new Refusal(
        409,
        `that node key is registered under another name${holder}: one device, one name; remove the other first`,
      );
    }
    case "full":
      throw new Refusal(409, FULL_TEXT);
  }
  call.note.push(`device=${name}`);
  return json(200, { ok: true });
}

/**
 * Takes a device off the issuer's list: no new pass names it. A pass already granted is not revoked and keeps working
 * on the device until it expires; the device runs until `device-access uninstall` on it. The owner removes any
 * device, a member only one he added.
 */
async function deviceRemoveRoute(call: Call, deps: Deps): Promise<Response> {
  onlyFields(call.body, ["name"]);
  const name = nameInput(call.body.name, "name");
  const outcome = await deps.db.removeDevice(call.user.id, name, call.admin);
  if (outcome === "unknown") throw new Refusal(404, `no device ${name} is registered`);
  if (outcome === "not_yours") throw new Refusal(403, `${name} was not added by you: only the owner removes it`);
  call.note.push(`device-removed=${name}`);
  return json(200, { removed: name });
}

// ---- GET /members, POST /member-add, POST /member-remove (the owner): the rules table is the list of members

async function membersRoute(_call: Call, deps: Deps): Promise<Response> {
  const members = await deps.db.members();
  return json(200, { members: members.map((member) => ({ email: member.email, ...ruleJSON(member) })) });
}

/**
 * A member: the Auth user of the email, created through Auth's admin API when there is none (confirmed, without a
 * password: he signs in with Google or GitHub under that verified email, which Auth links to this user), and his rule.
 * When the rule as written no longer covers some of his live passes (a narrowed rule), they are revoked in one owner
 * record (revokeMemberPasses); his CLI gets a pass by the new rule on the next command. Each step is safe to repeat.
 */
async function memberAddRoute(call: Call, deps: Deps): Promise<Response> {
  onlyFields(call.body, ["email", "devices", "kinds", "max_days", "may_add_devices"]);
  const email = emailInput(call.body.email);
  const devices = devicesInput(call.body.devices);
  const kinds = kindsInput(call.body.kinds);
  const maxDays = daysInput(call.body.max_days, "max_days");
  const mayAddDevices = call.body.may_add_devices;
  if (typeof mayAddDevices !== "boolean") throw new Refusal(400, "may_add_devices is true or false");
  if (!isAllDevices(devices)) await hostsFor(devices, deps); // a rule names registered devices only (404)

  let userId = await deps.db.userIdByEmail(email);
  const userCreated = userId === null;
  if (userId === null) userId = await deps.auth.createUser(email);
  const added = await deps.db.addMember({
    by: call.user.id,
    userId,
    userCreated,
    subBase: subBaseFromEmail(email),
    devices,
    kinds,
    maxDays,
    mayAddDevices,
  });
  call.note.push(`member=${userId} ${added.outcome} uncovered=${added.uncovered}`);
  const answered = {
    email,
    user_id: userId,
    user_created: userCreated,
    rule: added.outcome,
    sub: added.sub,
    devices,
    kinds,
    max_days: maxDays,
    may_add_devices: mayAddDevices,
  };
  if (added.uncovered === 0) return json(200, { ...answered, revoked: [] });
  return await revokeMemberPasses(call, deps, userId, email, answered, {
    remove: false,
    notYet: `the rule is written; ${added.uncovered} live passes wider than it are not revoked yet`,
    again: "run the same device-access member add again",
    // Run again, member add finds them revoked and publishes nothing; revoking one of them again republishes.
    republish: (revoked) => `run device-access revoke ${revoked[0]} to publish it`,
  });
}

/**
 * The member's rule is deleted and the devices he added leave the list (issuer_member_remove), with nothing published
 * and no room needed in the owner record: from here no pass is granted to him. Then his live passes are revoked in one
 * owner record (revokeMemberPasses), into the places kept for it. A member remove that stored that record but did not
 * publish it publishes it when run again: his revoked passes are still listed. A member whose Auth user was deleted in
 * the dashboard is found by the email kept on his passes. The owner's passes for the member's name (his `pass`) are
 * named in the answer, not revoked: they are the owner's, and may serve another purpose.
 */
async function memberRemoveRoute(call: Call, deps: Deps): Promise<Response> {
  onlyFields(call.body, ["email"]);
  const email = emailInput(call.body.email);
  const userId = await deps.db.userIdByEmail(email);
  const removal = await deps.db.removeMember(call.user.id, userId, email);
  // The refusal text reaches the log line, so it names no email.
  if (!removal.found) throw new Refusal(404, "no user and no pass of this project has that email");
  call.note.push(`member=${userId ?? "-"} rule_deleted=${removal.ruleDeleted} live=${removal.live}`);
  const answered = {
    email,
    rule_deleted: removal.ruleDeleted,
    devices_removed: removal.devicesRemoved,
    owner_passes: removal.ownerPasses,
  };
  if (removal.live === 0 && removal.listed === 0) return json(200, { ...answered, revoked: [] });
  return await revokeMemberPasses(call, deps, userId, email, answered, {
    remove: true,
    notYet: "the rule is deleted; the member's live passes are not revoked yet",
    again: "run the same device-access member remove again",
    republish: () => "run the same device-access member remove again to publish it",
  });
}

/**
 * Step 2 of member remove and of a narrowed member add (design §3.12.4): the board check (one writer, nothing stored on
 * a refusal), issuer_revoke_member (the member's live passes his rule does not cover, all without a rule; a member
 * remove into at most 24 listed, a narrowed rule 16), and the publication. Every answer carries `answered`, what step 1
 * did; a refusal says it in notYet.
 */
async function revokeMemberPasses(
  call: Call,
  deps: Deps,
  userId: string | null,
  email: string,
  answered: Record<string, unknown>,
  texts: { remove: boolean; notYet: string; again: string; republish: (revoked: string[]) => string },
): Promise<Response> {
  let board: BoardRead[];
  try {
    board = await checkBoard(call, deps, texts.again);
  } catch (error) {
    if (error instanceof Refusal) {
      throw new Refusal(error.status, `${texts.notYet}: ${error.message}`, { ...answered, revoked: [] });
    }
    throw error;
  }
  const state = await deps.db.revokeMember(call.user.id, userId, email, texts.remove);
  if (state.outcome === "nothing") return json(200, { ...answered, revoked: [] });
  if (state.outcome === "too_many") {
    // too_many lists more than the record holds, which only live passes added to the listed ones can make.
    const last = state.live.length === 0 ? "" : `, the last ${utcText(Math.max(...state.live.map((pass) => pass.exp)))}`;
    const why = texts.remove
      ? "another member remove's passes, or this member's released ones, take the places kept for it"
      : `a narrowed rule stops at ${MAX_LISTED_BY_REVOKE}, as every revoke but member remove`;
    throw new Refusal(
      409,
      `${texts.notYet}: they do not fit the owner record now (${state.count} would be listed, at most ${state.limit}; ` +
        `${why}): each stays valid until its exp${last}; ${texts.again} once a listed pass has left the record (a day ` +
        "after it expires)",
      { ...answered, revoked: [], not_revoked: state.live },
    );
  }
  return await publishState(
    call,
    deps,
    state,
    board,
    texts.republish(state.revoked),
    { member: userId, revoked: state.revoked },
    { ...answered, revoked: state.revoked, not_revoked: state.left },
  );
}

/** An email: trimmed, in lowercase, at most MAX_EMAIL_CHARS, one "@" with a dot after it; else a 400. */
function emailInput(value: unknown): string {
  const email = typeof value === "string" ? value.trim().toLowerCase() : "";
  if (email.length > MAX_EMAIL_CHARS || !EMAIL_PATTERN.test(email)) throw new Refusal(400, "email is not an email address");
  return email;
}

// ---- POST /import (the owner, for an owner key that already signed records: before any rule, supabase/README.md)

/**
 * The Mac's state (design §3.8.5): its owner record (rev_seq, timestamp_us, revoked jti -> exp) and its ledger of
 * granted passes (passes jti -> exp), which become imported passes that only the owner revokes. Every jti is 32
 * lowercase hex and every exp a whole number in (0, now + 31 days]; issuer_import checks the same again and answers
 * too_many, storing nothing, when more than 16 revocations would be listed after the import (design §3.12.3).
 */
async function importRoute(call: Call, deps: Deps): Promise<Response> {
  onlyFields(call.body, ["rev_seq", "timestamp_us", "revoked", "passes"]);
  const { rev_seq: revSeq, timestamp_us: timestampUs } = call.body;
  if (!isCount(revSeq)) throw new Refusal(400, "rev_seq is not a whole number of at least 0");
  if (!isCount(timestampUs)) throw new Refusal(400, "timestamp_us is not a whole number of at least 0");
  const nowS = Math.floor(deps.nowMs() / 1000);
  const revoked = importedExps("revoked", call.body.revoked, nowS);
  const passes = importedExps("passes", call.body.passes, nowS);
  const outcome = await deps.db.importOwnerRecord(call.user.id, revSeq, timestampUs, revoked, passes);
  if (outcome.outcome === "too_many") {
    throw new Refusal(
      409,
      `after the import ${outcome.count} unexpired revoked passes would be listed, over the ${outcome.limit} an ` +
        `import may list (one record holds ${MAX_REVOKED_IN_RECORD}; the other ` +
        `${MAX_REVOKED_IN_RECORD - outcome.limit} are kept for device-access member remove); nothing was stored`,
    );
  }
  call.note.push(`import applied=${outcome.applied} rev_seq=${outcome.revSeq}`);
  return json(200, {
    applied: outcome.applied,
    rev_seq: outcome.revSeq,
    timestamp_us: outcome.timestampUs,
    revoked_stored: outcome.revokedStored,
    passes_stored: outcome.passesStored,
  });
}

/** {jti: exp} with every jti a pass id and every exp a whole number in (0, now + 31 days]; else a 400 naming it. */
function importedExps(field: string, value: unknown, nowS: number): Record<string, number> {
  if (!isObject(value)) throw new Refusal(400, `${field} is not an object {jti: exp}`);
  for (const [jti, exp] of Object.entries(value)) {
    if (!ID_PATTERN.test(jti)) {
      throw new Refusal(400, `${field}: ${JSON.stringify(jti)} is not a pass id (32 lowercase hex)`);
    }
    if (!isCount(exp) || exp === 0 || exp > nowS + IMPORT_EXP_AHEAD_S) {
      throw new Refusal(
        400,
        `${field} ${jti}: the exp ${JSON.stringify(exp)} is not a time in seconds within ` +
          `${IMPORT_EXP_AHEAD_S / DAY_S} days from now`,
      );
    }
  }
  return value as Record<string, number>;
}

// ---- small helpers

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

/** Unknown fields and missing required ones are a 400, never ignored. */
function onlyFields(body: Record<string, unknown>, required: string[], optional: string[] = [], prefix = ""): void {
  for (const key of Object.keys(body)) {
    if (!required.includes(key) && !optional.includes(key)) {
      throw new Refusal(400, `unknown field ${JSON.stringify(prefix + key)}`);
    }
  }
  for (const key of required) {
    if (!Object.hasOwn(body, key)) throw new Refusal(400, `missing field ${JSON.stringify(prefix + key)}`);
  }
}

/** Unix seconds as "2026-12-01 10:15:40 UTC". */
function utcText(seconds: number): string {
  return new Date(seconds * 1000).toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
}

function shortText(text: string): string {
  const trimmed = text.trim();
  return trimmed.length > 200 ? trimmed.slice(0, 200) + "..." : trimmed;
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
