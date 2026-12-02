// The real dependencies of the handlers: Supabase Auth and PostgREST over plain fetch, with the service key the Edge
// Runtime provides (SUPABASE_SECRET_KEYS, sent as `apikey` only: "Send publishable and secret keys on the apikey
// header, not on Authorization: Bearer", https://supabase.com/docs/guides/api/api-keys). No Deno global here, so the
// tests load this file in Node with a fake fetch.
import { supabaseAccess } from "./lib.ts";
import type { Env } from "./lib.ts";
import type {
  Auth,
  Db,
  Deps,
  Device,
  DeviceOutcome,
  LivePass,
  Member,
  OwnerPass,
  OwnerRecordState,
  Rule,
  User,
} from "./handlers.ts";

type Fetch = (url: string, init: RequestInit) => Promise<Response>;

const UPSTREAM_TIMEOUT_MS = 10_000;

/** The handlers' deps on the Edge Runtime. The env is read per call; handle() checks it before any of these runs. */
export function realDeps(env: Env, fetchFn: Fetch, log: (line: string) => void): Deps {
  return {
    env,
    db: postgrestDb(env, fetchFn),
    auth: supabaseAuth(env, fetchFn),
    fetch: fetchFn,
    nowMs: () => Date.now(),
    randomBytes: (length) => crypto.getRandomValues(new Uint8Array(length)),
    log,
  };
}

/**
 * One call to the project (${SUPABASE_URL}<path>) with the service key as apikey and UPSTREAM_TIMEOUT_MS: the status
 * and the body's text, whatever the status; each caller says what a status means.
 */
async function supabaseFetch(
  env: Env,
  fetchFn: Fetch,
  path: string,
  init: { method?: "GET" | "POST"; headers: Record<string, string>; body?: string },
): Promise<{ status: number; ok: boolean; text: string }> {
  const { supabaseUrl, serviceKey } = supabaseAccess(env);
  const response = await fetchFn(`${supabaseUrl}${path}`, {
    ...init,
    headers: { apikey: serviceKey, ...init.headers },
    signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
  });
  return { status: response.status, ok: response.ok, text: await response.text() };
}

/**
 * GET /auth/v1/user with the caller's access token: 200 is the user; 401 or 403 is a token Auth does not take. The
 * user's factors come with it (supabase/auth at 0725a1d, internal/models/user.go `Factors []Factor
 * json:"factors,omitempty"`, loaded with the user; internal/models/factor.go status "verified" or "unverified").
 * POST /auth/v1/admin/users {email, email_confirm: true} with the secret key as apikey makes a confirmed user (the same
 * call tests/flow/test_issuer.py makes for its users); without a password Auth gives him a random one
 * (internal/api/admin.go adminUserCreate), which nobody knows.
 */
export function supabaseAuth(env: Env, fetchFn: Fetch): Auth {
  return {
    async user(accessToken: string): Promise<User | null> {
      const response = await supabaseFetch(env, fetchFn, "/auth/v1/user", {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      const text = response.text;
      if (response.status === 401 || response.status === 403) return null;
      if (!response.ok) throw new Error(`GET /auth/v1/user answered ${response.status}: ${text.slice(0, 200)}`);
      const body = JSON.parse(text);
      if (typeof body?.id !== "string") throw new Error("GET /auth/v1/user answered without a user id");
      const factors = body.factors ?? [];
      if (!Array.isArray(factors)) throw new Error("GET /auth/v1/user answered factors is not a list");
      return {
        id: body.id,
        email: typeof body.email === "string" ? body.email : null,
        verifiedFactor: factors.some((factor) => factor?.status === "verified"),
      };
    },
    async createUser(email: string): Promise<string> {
      const response = await supabaseFetch(env, fetchFn, "/auth/v1/admin/users", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, email_confirm: true }),
      });
      if (!response.ok) {
        throw new Error(`POST /auth/v1/admin/users answered ${response.status}: ${response.text.slice(0, 200)}`);
      }
      const body = JSON.parse(response.text);
      if (typeof body?.id !== "string") throw new Error("POST /auth/v1/admin/users answered without a user id");
      return body.id;
    },
  };
}

/** The database through PostgREST: reads by GET, every write through one SQL function (one transaction). */
export function postgrestDb(env: Env, fetchFn: Fetch): Db {
  async function rest(method: "GET" | "POST", path: string, body?: unknown): Promise<unknown> {
    const response = await supabaseFetch(env, fetchFn, `/rest/v1/${path}`, {
      method,
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = response.text;
    if (!response.ok) {
      throw new Error(`${method} /rest/v1/${path.split("?")[0]} answered ${response.status}: ${text.slice(0, 300)}`);
    }
    return text === "" ? null : JSON.parse(text);
  }
  const rpc = (name: string, args: Record<string, unknown>) => rest("POST", `rpc/${name}`, args);
  const eq = (value: string) => "eq." + encodeURIComponent(value);

  return {
    async rule(userId) {
      const rows = await rest(
        "GET",
        `rules?select=sub,devices,kinds,max_days,may_add_devices&user_id=${eq(userId)}`,
      ) as RuleRow[];
      if (rows.length === 0) return null;
      const added = await rest("GET", `devices?select=name&added_by=${eq(userId)}&order=name.asc`) as Array<
        { name: string }
      >;
      return { ...ruleOf(rows[0]), added: added.map((row) => row.name) };
    },
    async devices(names) {
      const list = encodeURIComponent(`(${names.join(",")})`); // names match wire.NamePattern: no comma or quote
      const rows = await rest("GET", `devices?select=name,node_key&name=in.${list}`) as DeviceRow[];
      return rows.map(deviceOf);
    },
    async passOwner(jti) {
      const passes = await rest("GET", `passes?select=user_id&jti=${eq(jti)}`) as Array<{ user_id: string }>;
      if (passes.length > 0) return { userId: passes[0].user_id };
      const importedPasses = await rest("GET", `imported_passes?select=jti&jti=${eq(jti)}`) as unknown[];
      if (importedPasses.length > 0) return { userId: null };
      const imported = await rest("GET", `imported_revocations?select=jti&jti=${eq(jti)}`) as unknown[];
      return imported.length > 0 ? { userId: null } : null;
    },
    async ownerRecord() {
      const rows = await rest("GET", "owner_record?select=rev_seq,timestamp_us&id=eq.1") as Array<
        { rev_seq: number; timestamp_us: number }
      >;
      if (rows.length !== 1) throw new Error(`owner_record has ${rows.length} rows with id 1; the migration makes one`);
      return { revSeq: rows[0].rev_seq, timestampUs: rows[0].timestamp_us } satisfies OwnerRecordState;
    },
    async grant(pass) {
      const answer = await rpc("issuer_grant", {
        p_user_id: pass.userId,
        p_email: pass.email,
        p_jti: pass.jti,
        p_sub: pass.sub,
        p_sender_key: pass.senderKey,
        p_hosts: pass.hosts,
        p_kinds: pass.kinds,
        p_days: pass.days,
        p_exp: pass.exp,
        p_via: pass.via,
      }) as SqlAnswer;
      return outcomeOf("issuer_grant", answer, ["granted", "too_many_passes", "no_rule", "outside_rule"]);
    },
    async revokeAndNext(jti, by, byOwner) {
      const answer = await rpc("revoke_and_next", { p_jti: jti, p_by: by, p_by_owner: byOwner }) as SqlAnswer;
      const outcome = outcomeOf("revoke_and_next", answer, ["revoked", "too_many", "unknown", "not_yours"]);
      if (outcome === "revoked") {
        return {
          outcome,
          revSeq: answer.rev_seq as number,
          timestampUs: answer.timestamp_us as number,
          jtis: answer.jtis as string[],
        };
      }
      if (outcome === "too_many") return { outcome, count: answer.count as number, limit: answer.limit as number };
      return { outcome };
    },
    async release(jti, by) {
      const answer = await rpc("issuer_release", { p_jti: jti, p_by: by }) as SqlAnswer;
      return outcomeOf("issuer_release", answer, ["released", "not_yours"]);
    },
    async upsertDevice(by, name, nodeKey) {
      const answer = await rpc("issuer_upsert_device", { p_by: by, p_name: name, p_key: nodeKey }) as SqlAnswer;
      return deviceOutcome("issuer_upsert_device", answer, ["stored", "key_taken", "full"]);
    },
    async importOwnerRecord(by, revSeq, timestampUs, revoked, passes) {
      const answer = await rpc("issuer_import", {
        p_by: by,
        p_rev_seq: revSeq,
        p_timestamp_us: timestampUs,
        p_revoked: revoked,
        p_passes: passes,
      }) as SqlAnswer;
      const outcome = outcomeOf("issuer_import", answer, ["imported", "too_many"]);
      if (outcome === "too_many") return { outcome, count: answer.count as number, limit: answer.limit as number };
      return {
        outcome,
        applied: answer.applied as boolean,
        revSeq: answer.rev_seq as number,
        timestampUs: answer.timestamp_us as number,
        revokedStored: answer.revoked_stored as number,
        passesStored: answer.passes_stored as number,
      };
    },
    async audit(userId, action, detail) {
      await rpc("issuer_audit", { p_user_id: userId, p_action: action, p_detail: detail });
    },
    // ---- the member flow: migration *_issuer_lab_members.sql
    async allDevices() {
      const rows = await rest("GET", "devices?select=name,node_key&order=name.asc") as DeviceRow[];
      return rows.map(deviceOf);
    },
    async userIdByEmail(email) {
      return await rpc("issuer_user_id", { p_email: email }) as string | null;
    },
    async addMember(member) {
      const answer = await rpc("issuer_member_add", {
        p_by: member.by,
        p_user_id: member.userId,
        p_user_created: member.userCreated,
        p_sub_base: member.subBase,
        p_devices: member.devices,
        p_kinds: member.kinds,
        p_max_days: member.maxDays,
        p_may_add_devices: member.mayAddDevices,
      }) as SqlAnswer;
      const outcome = outcomeOf("issuer_member_add", answer, ["added", "updated"]);
      return { outcome, sub: answer.sub as string, uncovered: answer.uncovered as number };
    },
    async members() {
      const rows = await rpc("issuer_members", {}) as Array<RuleRow & { email: string | null }>;
      return rows.map((row) => ({ email: row.email, ...ruleOf(row) }) satisfies Member);
    },
    async livePasses(userId, nowS) {
      const rows = await rest(
        "GET",
        `passes?select=jti,exp&user_id=${eq(userId)}&revoked_at=is.null&released_at=is.null&exp=gt.${nowS}` +
          "&order=exp.asc,jti.asc",
      ) as LivePass[];
      return rows.map((row) => ({ jti: row.jti, exp: row.exp }));
    },
    async removeMember(by, userId, email) {
      const answer = await rpc("issuer_member_remove", { p_by: by, p_user_id: userId, p_email: email }) as SqlAnswer;
      outcomeOf("issuer_member_remove", answer, ["removed"]);
      return {
        found: answer.found as boolean,
        ruleDeleted: answer.rule_deleted as boolean,
        devicesRemoved: answer.devices_removed as string[],
        live: answer.live as number,
        listed: answer.listed as number,
        ownerPasses: answer.owner_passes as OwnerPass[],
      };
    },
    async revokeMember(by, userId, email, remove) {
      const answer = await rpc("issuer_revoke_member", {
        p_by: by,
        p_user_id: userId,
        p_email: email,
        p_remove: remove,
      }) as SqlAnswer;
      const outcome = outcomeOf("issuer_revoke_member", answer, ["nothing", "revoked", "too_many"]);
      if (outcome === "nothing") return { outcome };
      if (outcome === "too_many") {
        return { outcome, count: answer.count as number, limit: answer.limit as number, live: answer.live as LivePass[] };
      }
      return {
        outcome,
        revoked: answer.revoked as string[],
        left: answer.left as LivePass[],
        revSeq: answer.rev_seq as number,
        timestampUs: answer.timestamp_us as number,
        jtis: answer.jtis as string[],
      };
    },
    async addDevice(by, name, nodeKey) {
      const answer = await rpc("issuer_add_device", { p_by: by, p_name: name, p_key: nodeKey }) as SqlAnswer;
      return deviceOutcome("issuer_add_device", answer, ["stored", "taken", "key_taken", "full"]);
    },
    async removeDevice(by, name, byOwner) {
      const answer = await rpc("issuer_remove_device", { p_by: by, p_name: name, p_by_owner: byOwner }) as SqlAnswer;
      return outcomeOf("issuer_remove_device", answer, ["removed", "unknown", "not_yours"]);
    },
  };
}

/** A SQL function's JSON answer: its outcome and that outcome's fields, as the migration writes them. */
type SqlAnswer = { outcome: string; [field: string]: unknown };

/** The answer's outcome, when it is one of outcomes; any other is an Error (a 500), never taken for one of them. */
function outcomeOf<const Outcome extends string>(sqlFunction: string, answer: SqlAnswer, outcomes: Outcome[]): Outcome {
  const outcome = outcomes.find((known) => known === answer.outcome);
  if (outcome === undefined) throw new Error(`${sqlFunction} answered the outcome ${JSON.stringify(answer.outcome)}`);
  return outcome;
}

/** A device function's answer; key_taken names the device that holds the key when the SQL says (the owner's call). */
function deviceOutcome(
  sqlFunction: string,
  answer: SqlAnswer,
  outcomes: Array<DeviceOutcome["outcome"]>,
): DeviceOutcome {
  const outcome = outcomeOf(sqlFunction, answer, outcomes);
  if (outcome === "key_taken") return { outcome, holder: typeof answer.name === "string" ? answer.name : null };
  if (outcome === "taken") return { outcome, retired: answer.retired === true };
  return { outcome };
}

type DeviceRow = { name: string; node_key: string };

function deviceOf(row: DeviceRow): Device {
  return { name: row.name, nodeKey: row.node_key };
}

type RuleRow = { sub: string; devices: string[]; kinds: string[]; max_days: number; may_add_devices: boolean };

function ruleOf(row: RuleRow): Rule {
  return {
    sub: row.sub,
    devices: row.devices,
    kinds: row.kinds,
    maxDays: row.max_days,
    mayAddDevices: row.may_add_devices,
  } satisfies Rule;
}
