// The real dependencies of the handlers: Supabase Auth and PostgREST over plain fetch, with the service key the Edge
// Runtime provides (SUPABASE_SECRET_KEYS, sent as `apikey` only: "Send publishable and secret keys on the apikey
// header, not on Authorization: Bearer", https://supabase.com/docs/guides/api/api-keys). No Deno global here, so the
// tests load this file in Node with a fake fetch.
import { supabaseAccess } from "./lib.ts";
import type { Env } from "./lib.ts";
import type {
  ApprovedRequest,
  Auth,
  Db,
  Deps,
  Device,
  ImportOutcome,
  OwnerRecordState,
  PendingRequest,
  RevokeOutcome,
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

/** GET /auth/v1/user with the caller's access token: 200 is the user; 401 or 403 is a token Auth does not take. */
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
      return { id: body.id, email: typeof body.email === "string" ? body.email : null };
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
      const rows = await rest("GET", `rules?select=sub,devices,kinds,max_days&user_id=${eq(userId)}`) as Array<
        { sub: string; devices: string[]; kinds: string[]; max_days: number }
      >;
      if (rows.length === 0) return null;
      const row = rows[0];
      return { sub: row.sub, devices: row.devices, kinds: row.kinds, maxDays: row.max_days } satisfies Rule;
    },
    async devices(names) {
      const list = encodeURIComponent(`(${names.join(",")})`); // names match wire.NamePattern: no comma or quote
      const rows = await rest("GET", `devices?select=name,node_key&name=in.${list}`) as Array<
        { name: string; node_key: string }
      >;
      return rows.map((row) => ({ name: row.name, nodeKey: row.node_key }) satisfies Device);
    },
    async approvedRequests(userId) {
      const rows = await rest(
        "GET",
        `requests?select=id,sender_key,devices,kinds,days,agent&user_id=${eq(userId)}&status=eq.approved` +
          "&order=created_at.asc,id.asc",
      ) as Array<
        { id: string; sender_key: string; devices: string[]; kinds: string[]; days: number; agent: string | null }
      >;
      return rows.map((row) => ({
        id: row.id,
        senderKey: row.sender_key,
        devices: row.devices,
        kinds: row.kinds,
        days: row.days,
        agent: row.agent,
      }) satisfies ApprovedRequest);
    },
    async pendingRequests() {
      return await rpc("issuer_pending", {}) as PendingRequest[];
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
      const result = await rpc("issuer_grant", {
        p_user_id: pass.userId,
        p_request_id: pass.requestId,
        p_jti: pass.jti,
        p_sub: pass.sub,
        p_sender_key: pass.senderKey,
        p_hosts: pass.hosts,
        p_kinds: pass.kinds,
        p_exp: pass.exp,
        p_via: pass.via,
      }) as { outcome: "granted" | "approval_used" | "too_many_passes" };
      return result.outcome;
    },
    async request(request) {
      const result = await rpc("issuer_request", {
        p_user_id: request.userId,
        p_sender_key: request.senderKey,
        p_devices: request.devices,
        p_kinds: request.kinds,
        p_days: request.days,
        p_agent: request.agent,
      }) as { request_id: string; outcome: "created" | "repeated" | "replaced" };
      return { requestId: result.request_id, outcome: result.outcome };
    },
    async approve(requestId, by) {
      const result = await rpc("issuer_approve", { p_request_id: requestId, p_by: by }) as {
        outcome: "approved" | "not_pending" | "no_rule";
      };
      return result.outcome;
    },
    async revokeAndNext(jti, by, byOwner) {
      const result = await rpc("revoke_and_next", { p_jti: jti, p_by: by, p_by_owner: byOwner }) as {
        outcome: string;
        rev_seq?: number;
        timestamp_us?: number;
        jtis?: string[];
        count?: number;
        limit?: number;
        limit_of?: string;
      };
      if (result.outcome === "revoked") {
        return {
          outcome: "revoked",
          revSeq: result.rev_seq as number,
          timestampUs: result.timestamp_us as number,
          jtis: result.jtis as string[],
        } satisfies RevokeOutcome;
      }
      if (result.outcome === "too_many") {
        if (result.limit_of !== "users" && result.limit_of !== "record") {
          throw new Error(`revoke_and_next answered too_many with limit_of ${JSON.stringify(result.limit_of)}`);
        }
        return {
          outcome: "too_many",
          count: result.count as number,
          limit: result.limit as number,
          limitOf: result.limit_of,
        } satisfies RevokeOutcome;
      }
      if (result.outcome === "unknown") return { outcome: "unknown" };
      if (result.outcome === "not_yours") return { outcome: "not_yours" };
      throw new Error(`revoke_and_next answered the outcome ${JSON.stringify(result.outcome)}`);
    },
    async upsertDevice(by, name, nodeKey) {
      await rpc("issuer_upsert_device", { p_by: by, p_name: name, p_key: nodeKey });
    },
    async importOwnerRecord(by, revSeq, timestampUs, revoked, passes) {
      const result = await rpc("issuer_import", {
        p_by: by,
        p_rev_seq: revSeq,
        p_timestamp_us: timestampUs,
        p_revoked: revoked,
        p_passes: passes,
      }) as {
        outcome: string;
        applied?: boolean;
        rev_seq?: number;
        timestamp_us?: number;
        revoked_stored?: number;
        passes_stored?: number;
        count?: number;
        limit?: number;
      };
      if (result.outcome === "imported") {
        return {
          outcome: "imported",
          applied: result.applied as boolean,
          revSeq: result.rev_seq as number,
          timestampUs: result.timestamp_us as number,
          revokedStored: result.revoked_stored as number,
          passesStored: result.passes_stored as number,
        } satisfies ImportOutcome;
      }
      if (result.outcome === "too_many") {
        return { outcome: "too_many", count: result.count as number, limit: result.limit as number };
      }
      throw new Error(`issuer_import answered the outcome ${JSON.stringify(result.outcome)}`);
    },
    async audit(userId, action, detail) {
      await rpc("issuer_audit", { p_user_id: userId, p_action: action, p_detail: detail });
    },
  };
}
