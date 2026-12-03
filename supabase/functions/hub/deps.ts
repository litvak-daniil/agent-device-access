// The real dependencies of the handlers: Supabase Auth and PostgREST over plain fetch, with the project's secret key
// (SUPABASE_SECRET_KEYS "default") sent as `apikey` only: "Send publishable and secret keys on the apikey header, not
// on Authorization: Bearer" (https://supabase.com/docs/guides/api/api-keys). No Deno global here, so the tests load
// this file in Node with a fake fetch.
import { readConfig } from "./lib.ts";
import type { Env } from "./lib.ts";
import { INVITE_OUTCOMES, JOIN_OUTCOMES, MEMBER_OUTCOMES, ORDER_OUTCOMES } from "./handlers.ts";
import type { Auth, Db, Deps, Device, ListedMember, Member } from "./handlers.ts";

type Fetch = (url: string, init: RequestInit) => Promise<Response>;

const UPSTREAM_TIMEOUT_MS = 10_000;

export function realDeps(env: Env, fetchFn: Fetch, log: (line: string) => void): Deps {
  return {
    env,
    db: postgrestDb(env, fetchFn),
    auth: supabaseAuth(env, fetchFn),
    nowMs: () => Date.now(),
    randomBytes: (length) => crypto.getRandomValues(new Uint8Array(length)),
    log,
  };
}

/** One call to the project with the secret key; the status and the body's text, whatever the status. */
async function upstream(
  env: Env,
  fetchFn: Fetch,
  method: "GET" | "POST" | "DELETE",
  path: string,
  body?: unknown,
  accessToken?: string,
): Promise<{ status: number; text: string }> {
  const { supabaseUrl, serviceKey } = readConfig(env);
  const headers: Record<string, string> = { apikey: serviceKey, Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (accessToken !== undefined) headers.Authorization = `Bearer ${accessToken}`;
  const response = await fetchFn(`${supabaseUrl}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
  });
  return { status: response.status, text: await response.text() };
}

function failed(method: string, path: string, answer: { status: number; text: string }): Error {
  return new Error(`${method} ${path.split("?")[0]} answered ${answer.status}: ${answer.text.slice(0, 200)}`);
}

/**
 * GET /auth/v1/user with the caller's access token: 200 is the user with his factors, 401 or 403 a token Auth does not
 * take. The admin API (/auth/v1/admin/users) creates a user with email_confirm and deletes one, which ends his
 * sessions.
 */
export function supabaseAuth(env: Env, fetchFn: Fetch): Auth {
  return {
    async user(accessToken) {
      const answer = await upstream(env, fetchFn, "GET", "/auth/v1/user", undefined, accessToken);
      if (answer.status === 401 || answer.status === 403) return null;
      if (answer.status !== 200) throw failed("GET", "/auth/v1/user", answer);
      const user = JSON.parse(answer.text);
      if (typeof user?.id !== "string") throw new Error("GET /auth/v1/user answered without a user id");
      const factors: unknown[] = Array.isArray(user.factors) ? user.factors : [];
      return {
        id: user.id,
        email: typeof user.email === "string" ? user.email : null,
        verifiedFactor: factors.some((factor) => (factor as { status?: unknown })?.status === "verified"),
      };
    },
    async createUser(email, password) {
      const path = "/auth/v1/admin/users";
      const answer = await upstream(env, fetchFn, "POST", path, { email, password, email_confirm: true });
      if (answer.status !== 200) throw failed("POST", path, answer);
      const user = JSON.parse(answer.text);
      if (typeof user?.id !== "string" || typeof user?.email !== "string") {
        throw new Error(`POST ${path} answered without a user id and email`);
      }
      return { id: user.id, email: user.email };
    },
    async deleteUser(id) {
      const path = `/auth/v1/admin/users/${encodeURIComponent(id)}`;
      const answer = await upstream(env, fetchFn, "DELETE", path);
      if (answer.status !== 200) throw failed("DELETE", "/auth/v1/admin/users/<id>", answer);
    },
  };
}

/**
 * PostgREST: reads by GET, or through an SQL function where they need auth.users; the audit row by POST; every other
 * write through one SQL function (one transaction).
 */
export function postgrestDb(env: Env, fetchFn: Fetch): Db {
  async function rest(method: "GET" | "POST", path: string, body?: unknown): Promise<unknown> {
    const answer = await upstream(env, fetchFn, method, `/rest/v1/${path}`, body);
    if (answer.status < 200 || answer.status > 299) throw failed(method, `/rest/v1/${path}`, answer);
    return answer.text === "" ? null : JSON.parse(answer.text);
  }
  async function rpc<Outcome extends string>(
    name: string,
    args: Record<string, unknown>,
    outcomes: readonly Outcome[],
  ) {
    const answer = await rest("POST", `rpc/${name}`, args);
    const outcome = outcomes.find((known) => known === answer);
    if (outcome === undefined) throw new Error(`${name} answered ${JSON.stringify(answer)}`);
    return outcome;
  }
  const eq = (value: string) => "eq." + encodeURIComponent(value);
  const MEMBER = "hub_members?select=user_id,email,name,devices,kinds,added_at";
  const DEVICE = "hub_devices?select=name,user_id,node_key,kinds,last_seen,node_version";

  return {
    async member(userId) {
      const rows = await rest("GET", `${MEMBER}&user_id=${eq(userId)}`) as MemberRow[];
      return rows.length === 0 ? null : memberOf(rows[0]);
    },
    async members() {
      const rows = await rest("POST", "rpc/hub_members_list", {}) as ListedMemberRow[];
      return rows.map((row): ListedMember => ({ ...memberOf(row), loginEmail: row.login_email }));
    },
    async memberIdByEmail(email) {
      return await rest("POST", "rpc/hub_member_of_email", { p_email: email }) as string | null;
    },
    async device(name) {
      const rows = await rest("GET", `${DEVICE}&name=${eq(name)}`) as DeviceRow[];
      return rows.length === 0 ? null : deviceOf(rows[0]);
    },
    async devices() {
      return (await rest("GET", `${DEVICE}&order=name.asc`) as DeviceRow[]).map(deviceOf);
    },
    async invite(tokenSha256) {
      const rows = await rest("GET", `hub_invites?select=name,kinds,exp,used_at&token_sha256=${eq(tokenSha256)}`) as
        InviteRow[];
      if (rows.length === 0) return null;
      return { name: rows[0].name, kinds: rows[0].kinds, exp: seconds(rows[0].exp), used: rows[0].used_at !== null };
    },
    async userIdByEmail(email) {
      return await rest("POST", "rpc/hub_user_id", { p_email: email }) as string | null;
    },
    async addOrder(order) {
      return await rpc("hub_order_add", {
        p_by: order.by,
        p_member: order.member,
        p_order_id: order.orderId,
        p_device: order.device,
        p_node_key: order.nodeKey,
        p_sub: order.sub,
        p_kind: order.kind,
        p_signed: order.signed,
        p_exp: order.exp,
      }, ORDER_OUTCOMES);
    },
    async addInvite(by, tokenSha256, name, kinds, exp) {
      return await rpc("hub_invite_add", {
        p_by: by,
        p_token_sha256: tokenSha256,
        p_name: name,
        p_kinds: kinds,
        p_exp: exp,
      }, INVITE_OUTCOMES);
    },
    async voidInvites(name) {
      const voided = await rest("POST", "rpc/hub_invites_void", { p_name: name });
      if (typeof voided !== "number") throw new Error(`hub_invites_void answered ${JSON.stringify(voided)}`);
      return voided;
    },
    async join(tokenSha256, userId, nodeKey) {
      return await rpc("hub_join", {
        p_token_sha256: tokenSha256,
        p_user_id: userId,
        p_node_key: nodeKey,
      }, JOIN_OUTCOMES);
    },
    async addMember(by, member) {
      return await rpc("hub_member_add", {
        p_by: by,
        p_user_id: member.userId,
        p_email: member.email,
        p_name: member.name,
        p_devices: member.devices,
        p_kinds: member.kinds,
      }, MEMBER_OUTCOMES);
    },
    async audit(actor, action, detail) {
      await rest("POST", "hub_audit", { actor, action, detail });
    },
  };
}

/** A timestamptz as PostgREST writes it (ISO 8601) in Unix seconds, milliseconds kept. */
function seconds(timestamp: string): number {
  const ms = Date.parse(timestamp);
  if (Number.isNaN(ms)) throw new Error(`PostgREST answered the time ${JSON.stringify(timestamp)}`);
  return ms / 1000;
}

type MemberRow = { user_id: string; email: string; name: string; devices: string[]; kinds: string[]; added_at: string };
type ListedMemberRow = MemberRow & { login_email: string | null };

function memberOf(row: MemberRow): Member {
  return {
    userId: row.user_id,
    email: row.email,
    name: row.name,
    devices: row.devices,
    kinds: row.kinds,
    addedAt: seconds(row.added_at),
  };
}

type DeviceRow = {
  name: string;
  user_id: string;
  node_key: string;
  kinds: string[];
  last_seen: string | null;
  node_version: string | null;
};

function deviceOf(row: DeviceRow): Device {
  return {
    name: row.name,
    userId: row.user_id,
    nodeKey: row.node_key,
    kinds: row.kinds,
    lastSeen: row.last_seen === null ? null : seconds(row.last_seen),
    nodeVersion: row.node_version,
  };
}

type InviteRow = { name: string; kinds: string[]; exp: string; used_at: string | null };
