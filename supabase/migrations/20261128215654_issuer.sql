-- The pass issuer's data (docs/design/supabase-issuer.md §3.5). Row level security is on and no policy exists, so
-- anon and authenticated reach nothing; only the issuer function, with the service key (role service_role), reads
-- these tables, and it writes only through the functions below, each one scenario in one transaction with its audit
-- row. The owner edits `rules` in the dashboard (as postgres) and reads `audit` there.

-- ---- checks shared by several tables

-- Names of devices (wire.NamePattern), at least one, none twice, no null.
create function public.issuer_names_ok(names text[]) returns boolean
language sql immutable set search_path = '' as $$
  select cardinality(names) >= 1
     and coalesce(bool_and(name is not null and name ~ '^[A-Za-z0-9_-]{1,64}$'), false)
     and count(distinct name) = cardinality(names)
  from unnest(names) as name
$$;

-- Kinds of command (wire.Kinds), at least one, none twice, no null.
create function public.issuer_kinds_ok(kinds text[]) returns boolean
language sql immutable set search_path = '' as $$
  select cardinality(kinds) >= 1
     and coalesce(bool_and(kind is not null and kind in ('echo', 'sleep', 'info', 'exec')), false)
     and count(distinct kind) = cardinality(kinds)
  from unnest(kinds) as kind
$$;

-- ---- tables (§3.5)

-- Every device a pass may name, with its pinned node key (b64 of 32 bytes: 43 characters).
create table public.devices (
  name text primary key check (name ~ '^[A-Za-z0-9_-]{1,64}$'),
  node_key text not null check (node_key ~ '^[A-Za-z0-9_-]{43}$'),
  updated_at timestamptz not null default now()
);

-- One rule per user: a request inside it is granted at once. The sub has no "_", so "<sub>_<agent>" splits one way.
create table public.rules (
  user_id uuid primary key references auth.users (id) on delete cascade,
  sub text not null unique check (sub ~ '^[A-Za-z0-9-]{1,40}$'),
  devices text[] not null check (public.issuer_names_ok(devices)),
  kinds text[] not null check (public.issuer_kinds_ok(kinds)),
  max_days integer not null check (max_days between 1 and 30),
  note text not null default ''
);

-- Requests outside a rule. pending -> approved (the owner) -> used (the pass it gave). devices and kinds are stored
-- sorted, so two requests for the same sets compare equal.
create table public.requests (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  sender_key text not null check (sender_key ~ '^[A-Za-z0-9_-]{43}$'),
  devices text[] not null check (public.issuer_names_ok(devices)),
  kinds text[] not null check (public.issuer_kinds_ok(kinds)),
  days integer not null check (days between 1 and 30),
  agent text check (agent ~ '^[A-Za-z0-9-]{1,23}$'),
  status text not null default 'pending' check (status in ('pending', 'approved', 'used')),
  created_at timestamptz not null default now(),
  decided_at timestamptz,
  decided_by uuid,
  check ((status = 'pending') = (decided_at is null)),
  check ((decided_at is null) = (decided_by is null))
);
create unique index requests_one_pending_per_user on public.requests (user_id) where status = 'pending';
create index requests_user_status on public.requests (user_id, status);

-- Every pass the issuer signed. user_id has no foreign key on purpose: a revoked pass must outlive its user, or
-- deleting the user would drop the jti from the owner record and make the pass valid again.
create table public.passes (
  jti text primary key check (jti ~ '^[0-9a-f]{32}$'),
  user_id uuid not null,
  sub text not null check (sub ~ '^[A-Za-z0-9_-]{1,64}$'),
  sender_key text not null check (sender_key ~ '^[A-Za-z0-9_-]{43}$'),
  hosts jsonb not null check (jsonb_typeof(hosts) = 'array' and jsonb_array_length(hosts) >= 1),
  kinds text[] not null check (public.issuer_kinds_ok(kinds)),
  exp bigint not null,
  issued_at timestamptz not null default now(),
  revoked_at timestamptz,
  revoked_by uuid,
  check ((revoked_at is null) = (revoked_by is null))
);
create index passes_revoked_exp on public.passes (exp) where revoked_at is not null;

-- Revoked passes the owner's Mac granted before the issuer existed (POST /import): listed in the owner record like
-- the issuer's own revoked passes until a day after they expire.
create table public.imported_revocations (
  jti text primary key check (jti ~ '^[0-9a-f]{32}$'),
  exp bigint not null,
  imported_at timestamptz not null default now()
);

-- The owner record last signed. Both numbers stay within 2^53 - 1, which a JSON number carries exactly to the
-- function (timestamps in microseconds reach that in the year 2255).
create table public.owner_record (
  id integer primary key check (id = 1),
  rev_seq bigint not null check (rev_seq between 0 and 9007199254740991),
  timestamp_us bigint not null check (timestamp_us between 0 and 9007199254740991)
);
insert into public.owner_record (id, rev_seq, timestamp_us) values (1, 0, 0);

-- Every grant, refusal, pending request, approval, revocation, publication, invite, device and import.
create table public.audit (
  id bigint generated always as identity primary key,
  at timestamptz not null default now(),
  user_id uuid not null,
  action text not null check (action in (
    'grant', 'refuse', 'pending', 'approve', 'revoke', 'publish', 'sign_invite', 'device', 'import'
  )),
  detail jsonb not null default '{}'::jsonb
);
create index audit_at on public.audit (at);

-- ---- functions the issuer calls through PostgREST (POST /rest/v1/rpc/<name>)

-- §3.5.7: mark the pass revoked (if not yet), rev_seq + 1, timestamp_us = greatest(now in µs, previous + 1), and
-- return them with the revoked jtis whose exp is later than one day ago (cli/owner.go `current`). The row lock on
-- owner_record serializes revokes and imports. A list longer than one owner record holds (p_max_revoked) stores
-- nothing and answers too_many, as Go's revoke refuses before it stores.
create function public.revoke_and_next(p_jti text, p_by uuid, p_max_revoked integer) returns jsonb
language plpgsql set search_path = '' as $$
declare
  v_cutoff bigint := extract(epoch from now())::bigint - 86400;
  v_now_us bigint := floor(extract(epoch from clock_timestamp()) * 1000000)::bigint;
  v_jtis text[];
  v_rev_seq bigint;
  v_timestamp_us bigint;
begin
  perform 1 from public.owner_record where id = 1 for update;
  if not exists (select 1 from public.passes where jti = p_jti)
     and not exists (select 1 from public.imported_revocations where jti = p_jti) then
    return jsonb_build_object('outcome', 'unknown');
  end if;
  select coalesce(array_agg(listed.jti order by listed.jti collate "C"), '{}') into v_jtis
  from (
    select jti from public.passes where (revoked_at is not null or jti = p_jti) and exp > v_cutoff
    union
    select jti from public.imported_revocations where exp > v_cutoff
  ) as listed;
  if cardinality(v_jtis) > p_max_revoked then
    return jsonb_build_object('outcome', 'too_many', 'count', cardinality(v_jtis));
  end if;
  update public.passes set revoked_at = now(), revoked_by = p_by where jti = p_jti and revoked_at is null;
  update public.owner_record
     set rev_seq = rev_seq + 1, timestamp_us = greatest(v_now_us, timestamp_us + 1)
   where id = 1
  returning rev_seq, timestamp_us into v_rev_seq, v_timestamp_us;
  insert into public.audit (user_id, action, detail) values (p_by, 'revoke', jsonb_build_object(
    'jti', p_jti, 'rev_seq', v_rev_seq, 'timestamp_us', v_timestamp_us, 'listed', cardinality(v_jtis)));
  return jsonb_build_object('outcome', 'revoked', 'rev_seq', v_rev_seq, 'timestamp_us', v_timestamp_us,
                            'jtis', to_jsonb(v_jtis));
end
$$;

-- A signed pass is recorded, with its audit row, before the function returns it. With p_request_id, the approval it
-- uses is taken in the same statement that checks it is still approved, so one approval gives one pass.
create function public.issuer_grant(
  p_user_id uuid, p_request_id uuid, p_jti text, p_sub text, p_sender_key text, p_hosts jsonb, p_kinds text[],
  p_exp bigint, p_via text
) returns jsonb
language plpgsql set search_path = '' as $$
begin
  if p_via not in ('owner', 'rule', 'approval') or ((p_via = 'approval') <> (p_request_id is not null)) then
    raise exception 'issuer_grant: via % does not fit request %', p_via, p_request_id;
  end if;
  if p_request_id is not null then
    update public.requests set status = 'used'
     where id = p_request_id and user_id = p_user_id and status = 'approved';
    if not found then
      return jsonb_build_object('outcome', 'approval_used');
    end if;
  end if;
  insert into public.passes (jti, user_id, sub, sender_key, hosts, kinds, exp)
  values (p_jti, p_user_id, p_sub, p_sender_key, p_hosts, p_kinds, p_exp);
  insert into public.audit (user_id, action, detail) values (p_user_id, 'grant', jsonb_build_object(
    'jti', p_jti, 'sub', p_sub, 'hosts', p_hosts, 'kinds', p_kinds, 'exp', p_exp, 'via', p_via,
    'request_id', p_request_id));
  return jsonb_build_object('outcome', 'granted');
end
$$;

-- A request outside the rule waits for the owner. At most one pending request per user: the same request again
-- returns the pending one (repeated); a different one deletes it and makes a new id (replaced), so an approval of the
-- old id, which the owner saw in GET /requests, never approves what he did not see. A per-user advisory lock
-- serializes two requests of one user.
create function public.issuer_request(
  p_user_id uuid, p_sender_key text, p_devices text[], p_kinds text[], p_days integer, p_agent text
) returns jsonb
language plpgsql set search_path = '' as $$
declare
  v_pending public.requests;
  v_has_pending boolean;
  v_id uuid;
begin
  perform pg_advisory_xact_lock(hashtextextended('issuer_request:' || p_user_id::text, 0));
  select * into v_pending from public.requests where user_id = p_user_id and status = 'pending' for update;
  v_has_pending := found;
  if v_has_pending and v_pending.sender_key = p_sender_key and v_pending.devices = p_devices
     and v_pending.kinds = p_kinds and v_pending.days = p_days and v_pending.agent is not distinct from p_agent then
    insert into public.audit (user_id, action, detail)
    values (p_user_id, 'pending', jsonb_build_object('request_id', v_pending.id, 'repeated', true));
    return jsonb_build_object('request_id', v_pending.id, 'outcome', 'repeated');
  end if;
  if v_has_pending then
    delete from public.requests where id = v_pending.id and status = 'pending';
  end if;
  insert into public.requests (user_id, sender_key, devices, kinds, days, agent)
  values (p_user_id, p_sender_key, p_devices, p_kinds, p_days, p_agent)
  returning id into v_id;
  insert into public.audit (user_id, action, detail) values (p_user_id, 'pending', jsonb_build_object(
    'request_id', v_id, 'replaced', case when v_has_pending then v_pending.id end, 'sender_key', p_sender_key,
    'devices', p_devices, 'kinds', p_kinds, 'days', p_days, 'agent', p_agent));
  return jsonb_build_object('request_id', v_id, 'outcome', case when v_has_pending then 'replaced' else 'created' end);
end
$$;

-- The owner approves a pending request. A user without a rule has no sub, so his request cannot be approved yet.
create function public.issuer_approve(p_request_id uuid, p_by uuid) returns jsonb
language plpgsql set search_path = '' as $$
declare
  v_user_id uuid;
begin
  select user_id into v_user_id from public.requests where id = p_request_id and status = 'pending' for update;
  if not found then
    return jsonb_build_object('outcome', 'not_pending');
  end if;
  if not exists (select 1 from public.rules where user_id = v_user_id) then
    return jsonb_build_object('outcome', 'no_rule');
  end if;
  update public.requests set status = 'approved', decided_at = now(), decided_by = p_by where id = p_request_id;
  insert into public.audit (user_id, action, detail)
  values (p_by, 'approve', jsonb_build_object('request_id', p_request_id, 'user_id', v_user_id));
  return jsonb_build_object('outcome', 'approved');
end
$$;

-- The pending requests for the owner, oldest first, with the requester's current email (auth.users, hence security
-- definer: the function runs as its owner, postgres, and only service_role may execute it).
create function public.issuer_pending() returns jsonb
language sql stable security definer set search_path = '' as $$
  select coalesce(jsonb_agg(jsonb_build_object(
           'id', r.id, 'email', u.email, 'devices', r.devices, 'kinds', r.kinds, 'days', r.days,
           'agent', r.agent, 'created_at', r.created_at) order by r.created_at, r.id), '[]'::jsonb)
  from public.requests as r
  left join auth.users as u on u.id = r.user_id
  where r.status = 'pending'
$$;

-- The owner registers or re-pins a device (POST /devices).
create function public.issuer_upsert_device(p_by uuid, p_name text, p_key text) returns jsonb
language plpgsql set search_path = '' as $$
declare
  v_previous text;
begin
  select node_key into v_previous from public.devices where name = p_name for update;
  insert into public.devices (name, node_key) values (p_name, p_key)
  on conflict (name) do update set node_key = excluded.node_key, updated_at = now();
  insert into public.audit (user_id, action, detail)
  values (p_by, 'device', jsonb_build_object('name', p_name, 'key', p_key, 'previous_key', v_previous));
  return jsonb_build_object('outcome', 'stored');
end
$$;

-- POST /import: the owner record state of the owner's Mac (cli/owner.go `revocations`). It replaces the stored state
-- only when its timestamp is newer; its revoked jtis are stored either way (a revocation is never undone).
create function public.issuer_import(p_by uuid, p_rev_seq bigint, p_timestamp_us bigint, p_revoked jsonb)
returns jsonb
language plpgsql set search_path = '' as $$
declare
  v_record public.owner_record;
  v_applied boolean;
  v_stored integer;
begin
  select * into v_record from public.owner_record where id = 1 for update;
  v_applied := p_timestamp_us > v_record.timestamp_us;
  if v_applied then
    update public.owner_record set rev_seq = p_rev_seq, timestamp_us = p_timestamp_us where id = 1
    returning * into v_record;
  end if;
  insert into public.imported_revocations (jti, exp)
  select revoked.key, (revoked.value #>> '{}')::bigint from jsonb_each(p_revoked) as revoked
  on conflict (jti) do nothing;
  get diagnostics v_stored = row_count;
  insert into public.audit (user_id, action, detail) values (p_by, 'import', jsonb_build_object(
    'applied', v_applied, 'rev_seq', p_rev_seq, 'timestamp_us', p_timestamp_us,
    'revoked', jsonb_typeof(p_revoked), 'stored', v_stored));
  return jsonb_build_object('applied', v_applied, 'rev_seq', v_record.rev_seq,
                            'timestamp_us', v_record.timestamp_us, 'stored', v_stored);
end
$$;

-- An audit row that is not part of another write: a refusal, a signed invite.
create function public.issuer_audit(p_user_id uuid, p_action text, p_detail jsonb) returns void
language sql set search_path = '' as $$
  insert into public.audit (user_id, action, detail) values (p_user_id, p_action, p_detail)
$$;

-- ---- access: RLS on and no policies; nothing for public, anon or authenticated; the service role reads the tables
-- and executes the functions. Supabase grants new tables and functions in public to anon and authenticated by
-- default privileges, so every grant is taken back by name.

alter table public.devices enable row level security;
alter table public.rules enable row level security;
alter table public.requests enable row level security;
alter table public.passes enable row level security;
alter table public.imported_revocations enable row level security;
alter table public.owner_record enable row level security;
alter table public.audit enable row level security;

revoke all on table public.devices, public.rules, public.requests, public.passes, public.imported_revocations,
  public.owner_record, public.audit from public, anon, authenticated;
grant select, insert, update, delete on table public.devices, public.rules, public.requests, public.passes,
  public.imported_revocations, public.owner_record to service_role;
grant select, insert on table public.audit to service_role;
revoke all on sequence public.audit_id_seq from public, anon, authenticated;
grant usage on sequence public.audit_id_seq to service_role;

revoke execute on function public.issuer_names_ok(text[]), public.issuer_kinds_ok(text[]),
  public.revoke_and_next(text, uuid, integer),
  public.issuer_grant(uuid, uuid, text, text, text, jsonb, text[], bigint, text),
  public.issuer_request(uuid, text, text[], text[], integer, text), public.issuer_approve(uuid, uuid),
  public.issuer_pending(), public.issuer_upsert_device(uuid, text, text),
  public.issuer_import(uuid, bigint, bigint, jsonb), public.issuer_audit(uuid, text, jsonb)
  from public, anon, authenticated;
grant execute on function public.issuer_names_ok(text[]), public.issuer_kinds_ok(text[]),
  public.revoke_and_next(text, uuid, integer),
  public.issuer_grant(uuid, uuid, text, text, text, jsonb, text[], bigint, text),
  public.issuer_request(uuid, text, text[], text[], integer, text), public.issuer_approve(uuid, uuid),
  public.issuer_pending(), public.issuer_upsert_device(uuid, text, text),
  public.issuer_import(uuid, bigint, bigint, jsonb), public.issuer_audit(uuid, text, jsonb)
  to service_role;
