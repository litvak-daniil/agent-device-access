-- The hub (CONTRACT.md "The hub's tables" and "The RPCs"): members, devices, invites, orders, answers and the audit,
-- next to v3's tables until those are dropped. Row level security is on for every table. authenticated reads only
-- hub_orders and hub_answers, through the policies below, and writes only through node_take, node_answer and
-- order_ring. The function hub writes with the service role: every write of more than one row goes through one of the
-- hub_* functions at the end, one transaction each with its audit row.

-- ---- tables

create table public.hub_members (
  user_id uuid primary key references auth.users (id) on delete cascade,
  email text not null,
  name text not null unique check (name ~ '^[A-Za-z0-9_-]{1,64}$'),
  devices text[] not null check (cardinality(devices) >= 1), -- device names, or {*} for every device
  kinds text[] not null check (cardinality(kinds) >= 1 and kinds <@ array['echo', 'sleep', 'info', 'exec']),
  added_at timestamptz not null default now()
);

create table public.hub_devices (
  name text primary key check (name ~ '^[A-Za-z0-9_-]{1,64}$'),
  user_id uuid not null unique references auth.users (id) on delete cascade,
  node_key text not null check (node_key ~ '^[A-Za-z0-9_-]{43}$'),
  kinds text[] not null check (cardinality(kinds) >= 1 and kinds <@ array['echo', 'sleep', 'info', 'exec']),
  added_by uuid not null,
  joined_at timestamptz not null default now(),
  last_seen timestamptz,
  node_version text check (char_length(node_version) <= 64)
);

create table public.hub_invites (
  token_sha256 text primary key check (token_sha256 ~ '^[0-9a-f]{64}$'),
  name text not null check (name ~ '^[A-Za-z0-9_-]{1,64}$'),
  kinds text[] not null check (cardinality(kinds) >= 1 and kinds <@ array['echo', 'sleep', 'info', 'exec']),
  created_by uuid not null,
  exp timestamptz not null,
  used_at timestamptz
);

create table public.hub_orders (
  order_id text primary key check (order_id ~ '^[0-9a-f]{32}$'),
  device uuid not null references auth.users (id) on delete cascade,
  device_name text not null,
  asked_by uuid not null references auth.users (id) on delete cascade,
  sub text not null,
  kind text not null,
  signed text not null,
  status text not null default 'new' check (status in ('new', 'taken', 'answered', 'expired')),
  created_at timestamptz not null default now(),
  exp timestamptz not null,
  taken_at timestamptz,
  answered_at timestamptz,
  rung_at timestamptz
);
create index hub_orders_device_status on public.hub_orders (device, status);
create index hub_orders_asked_by on public.hub_orders (asked_by);
create index hub_orders_created_at on public.hub_orders (created_at);

create table public.hub_answers (
  order_id text primary key references public.hub_orders (order_id) on delete cascade,
  signed text not null check (octet_length(signed) <= 262144),
  created_at timestamptz not null default now()
);

-- detail never holds a secret, a command's text or an output.
create table public.hub_audit (
  id bigint generated always as identity primary key,
  at timestamptz not null default now(),
  actor uuid not null,
  action text not null check (action in (
    'order', 'refuse', 'take', 'answer', 'ring', 'device_add', 'device_join', 'device_remove', 'member_add',
    'member_remove'
  )),
  detail jsonb not null default '{}'::jsonb
);
create index hub_audit_at on public.hub_audit (at);

-- ---- access. Supabase grants new tables and functions in public to anon and authenticated by default privileges,
-- so every right is taken back by name and given again where the contract says.

alter table public.hub_members enable row level security;
alter table public.hub_devices enable row level security;
alter table public.hub_invites enable row level security;
alter table public.hub_orders enable row level security;
alter table public.hub_answers enable row level security;
alter table public.hub_audit enable row level security;

revoke all on table public.hub_members, public.hub_devices, public.hub_invites, public.hub_orders, public.hub_answers,
  public.hub_audit from public, anon, authenticated, service_role;
revoke all on sequence public.hub_audit_id_seq from public, anon, authenticated, service_role;
grant select, insert, update, delete on table public.hub_members, public.hub_devices, public.hub_invites,
  public.hub_orders, public.hub_answers to service_role;
grant select, insert on table public.hub_audit to service_role;
grant usage on sequence public.hub_audit_id_seq to service_role;

grant select on table public.hub_orders, public.hub_answers to authenticated;

create policy hub_orders_of_caller on public.hub_orders for select to authenticated
  using (device = (select auth.uid()) or asked_by = (select auth.uid()));

create policy hub_answers_of_caller on public.hub_answers for select to authenticated
  using (exists (
    select 1 from public.hub_orders as o
    where o.order_id = hub_answers.order_id and (o.device = (select auth.uid()) or o.asked_by = (select auth.uid()))
  ));

-- ---- the doorbell: Realtime sends the changes of hub_orders

do $$
begin
  if not exists (select 1 from pg_catalog.pg_publication where pubname = 'supabase_realtime') then
    create publication supabase_realtime;
  end if;
  if not exists (
    select 1 from pg_catalog.pg_publication_tables
    where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'hub_orders'
  ) then
    alter publication supabase_realtime add table public.hub_orders;
  end if;
end
$$;

-- ---- the RPCs (POST /rest/v1/rpc/<name>, the caller's session)

-- A device takes its orders. The update of its own row comes first: its lock makes two takes of one device run one
-- after the other, so no order is returned twice.
create function public.node_take(p_version text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  v_device uuid := auth.uid();
  v_now timestamptz := clock_timestamp();
  v_expired jsonb;
  v_orders jsonb;
begin
  update public.hub_devices set last_seen = v_now, node_version = p_version where user_id = v_device;
  if not found then
    raise exception 'not a device';
  end if;

  with expired as (
    update public.hub_orders set status = 'expired'
    where device = v_device and status = 'new' and exp <= v_now
    returning order_id
  )
  select coalesce(jsonb_agg(order_id order by order_id), '[]'::jsonb) into v_expired from expired;

  with taken as (
    update public.hub_orders set status = 'taken', taken_at = v_now
    where device = v_device and status = 'new'
    returning order_id, signed, created_at
  )
  select coalesce(jsonb_agg(jsonb_build_object('order_id', order_id, 'signed', signed) order by created_at, order_id),
                  '[]'::jsonb)
  into v_orders from taken;

  if jsonb_array_length(v_expired) > 0 or jsonb_array_length(v_orders) > 0 then
    insert into public.hub_audit (actor, action, detail)
    values (v_device, 'take', jsonb_build_object(
      'taken', (select coalesce(jsonb_agg(o -> 'order_id'), '[]'::jsonb) from jsonb_array_elements(v_orders) as o),
      'expired', v_expired));
  end if;

  return jsonb_build_object('now', extract(epoch from v_now), 'orders', v_orders);
end
$$;

create function public.node_answer(p_order_id text, p_signed text) returns void
language plpgsql security definer set search_path = '' as $$
declare
  v_device uuid := auth.uid();
begin
  update public.hub_orders set status = 'answered', answered_at = clock_timestamp()
  where order_id = p_order_id and device = v_device and status = 'taken';
  if not found then
    raise exception 'not a taken order of this device';
  end if;
  if p_signed is null or octet_length(p_signed) > 262144 then
    raise exception 'the answer is empty or over 256 KiB';
  end if;
  insert into public.hub_answers (order_id, signed) values (p_order_id, p_signed);
  insert into public.hub_audit (actor, action, detail)
  values (v_device, 'answer', jsonb_build_object('order_id', p_order_id));
end
$$;

-- A member rings the device's doorbell again: the update of rung_at is a Realtime change on the device's channel.
create function public.order_ring(p_order_id text) returns text
language plpgsql security definer set search_path = '' as $$
declare
  v_member uuid := auth.uid();
  v_status text;
  v_exp timestamptz;
begin
  select status, exp into v_status, v_exp from public.hub_orders
  where order_id = p_order_id and asked_by = v_member
  for update;
  if not found then
    raise exception 'not your order';
  end if;
  if v_status = 'new' and v_exp > clock_timestamp() then
    update public.hub_orders set rung_at = clock_timestamp() where order_id = p_order_id;
    insert into public.hub_audit (actor, action, detail)
    values (v_member, 'ring', jsonb_build_object('order_id', p_order_id));
  end if;
  return v_status;
end
$$;

revoke execute on function public.node_take(text), public.node_answer(text, text), public.order_ring(text)
  from public, anon, service_role;
grant execute on function public.node_take(text), public.node_answer(text, text), public.order_ring(text)
  to authenticated;

-- ---- the function hub's writes (service role only)

-- The Auth user of an email, in any case, or null. auth.users is read as its owner (security definer).
create function public.hub_user_id(p_email text) returns uuid
language plpgsql stable security definer set search_path = '' as $$
declare
  v_ids uuid[];
begin
  select coalesce(array_agg(id), '{}') into v_ids from auth.users where lower(email) = lower(p_email);
  if cardinality(v_ids) > 1 then
    raise exception 'hub_user_id: % users have that email', cardinality(v_ids);
  end if;
  return v_ids[1];
end
$$;

-- POST /order, after the function signed the order: the device and the member's rule are read again under a share
-- lock, so that a member or device removed (or a rule narrowed) since the function read them stops the order here.
-- p_member is the member's name, null for the owner. 'changed': nothing is stored.
create function public.hub_order_add(
  p_by uuid, p_member text, p_order_id text, p_device text, p_node_key text, p_sub text, p_kind text, p_signed text,
  p_exp double precision
) returns text
language plpgsql set search_path = '' as $$
declare
  v_device public.hub_devices;
  v_member public.hub_members;
begin
  select * into v_device from public.hub_devices where name = p_device for share;
  if not found or v_device.node_key <> p_node_key or not p_kind = any(v_device.kinds) then
    return 'changed';
  end if;
  if p_member is not null then
    select * into v_member from public.hub_members where user_id = p_by for share;
    if not found or v_member.name <> p_member
       or not ('*' = any(v_member.devices) or p_device = any(v_member.devices))
       or not p_kind = any(v_member.kinds) then
      return 'changed';
    end if;
  end if;
  insert into public.hub_orders (order_id, device, device_name, asked_by, sub, kind, signed, exp)
  values (p_order_id, v_device.user_id, p_device, p_by, p_sub, p_kind, p_signed, to_timestamp(p_exp));
  insert into public.hub_audit (actor, action, detail)
  values (p_by, 'order', jsonb_build_object('order_id', p_order_id, 'device', p_device, 'kind', p_kind, 'sub', p_sub));
  return 'granted';
end
$$;

-- POST /devices/add: the invite's hash, refused while a device of that name exists.
create function public.hub_invite_add(
  p_by uuid, p_token_sha256 text, p_name text, p_kinds text[], p_exp double precision
) returns text
language plpgsql set search_path = '' as $$
begin
  if exists (select 1 from public.hub_devices where name = p_name) then
    return 'taken';
  end if;
  insert into public.hub_invites (token_sha256, name, kinds, created_by, exp)
  values (p_token_sha256, p_name, p_kinds, p_by, to_timestamp(p_exp));
  insert into public.hub_audit (actor, action, detail)
  values (p_by, 'device_add', jsonb_build_object('name', p_name, 'kinds', p_kinds));
  return 'added';
end
$$;

-- POST /join, after the function created the device's Auth user: the invite is marked used and the device's row
-- inserted together. 'unknown': no such invite, or used, or expired; 'taken': a device of that name exists.
create function public.hub_join(p_token_sha256 text, p_user_id uuid, p_node_key text) returns text
language plpgsql set search_path = '' as $$
declare
  v_invite public.hub_invites;
begin
  update public.hub_invites set used_at = now()
  where token_sha256 = p_token_sha256 and used_at is null and exp > now()
  returning * into v_invite;
  if not found then
    return 'unknown';
  end if;
  insert into public.hub_devices (name, user_id, node_key, kinds, added_by)
  values (v_invite.name, p_user_id, p_node_key, v_invite.kinds, v_invite.created_by)
  on conflict (name) do nothing;
  if not found then
    return 'taken';
  end if;
  insert into public.hub_audit (actor, action, detail)
  values (p_user_id, 'device_join', jsonb_build_object('name', v_invite.name, 'node_key', p_node_key));
  return 'joined';
end
$$;

-- POST /members/add: the member's row, new or replaced. 'name_taken': another member has that name.
create function public.hub_member_add(
  p_by uuid, p_user_id uuid, p_email text, p_name text, p_devices text[], p_kinds text[]
) returns text
language plpgsql set search_path = '' as $$
declare
  v_outcome text := 'updated';
begin
  if exists (select 1 from public.hub_members where name = p_name and user_id <> p_user_id) then
    return 'name_taken';
  end if;
  update public.hub_members set email = p_email, name = p_name, devices = p_devices, kinds = p_kinds
  where user_id = p_user_id;
  if not found then
    insert into public.hub_members (user_id, email, name, devices, kinds)
    values (p_user_id, p_email, p_name, p_devices, p_kinds);
    v_outcome := 'added';
  end if;
  insert into public.hub_audit (actor, action, detail)
  values (p_by, 'member_add', jsonb_build_object(
    'user_id', p_user_id, 'name', p_name, 'devices', p_devices, 'kinds', p_kinds, 'outcome', v_outcome));
  return v_outcome;
end
$$;

revoke execute on function public.hub_user_id(text),
  public.hub_order_add(uuid, text, text, text, text, text, text, text, double precision),
  public.hub_invite_add(uuid, text, text, text[], double precision), public.hub_join(text, uuid, text),
  public.hub_member_add(uuid, uuid, text, text, text[], text[])
  from public, anon, authenticated;
grant execute on function public.hub_user_id(text),
  public.hub_order_add(uuid, text, text, text, text, text, text, text, double precision),
  public.hub_invite_add(uuid, text, text, text[], double precision), public.hub_join(text, uuid, text),
  public.hub_member_add(uuid, uuid, text, text, text[], text[])
  to service_role;

-- ---- retention: once a day, the orders (and so their answers) created more than 7 days ago; the audit stays.
-- cron.schedule replaces a job of the same name.

create extension if not exists pg_cron with schema pg_catalog;
select cron.schedule(
  'hub-orders-retention', '17 3 * * *',
  $$delete from public.hub_orders where created_at < now() - interval '7 days'$$
);
