-- Review fixes of the hub, after 20261203000000_hub.sql. Touches only hub_* functions, node_take, order_ring and the
-- job hub-orders-retention; every statement can run again.

-- The member of an email, in any case: the one whose login has it now, else the one added with it; null when none.
create or replace function public.hub_member_of_email(p_email text) returns uuid
language plpgsql stable security definer set search_path = '' as $$
declare
  v_ids uuid[];
begin
  select coalesce(array_agg(m.user_id), '{}') into v_ids
  from public.hub_members as m join auth.users as u on u.id = m.user_id
  where lower(u.email) = lower(p_email);
  if cardinality(v_ids) = 0 then
    select coalesce(array_agg(user_id), '{}') into v_ids from public.hub_members where lower(email) = lower(p_email);
  end if;
  if cardinality(v_ids) > 1 then
    raise exception 'hub_member_of_email: % members have that email', cardinality(v_ids);
  end if;
  return v_ids[1];
end
$$;

-- GET /members: the members by name, each with the email his login has now.
create or replace function public.hub_members_list() returns table (
  user_id uuid, email text, login_email text, name text, devices text[], kinds text[], added_at timestamptz
)
language sql stable security definer set search_path = '' as $$
  select m.user_id, m.email, u.email::text, m.name, m.devices, m.kinds, m.added_at
  from public.hub_members as m join auth.users as u on u.id = m.user_id
  order by m.name
$$;

-- POST /devices/add: as before, and the earlier unused invites of the name are deleted (the lock: one add per name).
create or replace function public.hub_invite_add(
  p_by uuid, p_token_sha256 text, p_name text, p_kinds text[], p_exp double precision
) returns text
language plpgsql set search_path = '' as $$
begin
  perform pg_advisory_xact_lock(hashtextextended('hub_invite_add:' || p_name, 0));
  if exists (select 1 from public.hub_devices where name = p_name) then
    return 'taken';
  end if;
  delete from public.hub_invites where name = p_name and used_at is null;
  insert into public.hub_invites (token_sha256, name, kinds, created_by, exp)
  values (p_token_sha256, p_name, p_kinds, p_by, to_timestamp(p_exp));
  insert into public.hub_audit (actor, action, detail)
  values (p_by, 'device_add', jsonb_build_object('name', p_name, 'kinds', p_kinds));
  return 'added';
end
$$;

-- POST /devices/remove, before the device's login is deleted: the unused invites of its name.
create or replace function public.hub_invites_void(p_name text) returns void
language sql set search_path = '' as $$
  delete from public.hub_invites where name = p_name and used_at is null;
$$;

revoke execute on function public.hub_member_of_email(text), public.hub_members_list(), public.hub_invites_void(text)
  from public, anon, authenticated;
grant execute on function public.hub_member_of_email(text), public.hub_members_list(), public.hub_invites_void(text)
  to service_role;

-- A device takes at most one order per call, its oldest new one, so it runs one command at a time. The update of its
-- own row comes first: its lock makes two takes of one device run one after the other.
create or replace function public.node_take(p_version text) returns jsonb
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
    where order_id = (
      select order_id from public.hub_orders where device = v_device and status = 'new'
      order by created_at, order_id limit 1
    )
    returning order_id, signed
  )
  select coalesce(jsonb_agg(jsonb_build_object('order_id', order_id, 'signed', signed)), '[]'::jsonb)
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

-- A ring within 5 s of the last changes nothing and writes no audit row (the CLI rings at 5 s, then every 30 s).
create or replace function public.order_ring(p_order_id text) returns text
language plpgsql security definer set search_path = '' as $$
declare
  v_member uuid := auth.uid();
  v_now timestamptz := clock_timestamp();
  v_status text;
  v_exp timestamptz;
  v_rung_at timestamptz;
begin
  select status, exp, rung_at into v_status, v_exp, v_rung_at from public.hub_orders
  where order_id = p_order_id and asked_by = v_member
  for update;
  if not found then
    raise exception 'not your order';
  end if;
  if v_status = 'new' and v_exp > v_now and (v_rung_at is null or v_rung_at <= v_now - interval '5 seconds') then
    update public.hub_orders set rung_at = v_now where order_id = p_order_id;
    insert into public.hub_audit (actor, action, detail)
    values (v_member, 'ring', jsonb_build_object('order_id', p_order_id));
  end if;
  return v_status;
end
$$;

-- Retention, once a day: orders (and so their answers) older than 7 days, audit rows older than 90 days.
create or replace function public.hub_retention() returns void
language sql set search_path = '' as $$
  delete from public.hub_orders where created_at < now() - interval '7 days';
  delete from public.hub_audit where at < now() - interval '90 days';
$$;

revoke execute on function public.hub_retention() from public, anon, authenticated, service_role;

-- cron.schedule replaces the command of the job of that name.
select cron.schedule('hub-orders-retention', '17 3 * * *', $$select public.hub_retention()$$);
