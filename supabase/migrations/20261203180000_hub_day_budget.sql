-- A day's budget per login for orders, their answers and refusal rows, after 20261203160000_hub_recheck_fixes.sql: a
-- Free-plan project turns read-only past 500 MB of database (SECURITY.md "What the hub keeps" 5). Every statement can
-- run again.
-- 1. hub_order_add: 'day_orders_full' when the caller's orders of the last 24 hours number 1000; 'day_bytes_full' when
--    their signed orders with their answers, and this order, would come to over 8 MiB. Nothing is stored for either.
-- 2. hub_audit keeps at most 500 refusal rows per actor in the last 24 hours, besides the 60 a minute.
-- 3. The index hub_orders (asked_by, created_at) serves the minute's and the day's counts. It replaces
--    hub_orders_asked_by: the other reads by asked_by (the delete cascading from auth.users, the policy
--    hub_orders_of_caller, hub_member_add's delete) use its first column.
--
-- Rollout: the new function first, then this migration.
-- 1. The new function on the migrations before this one works as the old one: hub_order_add answers none of the new
--    outcomes there.
-- 2. The old function on this migration takes 'day_orders_full' and 'day_bytes_full' for unknown outcomes and answers
--    500 instead of 429 to a caller past his day; nothing is stored either way. The bound on refusal rows and the
--    index work with either function.
-- Undo: hub_order_add of 20261203140000_hub_limits.sql and hub_audit_refusal_bound of 20261203160000 run again; the
-- index may stay.

-- ---- 3. one index for the caller's counts

create index if not exists hub_orders_asked_by_created_at on public.hub_orders (asked_by, created_at);
drop index if exists public.hub_orders_asked_by;

-- ---- 1. POST /order: as before, and the day's budget (the lock: one count per caller at a time)

create or replace function public.hub_order_add(
  p_by uuid, p_member text, p_order_id text, p_device text, p_node_key text, p_sub text, p_kind text, p_signed text,
  p_exp double precision
) returns text
language plpgsql set search_path = '' as $$
declare
  c_day_orders constant integer := 1000;
  c_day_bytes constant bigint := 8388608; -- 8 MiB
  v_day_orders bigint;
  v_day_bytes bigint;
  v_device public.hub_devices;
  v_member public.hub_members;
begin
  perform pg_advisory_xact_lock(hashtextextended('hub_order_add:' || p_by, 0));
  -- octet_length of a stored text reads its size from the TOAST header, without decompressing it.
  select count(*), coalesce(sum(octet_length(o.signed) + coalesce(octet_length(a.signed), 0)), 0)
  into v_day_orders, v_day_bytes
  from public.hub_orders as o left join public.hub_answers as a on a.order_id = o.order_id
  where o.asked_by = p_by and o.created_at > now() - interval '24 hours';
  if v_day_orders >= c_day_orders then
    return 'day_orders_full';
  end if;
  if v_day_bytes + octet_length(p_signed) > c_day_bytes then
    return 'day_bytes_full';
  end if;
  if (select count(*) from public.hub_orders where asked_by = p_by and created_at > now() - interval '1 minute') >= 60
  then
    return 'too_many';
  end if;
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

-- ---- 2. at most 500 refusal rows per actor in the last 24 hours, and 60 in the last minute

-- A refusal row past either bound is not written (null skips the insert); the caller is refused all the same. The
-- lock: one count per actor at a time.
create or replace function public.hub_audit_refusal_bound() returns trigger
language plpgsql set search_path = '' as $$
declare
  c_day_refusals constant integer := 500;
begin
  perform pg_advisory_xact_lock(hashtextextended('hub_audit_refusal_bound:' || new.actor, 0));
  if (select count(*) from public.hub_audit
      where actor = new.actor and action = 'refuse' and at > now() - interval '1 minute') >= 60
  then
    return null;
  end if;
  if (select count(*) from public.hub_audit
      where actor = new.actor and action = 'refuse' and at > now() - interval '24 hours') >= c_day_refusals
  then
    return null;
  end if;
  return new;
end
$$;
revoke execute on function public.hub_audit_refusal_bound() from public, anon, authenticated, service_role;
