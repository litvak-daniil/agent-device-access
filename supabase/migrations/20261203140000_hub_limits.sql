-- Limits of the hub, after 20261203120000_hub_review_fixes.sql: 60 orders per caller per minute, the invites a device
-- removal voids, and no Realtime frame for a deleted order. Every statement can run again.

-- POST /order: as before, and 'too_many' when the caller's orders of the last minute number 60 (the lock: one count per
-- caller at a time).
create or replace function public.hub_order_add(
  p_by uuid, p_member text, p_order_id text, p_device text, p_node_key text, p_sub text, p_kind text, p_signed text,
  p_exp double precision
) returns text
language plpgsql set search_path = '' as $$
declare
  v_device public.hub_devices;
  v_member public.hub_members;
begin
  perform pg_advisory_xact_lock(hashtextextended('hub_order_add:' || p_by, 0));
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

-- POST /devices/remove: as before, and the number of invites voided, so that a device that has not joined is removed
-- too. A new return type needs a new function.
drop function if exists public.hub_invites_void(text);
create function public.hub_invites_void(p_name text) returns integer
language sql set search_path = '' as $$
  with voided as (delete from public.hub_invites where name = p_name and used_at is null returning 1)
  select count(*)::integer from voided;
$$;
revoke execute on function public.hub_invites_void(text) from public, anon, authenticated;
grant execute on function public.hub_invites_void(text) to service_role;

-- Realtime checks no policy on a delete, so every logged-in user would get the order_id of each order deleted.
-- publish is a setting of the whole publication: stop when it carries a table besides hub_orders.
do $$
declare
  v_others text;
begin
  select string_agg(format('%I.%I', schemaname, tablename), ', ') into v_others
  from pg_catalog.pg_publication_tables
  where pubname = 'supabase_realtime' and (schemaname, tablename) <> ('public', 'hub_orders');
  if v_others is not null then
    raise exception 'supabase_realtime also publishes %, whose deletes would stop reaching Realtime too', v_others;
  end if;
end
$$;
alter publication supabase_realtime set (publish = 'insert, update');
