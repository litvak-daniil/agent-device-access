-- The live SQL of an order, after 20261204090000_hub_second_factor_reads.sql: every function that writes an order or
-- judges its time, and the three rules they share. Signatures, outcomes, errors and the clock each reads stay as they
-- were; a replaced function keeps its rights, the three new ones get theirs here. Every statement can run again.
-- 1. hub_rule_covers: a member's rule covers an order. hub_order_add and hub_member_add call it.
-- 2. hub_answer_max_bytes: the largest answer. node_answer refuses a longer one, hub_order_add reserves it.
-- 3. hub_order_state: an order's state at a time. node_take, order_ring, hub_order_add and node_answer call it.
--
-- Rollout: the function hub is the same before and after, so this migration alone.
-- Undo: the earlier bodies run again: hub_order_add, node_answer, order_ring and hub_retention of
-- 20261203180000_hub_day_budget.sql, node_take and hub_invite_add of 20261203120000_hub_review_fixes.sql,
-- hub_member_add of 20261203160000_hub_recheck_fixes.sql; the three new functions may stay.

-- ---- the rules

-- The device takes an order before its exp, at most ORDER_LIFE_S (300 s, the function's lib.ts) after the order was
-- made, and the CLI waits for a taken order's answer until exp + timeout_s + answerGrace (cli/order.go): timeout_s is
-- at most execMaxTimeoutS (600 s, node/exec.go), answerGrace is 30 s. 300 + 600 + 30.
create or replace function public.hub_answer_due() returns interval
language sql immutable set search_path = '' as $$ select interval '930 seconds' $$;

-- 256 KiB; the check on hub_answers.signed holds the same number.
create or replace function public.hub_answer_max_bytes() returns integer
language sql immutable set search_path = '' as $$ select 262144 $$;

-- A member's rule covers an order of p_kind on p_device: its devices name the device or are {*}, and its kinds name
-- the kind (CONTRACT.md "The function hub" 1).
create or replace function public.hub_rule_covers(p_devices text[], p_kinds text[], p_device text, p_kind text)
returns boolean
language sql immutable set search_path = '' as $$
  select ('*' = any(p_devices) or p_device = any(p_devices)) and p_kind = any(p_kinds)
$$;

-- An order's state at p_at: a new order is expired from its exp on, a taken one overdue from hub_answer_due() after
-- its take; else its status. 'overdue' is never stored nor answered. It takes the columns, not the row: a row argument
-- would fetch every out-of-line signed blob of the rows it is called for.
create or replace function public.hub_order_state(p_status text, p_exp timestamptz, p_taken_at timestamptz,
                                                  p_at timestamptz) returns text
language sql immutable set search_path = '' as $$
  select case
    when p_status = 'new' and p_exp <= p_at then 'expired'
    when p_status = 'taken' and p_taken_at <= p_at - public.hub_answer_due() then 'overdue'
    else p_status
  end
$$;

-- hub_order_add and hub_member_add run as their caller, the function hub's service role.
revoke execute on function public.hub_answer_max_bytes(), public.hub_rule_covers(text[], text[], text, text),
  public.hub_order_state(text, timestamptz, timestamptz, timestamptz)
  from public, anon, authenticated;
grant execute on function public.hub_answer_max_bytes(), public.hub_rule_covers(text[], text[], text, text),
  public.hub_order_state(text, timestamptz, timestamptz, timestamptz)
  to service_role;

-- ---- the RPCs (POST /rest/v1/rpc/<name>, the caller's session)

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

  -- status = 'new' lets the index hub_orders_device_status find the rows; the state decides.
  with expired as (
    update public.hub_orders set status = 'expired'
    where device = v_device and status = 'new' and public.hub_order_state(status, exp, taken_at, v_now) = 'expired'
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

-- A full answer while it is due, at most 1024 bytes once the order is overdue. The node's answers that come late are
-- short: `interrupted` after a restart, and a sleep's `slept <n>s` (up to 3600 s), under 600 bytes with the longest
-- names.
create or replace function public.node_answer(p_order_id text, p_signed text) returns void
language plpgsql security definer set search_path = '' as $$
declare
  c_late_answer_bytes constant integer := 1024;
  v_device uuid := auth.uid();
  v_exp timestamptz;
  v_taken_at timestamptz;
begin
  -- One update claims the order: of two answers at once the second finds no taken order; a refusal below undoes it.
  update public.hub_orders set status = 'answered', answered_at = clock_timestamp()
  where order_id = p_order_id and device = v_device and status = 'taken'
  returning exp, taken_at into v_exp, v_taken_at;
  if not found then
    raise exception 'not a taken order of this device';
  end if;
  if p_signed is null or octet_length(p_signed) > public.hub_answer_max_bytes() then
    raise exception 'the answer is empty or over 256 KiB';
  end if;
  if public.hub_order_state('taken', v_exp, v_taken_at, now()) = 'overdue'
     and octet_length(p_signed) > c_late_answer_bytes then
    raise exception 'the answer came after its due time and is over 1024 bytes';
  end if;
  insert into public.hub_answers (order_id, signed) values (p_order_id, p_signed);
  insert into public.hub_audit (actor, action, detail)
  values (v_device, 'answer', jsonb_build_object('order_id', p_order_id));
end
$$;

-- A member rings the device's doorbell again: the update of rung_at is a Realtime change on the device's channel. It is
-- a doorbell, not an action: no audit row. A ring within 5 s of the last changes nothing (the CLI rings at 5 s, then
-- every 30 s). It answers the stored status.
create or replace function public.order_ring(p_order_id text) returns text
language plpgsql security definer set search_path = '' as $$
declare
  v_member uuid := auth.uid();
  v_now timestamptz := clock_timestamp();
  v_status text;
  v_exp timestamptz;
  v_taken_at timestamptz;
  v_rung_at timestamptz;
begin
  select status, exp, taken_at, rung_at into v_status, v_exp, v_taken_at, v_rung_at from public.hub_orders
  where order_id = p_order_id and asked_by = v_member
  for update;
  if not found then
    raise exception 'not your order';
  end if;
  if public.hub_order_state(v_status, v_exp, v_taken_at, v_now) = 'new'
     and (v_rung_at is null or v_rung_at <= v_now - interval '5 seconds') then
    update public.hub_orders set rung_at = v_now where order_id = p_order_id;
  end if;
  return v_status;
end
$$;

-- ---- the function hub's writes (service role only)

-- POST /order, after the function signed the order. The lock: one count per caller at a time. Then the device and the
-- member's rule are read again under a share lock, so that a member or device removed (or a rule narrowed) since the
-- function read them stops the order here. p_member is the member's name, null for the owner. Nothing is stored for
-- any outcome but 'granted'.
create or replace function public.hub_order_add(
  p_by uuid, p_member text, p_order_id text, p_device text, p_node_key text, p_sub text, p_kind text, p_signed text,
  p_exp double precision
) returns text
language plpgsql set search_path = '' as $$
declare
  c_day_orders constant integer := 500;
  c_day_bytes constant bigint := 12582912; -- 12 MiB
  c_answer_reserve constant bigint := public.hub_answer_max_bytes();
  v_day_orders bigint;
  v_day_bytes bigint;
  v_device public.hub_devices;
  v_member public.hub_members;
begin
  perform pg_advisory_xact_lock(hashtextextended('hub_order_add:' || p_by, 0));
  -- An order without its answer reserves c_answer_reserve while its answer is due: new before its exp (node_take
  -- expires a new order past its exp before it takes one), or taken and not overdue. node_answer takes a later answer
  -- of at most 1024 bytes too, and then it counts by its size. octet_length of a stored text reads its size from the
  -- TOAST header, without decompressing.
  select count(*), coalesce(sum(octet_length(o.signed) + case
           when a.order_id is not null then octet_length(a.signed)
           when public.hub_order_state(o.status, o.exp, o.taken_at, now()) in ('new', 'taken') then c_answer_reserve
           else 0
         end), 0)
  into v_day_orders, v_day_bytes
  from public.hub_orders as o left join public.hub_answers as a on a.order_id = o.order_id
  where o.asked_by = p_by and o.created_at > now() - interval '24 hours';
  if v_day_orders >= c_day_orders then
    return 'day_orders_full';
  end if;
  if v_day_bytes + octet_length(p_signed) + c_answer_reserve > c_day_bytes then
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
       or not public.hub_rule_covers(v_member.devices, v_member.kinds, p_device, p_kind) then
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

-- POST /members/add: the member's row, new or replaced; a changed rule deletes the member's new orders it does not
-- cover, taken orders stay. 'name_taken': another member has that name. The update locks the member's row, so an
-- order that hub_order_add stores meanwhile is either refused by the new rule or deleted here.
create or replace function public.hub_member_add(
  p_by uuid, p_user_id uuid, p_email text, p_name text, p_devices text[], p_kinds text[]
) returns text
language plpgsql set search_path = '' as $$
declare
  v_outcome text := 'updated';
  v_deleted integer := 0;
begin
  if exists (select 1 from public.hub_members where name = p_name and user_id <> p_user_id) then
    return 'name_taken';
  end if;
  update public.hub_members set email = p_email, name = p_name, devices = p_devices, kinds = p_kinds
  where user_id = p_user_id;
  if found then
    with deleted as (
      delete from public.hub_orders
      where asked_by = p_user_id and status = 'new'
        and not public.hub_rule_covers(p_devices, p_kinds, device_name, kind)
      returning 1
    )
    select count(*)::integer into v_deleted from deleted;
  else
    insert into public.hub_members (user_id, email, name, devices, kinds)
    values (p_user_id, p_email, p_name, p_devices, p_kinds);
    v_outcome := 'added';
  end if;
  insert into public.hub_audit (actor, action, detail)
  values (p_by, 'member_add', jsonb_build_object(
    'user_id', p_user_id, 'name', p_name, 'devices', p_devices, 'kinds', p_kinds, 'outcome', v_outcome,
    'orders_deleted', v_deleted));
  return v_outcome;
end
$$;

-- POST /devices/add: the invite's hash, refused while a device of that name exists; the earlier unused invites of the
-- name are voided (the lock: one add per name).
create or replace function public.hub_invite_add(
  p_by uuid, p_token_sha256 text, p_name text, p_kinds text[], p_exp double precision
) returns text
language plpgsql set search_path = '' as $$
begin
  perform pg_advisory_xact_lock(hashtextextended('hub_invite_add:' || p_name, 0));
  if exists (select 1 from public.hub_devices where name = p_name) then
    return 'taken';
  end if;
  perform public.hub_invites_void(p_name);
  insert into public.hub_invites (token_sha256, name, kinds, created_by, exp)
  values (p_token_sha256, p_name, p_kinds, p_by, to_timestamp(p_exp));
  insert into public.hub_audit (actor, action, detail)
  values (p_by, 'device_add', jsonb_build_object('name', p_name, 'kinds', p_kinds));
  return 'added';
end
$$;

-- ---- retention, once a day (the job hub-orders-retention): orders (and so their answers) older than 2 days, audit
-- rows older than 90 days

create or replace function public.hub_retention() returns void
language sql set search_path = '' as $$
  delete from public.hub_orders where created_at < now() - interval '2 days';
  delete from public.hub_audit where at < now() - interval '90 days';
$$;
