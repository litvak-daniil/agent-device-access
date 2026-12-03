-- A day's budget per login for orders, their answers and the audit rows they make, after
-- 20261203160000_hub_recheck_fixes.sql: a Free-plan project turns read-only past 500 MB of database (SECURITY.md
-- "What the hub keeps" 5). Every statement can run again.
-- 1. hub_order_add: 'day_orders_full' when the caller's orders of the last 24 hours number 500; 'day_bytes_full' when
--    their signed orders with their answers, and this order, would come to over 12 MiB, an order whose answer is
--    still due counting 256 KiB for it. Nothing is stored for either. hub_answer_due says how long a taken order's
--    answer is due: 930 s.
-- 2. node_answer takes a signed answer of at most 1024 bytes after its due time, instead of 256 KiB.
-- 3. hub_audit keeps at most 250 refusal rows per actor in the last 24 hours, besides the 60 a minute.
-- 4. order_ring writes no audit row. node_take writes one only for a take that took or expired an order, so an order
--    makes at most three rows: order, take, answer.
-- 5. hub_retention keeps the orders, and so their answers, 2 days; the audit rows stay 90 days.
-- 6. The index hub_orders (asked_by, created_at) serves the minute's and the day's counts. It replaces
--    hub_orders_asked_by: the other reads by asked_by (the delete cascading from auth.users, the policy
--    hub_orders_of_caller, hub_member_add's delete) use its first column.
--
-- Rollout: the new function first, then this migration.
-- 1. The new function on the migrations before this one works as the old one: hub_order_add answers none of the new
--    outcomes there.
-- 2. The old function on this migration takes 'day_orders_full' and 'day_bytes_full' for unknown outcomes and answers
--    500 instead of 429 to a caller past his day; nothing is stored either way. The bound on refusal rows and the
--    index work with either function, and so do order_ring (the CLI calls it), node_answer (the node calls it) and
--    hub_retention (pg_cron calls it): the function calls none of them.
-- 3. A node of 0.13.0 that sends a long answer after its due time, after a restart say, gets 400 and drops it: a
--    reply other than 401, 429 or 5xx is final to it. By then the CLI that placed the order has stopped waiting.
-- Undo: hub_order_add of 20261203140000_hub_limits.sql, node_answer of 20261203000000_hub.sql,
-- hub_audit_refusal_bound of 20261203160000, order_ring and hub_retention of 20261203120000_hub_review_fixes.sql run
-- again; the index and hub_answer_due may stay. The orders the shorter retention deleted stay deleted.

-- ---- 6. one index for the caller's counts

create index if not exists hub_orders_asked_by_created_at on public.hub_orders (asked_by, created_at);
drop index if exists public.hub_orders_asked_by;

-- ---- 1. how long a taken order's answer is due, and POST /order: as before, and the day's budget (the lock: one
-- count per caller at a time)

-- The device takes an order before its exp, at most ORDER_LIFE_S (300 s, the function's lib.ts) after the order was
-- made, and the CLI waits for a taken order's answer until exp + timeout_s + answerGrace (cli/order.go): timeout_s is
-- at most execMaxTimeoutS (600 s, node/exec.go), answerGrace is 30 s. 300 + 600 + 30.
create or replace function public.hub_answer_due() returns interval
language sql immutable set search_path = '' as $$ select interval '930 seconds' $$;
revoke execute on function public.hub_answer_due() from public, anon, authenticated;
grant execute on function public.hub_answer_due() to service_role;

create or replace function public.hub_order_add(
  p_by uuid, p_member text, p_order_id text, p_device text, p_node_key text, p_sub text, p_kind text, p_signed text,
  p_exp double precision
) returns text
language plpgsql set search_path = '' as $$
declare
  c_day_orders constant integer := 500;
  c_day_bytes constant bigint := 12582912; -- 12 MiB
  c_answer_reserve constant bigint := 262144; -- the largest answer node_answer takes, 256 KiB
  v_day_orders bigint;
  v_day_bytes bigint;
  v_device public.hub_devices;
  v_member public.hub_members;
begin
  perform pg_advisory_xact_lock(hashtextextended('hub_order_add:' || p_by, 0));
  -- An order without its answer reserves c_answer_reserve while its answer is due: new before its exp (node_take
  -- expires a new order past its exp before it takes one), or taken less than hub_answer_due() ago. node_answer takes
  -- a later answer of at most 1024 bytes too, and then it counts by its size. octet_length of a stored text reads its
  -- size from the TOAST header, without decompressing.
  select count(*), coalesce(sum(octet_length(o.signed) + case
           when a.order_id is not null then octet_length(a.signed)
           when o.status = 'new' and o.exp > now() then c_answer_reserve
           when o.status = 'taken' and o.taken_at > now() - public.hub_answer_due() then c_answer_reserve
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

-- ---- 2. node_answer: a full answer while it is due, at most 1024 bytes after. The node's answers that come late
-- are short: `interrupted` after a restart, and a sleep's `slept <n>s` (up to 3600 s), under 600 bytes with the
-- longest names.

create or replace function public.node_answer(p_order_id text, p_signed text) returns void
language plpgsql security definer set search_path = '' as $$
declare
  c_late_answer_bytes constant integer := 1024;
  v_device uuid := auth.uid();
  v_taken_at timestamptz;
begin
  update public.hub_orders set status = 'answered', answered_at = clock_timestamp()
  where order_id = p_order_id and device = v_device and status = 'taken'
  returning taken_at into v_taken_at;
  if not found then
    raise exception 'not a taken order of this device';
  end if;
  if p_signed is null or octet_length(p_signed) > 262144 then
    raise exception 'the answer is empty or over 256 KiB';
  end if;
  if v_taken_at <= now() - public.hub_answer_due() and octet_length(p_signed) > c_late_answer_bytes then
    raise exception 'the answer came after its due time and is over 1024 bytes';
  end if;
  insert into public.hub_answers (order_id, signed) values (p_order_id, p_signed);
  insert into public.hub_audit (actor, action, detail)
  values (v_device, 'answer', jsonb_build_object('order_id', p_order_id));
end
$$;

-- ---- 3. at most 250 refusal rows per actor in the last 24 hours, and 60 in the last minute

-- A refusal row past either bound is not written (null skips the insert); the caller is refused all the same. The
-- lock: one count per actor at a time.
create or replace function public.hub_audit_refusal_bound() returns trigger
language plpgsql set search_path = '' as $$
declare
  c_day_refusals constant integer := 250;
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

-- ---- 4. a ring is a doorbell: it writes no audit row. A ring within 5 s of the last changes nothing (the CLI rings
-- at 5 s, then every 30 s).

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
  end if;
  return v_status;
end
$$;

-- ---- 5. retention, once a day: orders (and so their answers) older than 2 days, audit rows older than 90 days

create or replace function public.hub_retention() returns void
language sql set search_path = '' as $$
  delete from public.hub_orders where created_at < now() - interval '2 days';
  delete from public.hub_audit where at < now() - interval '90 days';
$$;
