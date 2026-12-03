-- Fixes of the hub's security re-check, after 20261203140000_hub_limits.sql. Every statement can run again.
-- 1. hub_audit keeps at most 60 refusal rows per actor per minute: a trigger drops the rest, whoever inserts them.
-- 2. hub_member_add: a changed rule deletes the member's orders still new that it does not cover.
--
-- Rollout, either order works:
-- 1. The function before this migration's branch, on this migration: it gets both fixes, since it writes refusals
--    into hub_audit and calls hub_member_add with the same arguments for the same outcomes; it still takes a member
--    named Owner in another case than owner until the new function is deployed.
-- 2. The new function on the migrations before this one: it works as the old one there, refusing every case of the
--    name owner; the refusal rows stay unbounded and a narrowed rule leaves the new orders until this migration runs.

-- ---- 1. at most 60 refusal rows per actor per minute

create index if not exists hub_audit_refusals on public.hub_audit (actor, at) where action = 'refuse';

-- A refusal row past the 60 of its actor's last minute is not written (null skips the insert); the caller is refused
-- all the same. The lock: one count per actor at a time.
create or replace function public.hub_audit_refusal_bound() returns trigger
language plpgsql set search_path = '' as $$
begin
  perform pg_advisory_xact_lock(hashtextextended('hub_audit_refusal_bound:' || new.actor, 0));
  if (select count(*) from public.hub_audit
      where actor = new.actor and action = 'refuse' and at > now() - interval '1 minute') >= 60
  then
    return null;
  end if;
  return new;
end
$$;
revoke execute on function public.hub_audit_refusal_bound() from public, anon, authenticated, service_role;

create or replace trigger hub_audit_refusal_bound before insert on public.hub_audit
for each row when (new.action = 'refuse') execute function public.hub_audit_refusal_bound();

-- ---- 2. POST /members/add: as before, and a changed rule deletes the member's new orders it does not cover (device
-- not named and no *, or kind not named). Taken orders stay. The update locks the member's row, so an order that
-- hub_order_add stores meanwhile is either refused by the new rule or deleted here.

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
        and not (('*' = any(p_devices) or device_name = any(p_devices)) and kind = any(p_kinds))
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
