-- The issuer remembers every node key it held, so a member cannot point a removed device's passes at a name of his own.
-- Replaced functions keep their signatures, so the v0.9.0 function runs on this schema (supabase/README.md).

create table public.retired_keys (
  node_key text primary key,
  added_by uuid, -- null: the owner's, or not known
  retired_at timestamptz not null default now()
);
alter table public.retired_keys enable row level security;
revoke all on table public.retired_keys from public, anon, authenticated;
grant select, insert, update, delete on table public.retired_keys to service_role;

-- A trigger, so that remove, member remove and a re-pin retire the key from any function, the v0.9.0 one's too.
create function public.issuer_retire_key() returns trigger
language plpgsql set search_path = '' as $$
begin
  if tg_op = 'UPDATE' and new.node_key = old.node_key then
    return null;
  end if;
  insert into public.retired_keys (node_key, added_by) values (old.node_key, old.added_by)
  on conflict (node_key) do update set added_by = excluded.added_by, retired_at = now();
  return null;
end
$$;
create trigger devices_retire_key after delete or update of node_key on public.devices
for each row execute function public.issuer_retire_key();

-- Keys the audit names that no device holds, each with its holder at its latest event; a function, so pgTAP runs it.
create function public.issuer_retire_audited_keys() returns void
language sql set search_path = '' as $$
  insert into public.retired_keys (node_key, added_by)
  select distinct on (key) key, added_by from (
    select detail ->> 'key' as key, (detail ->> 'added_by')::uuid as added_by, at, id
      from public.audit where action = 'device_remove'
    union all
    select detail ->> 'key', null, at, id
      from public.audit where action = 'device' and (detail ->> 'by_owner') is distinct from 'false'
    union all
    select detail ->> 'previous_key', (detail ->> 'previous_added_by')::uuid, at, id
      from public.audit where action = 'device' and (detail ->> 'by_owner') is distinct from 'false'
    union all
    select detail ->> 'key', user_id, at, id
      from public.audit
     where action = 'device' and detail ->> 'by_owner' = 'false' and (detail ->> 'new') is distinct from 'false'
  ) as seen
  where key is not null and key not in (select node_key from public.devices)
  order by key, at desc, id desc
  on conflict (node_key) do nothing
$$;
select public.issuer_retire_audited_keys();

-- As in 20261201200000_issuer_rules_only.sql, and a key retired from someone else's device is 'taken' (retired).
create or replace function public.issuer_add_device(p_by uuid, p_name text, p_key text) returns jsonb
language plpgsql set search_path = '' as $$
declare
  c_max_devices constant integer := 64;
  v_key text;
begin
  perform pg_advisory_xact_lock(hashtextextended('issuer_devices', 0));
  select node_key into v_key from public.devices where name = p_name;
  if found and v_key is distinct from p_key then
    return jsonb_build_object('outcome', 'taken');
  end if;
  if not found then
    if exists (select 1 from public.devices where node_key = p_key) then
      return jsonb_build_object('outcome', 'key_taken');
    end if;
    if exists (select 1 from public.retired_keys where node_key = p_key and added_by is distinct from p_by) then
      return jsonb_build_object('outcome', 'taken', 'retired', true);
    end if;
    if (select count(*) from public.devices) >= c_max_devices then
      return jsonb_build_object('outcome', 'full', 'limit', c_max_devices);
    end if;
    insert into public.devices (name, node_key, added_by) values (p_name, p_key, p_by);
  end if;
  insert into public.audit (user_id, action, detail) values (p_by, 'device', jsonb_build_object(
    'name', p_name, 'key', p_key, 'by_owner', false, 'new', v_key is null));
  return jsonb_build_object('outcome', 'stored');
end
$$;

-- As in 20261201200000_issuer_rules_only.sql, but whatever the key, the owner's registration makes the device his.
create or replace function public.issuer_upsert_device(p_by uuid, p_name text, p_key text) returns jsonb
language plpgsql set search_path = '' as $$
declare
  c_max_devices constant integer := 64;
  v_previous public.devices;
  v_holder text;
begin
  perform pg_advisory_xact_lock(hashtextextended('issuer_devices', 0));
  select name into v_holder from public.devices where node_key = p_key and name <> p_name;
  if found then
    return jsonb_build_object('outcome', 'key_taken', 'name', v_holder);
  end if;
  select * into v_previous from public.devices where name = p_name for update;
  if not found and (select count(*) from public.devices) >= c_max_devices then
    return jsonb_build_object('outcome', 'full', 'limit', c_max_devices);
  end if;
  insert into public.devices (name, node_key) values (p_name, p_key)
  on conflict (name) do update set node_key = excluded.node_key, added_by = null, updated_at = now();
  insert into public.audit (user_id, action, detail) values (p_by, 'device', jsonb_build_object(
    'name', p_name, 'key', p_key, 'previous_key', v_previous.node_key, 'previous_added_by', v_previous.added_by,
    'by_owner', true));
  return jsonb_build_object('outcome', 'stored');
end
$$;

revoke execute on function public.issuer_retire_key(), public.issuer_retire_audited_keys() from public, anon, authenticated;
