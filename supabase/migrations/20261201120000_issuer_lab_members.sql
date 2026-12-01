-- The lab flow (docs/design/supabase-issuer.md §3.11): the owner adds members from the command line, a rule may cover
-- every device, a member may add devices, and a member or a device is removed. The three earlier migrations ran on live
-- projects and stay as they are; everything here is a new column with a default, a relaxed or widened check, a new
-- function or a grant. No row is changed: the rules, devices, passes and owner record already there keep their meaning.
--
-- Release order: `supabase db push --remote`, then `supabase functions deploy issuer`. Between the two, the function
-- deployed before (v0.4.0) keeps working: it selects the columns it names, writes none of the new ones, and would read a
-- rule of devices {*} as naming a device called "*", which no request names, so such a rule grants nothing by rule
-- until the new function runs. The new function before this migration fails loud (500 on every call that reads a rule:
-- rules has no column may_add_devices), so the migration goes first.
--
-- Rollback: redeploy the previous function; this schema serves it (above). To undo the schema itself, first change the
-- rules of devices {*} to named devices (the old check refuses {*}), then drop the six functions and the two columns
-- and restore the rules check of 20261128215654_issuer.sql; the widened audit check stays, its rows being history.

-- ---- rules: a member may add devices; devices {*} is every device of the owner, present and future

alter table public.rules add column may_add_devices boolean not null default false;
alter table public.rules drop constraint rules_devices_check;
alter table public.rules add constraint rules_devices_check
  check (devices = '{*}'::text[] or public.issuer_names_ok(devices));

-- ---- devices: who added a device, when a member did (null: the owner, through issuer_upsert_device)

alter table public.devices add column added_by uuid;

-- ---- audit: the new actions

alter table public.audit drop constraint audit_action_check;
alter table public.audit add constraint audit_action_check check (action in (
  'grant', 'refuse', 'pending', 'approve', 'revoke', 'publish', 'sign_invite', 'device', 'import',
  'member_add', 'member_remove', 'device_remove'
));

-- ---- functions the issuer calls through PostgREST

-- The Auth user of an email, in any case, or null. auth.users is read as issuer_pending reads it: security definer,
-- executable by the service role only.
create function public.issuer_user_id(p_email text) returns uuid
language plpgsql stable security definer set search_path = '' as $$
declare
  v_ids uuid[];
begin
  select coalesce(array_agg(id), '{}') into v_ids from auth.users where lower(email) = lower(p_email);
  if cardinality(v_ids) > 1 then
    raise exception 'issuer_user_id: % users have the email %', cardinality(v_ids), p_email;
  end if;
  return v_ids[1];
end
$$;

-- POST /member-add: the member's rule with its audit row. An existing rule is updated and keeps its sub (the name
-- devices see; a renewal under another name turns renewal off, cli/renewal.go). A new rule gets the first free sub of
-- p_sub_base, p_sub_base-2, p_sub_base-3, ...; the advisory lock makes two adds at once pick one after the other, and
-- the unique sub catches a row written by hand meanwhile.
create function public.issuer_member_add(
  p_by uuid, p_user_id uuid, p_user_created boolean, p_sub_base text, p_devices text[], p_kinds text[],
  p_max_days integer, p_may_add_devices boolean
) returns jsonb
language plpgsql set search_path = '' as $$
declare
  v_sub text;
  v_outcome text;
  v_n integer := 1;
begin
  perform pg_advisory_xact_lock(hashtextextended('issuer_rules', 0));
  update public.rules
     set devices = p_devices, kinds = p_kinds, max_days = p_max_days, may_add_devices = p_may_add_devices
   where user_id = p_user_id
  returning sub into v_sub;
  if found then
    v_outcome := 'updated';
  else
    v_sub := p_sub_base;
    while exists (select 1 from public.rules where sub = v_sub) loop
      v_n := v_n + 1;
      v_sub := p_sub_base || '-' || v_n;
    end loop;
    insert into public.rules (user_id, sub, devices, kinds, max_days, may_add_devices)
    values (p_user_id, v_sub, p_devices, p_kinds, p_max_days, p_may_add_devices);
    v_outcome := 'added';
  end if;
  insert into public.audit (user_id, action, detail) values (p_by, 'member_add', jsonb_build_object(
    'user_id', p_user_id, 'user_created', p_user_created, 'outcome', v_outcome, 'sub', v_sub, 'devices', p_devices,
    'kinds', p_kinds, 'max_days', p_max_days, 'may_add_devices', p_may_add_devices));
  return jsonb_build_object('outcome', v_outcome, 'sub', v_sub);
end
$$;

-- GET /members: every rule with its user's email, by sub.
create function public.issuer_members() returns jsonb
language sql stable security definer set search_path = '' as $$
  select coalesce(jsonb_agg(jsonb_build_object(
           'email', u.email, 'sub', r.sub, 'devices', r.devices, 'kinds', r.kinds, 'max_days', r.max_days,
           'may_add_devices', r.may_add_devices) order by r.sub), '[]'::jsonb)
  from public.rules as r
  left join auth.users as u on u.id = r.user_id
$$;

-- POST /member-remove: the member's rule is deleted and every live pass of his revoked, in one transaction with its
-- audit row, under the owner record's row lock as revoke_and_next, and under the user's lock of issuer_grant, so a
-- grant of his either ends before and is revoked here or starts after. Without a live pass the owner record does not
-- change ('removed'). Else the owner's limit of revoke_and_next applies: at most 24 listed, or 'too_many' and nothing
-- stored (a user holds at most 8 live passes, the owner's reserve in the record, design §3.9); 'revoked' answers the
-- state the function publishes.
create function public.issuer_member_remove(p_by uuid, p_user_id uuid) returns jsonb
language plpgsql set search_path = '' as $$
declare
  c_max_listed constant integer := 24;
  v_now bigint := extract(epoch from now())::bigint;
  v_now_us bigint := floor(extract(epoch from clock_timestamp()) * 1000000)::bigint;
  v_live text[];
  v_jtis text[];
  v_rule_deleted boolean;
  v_rev_seq bigint;
  v_timestamp_us bigint;
begin
  perform 1 from public.owner_record where id = 1 for update;
  perform pg_advisory_xact_lock(hashtextextended('issuer_grant:' || p_user_id::text, 0));
  select coalesce(array_agg(jti order by jti collate "C"), '{}') into v_live from public.passes
   where user_id = p_user_id and revoked_at is null and exp > v_now;
  if cardinality(v_live) > 0 then
    select coalesce(array_agg(listed.jti order by listed.jti collate "C"), '{}') into v_jtis
    from (
      select jti from public.passes where (revoked_at is not null or jti = any (v_live)) and exp > v_now - 86400
      union
      select jti from public.imported_passes where revoked_at is not null and exp > v_now - 86400
      union
      select jti from public.imported_revocations where exp > v_now - 86400
    ) as listed;
    if cardinality(v_jtis) > c_max_listed then
      return jsonb_build_object('outcome', 'too_many', 'count', cardinality(v_jtis), 'limit', c_max_listed);
    end if;
  end if;
  delete from public.rules where user_id = p_user_id;
  v_rule_deleted := found;
  if cardinality(v_live) = 0 then
    insert into public.audit (user_id, action, detail) values (p_by, 'member_remove', jsonb_build_object(
      'user_id', p_user_id, 'rule_deleted', v_rule_deleted, 'revoked', '[]'::jsonb));
    return jsonb_build_object('outcome', 'removed', 'rule_deleted', v_rule_deleted);
  end if;
  update public.passes set revoked_at = now(), revoked_by = p_by where jti = any (v_live);
  update public.owner_record
     set rev_seq = rev_seq + 1, timestamp_us = greatest(v_now_us, timestamp_us + 1)
   where id = 1
  returning rev_seq, timestamp_us into v_rev_seq, v_timestamp_us;
  insert into public.audit (user_id, action, detail) values (p_by, 'member_remove', jsonb_build_object(
    'user_id', p_user_id, 'rule_deleted', v_rule_deleted, 'revoked', to_jsonb(v_live), 'rev_seq', v_rev_seq,
    'timestamp_us', v_timestamp_us, 'listed', cardinality(v_jtis)));
  return jsonb_build_object('outcome', 'revoked', 'rule_deleted', v_rule_deleted, 'revoked', to_jsonb(v_live),
                            'rev_seq', v_rev_seq, 'timestamp_us', v_timestamp_us, 'jtis', to_jsonb(v_jtis));
end
$$;

-- POST /devices by a member who may add devices: a new device only, kept with who added it. A name the issuer holds
-- keeps its node key ('taken' unless it is the same key): only the owner re-pins a device (issuer_upsert_device), so a
-- member cannot point the passes of a device he did not add at a node of his own.
create function public.issuer_add_device(p_by uuid, p_name text, p_key text) returns jsonb
language plpgsql set search_path = '' as $$
declare
  v_new boolean;
  v_key text;
begin
  insert into public.devices (name, node_key, added_by) values (p_name, p_key, p_by) on conflict (name) do nothing;
  v_new := found;
  if not v_new then
    select node_key into v_key from public.devices where name = p_name;
    if v_key is distinct from p_key then
      return jsonb_build_object('outcome', 'taken');
    end if;
  end if;
  insert into public.audit (user_id, action, detail) values (p_by, 'device', jsonb_build_object(
    'name', p_name, 'key', p_key, 'by_owner', false, 'new', v_new));
  return jsonb_build_object('outcome', 'stored');
end
$$;

-- POST /device-remove: the device leaves the list, so no new pass names it; nothing is revoked (a pass that names it
-- keeps working on the device until its exp). The owner (p_by_owner, the function's decision) removes any device;
-- anyone else only one he added.
create function public.issuer_remove_device(p_by uuid, p_name text, p_by_owner boolean) returns jsonb
language plpgsql set search_path = '' as $$
declare
  v_device public.devices;
begin
  if p_by_owner is null then
    raise exception 'issuer_remove_device: p_by_owner is null; the caller says whether the owner removes';
  end if;
  select * into v_device from public.devices where name = p_name for update;
  if not found then
    return jsonb_build_object('outcome', 'unknown');
  end if;
  if not p_by_owner and v_device.added_by is distinct from p_by then
    return jsonb_build_object('outcome', 'not_yours');
  end if;
  delete from public.devices where name = p_name;
  insert into public.audit (user_id, action, detail) values (p_by, 'device_remove', jsonb_build_object(
    'name', p_name, 'key', v_device.node_key, 'added_by', v_device.added_by, 'by_owner', p_by_owner));
  return jsonb_build_object('outcome', 'removed');
end
$$;

-- ---- access: as in the first migration, nothing for public, anon or authenticated; the service role executes the new
-- functions. The tables keep their grants and their row level security without policies.

revoke execute on function public.issuer_user_id(text),
  public.issuer_member_add(uuid, uuid, boolean, text, text[], text[], integer, boolean), public.issuer_members(),
  public.issuer_member_remove(uuid, uuid), public.issuer_add_device(uuid, text, text),
  public.issuer_remove_device(uuid, text, boolean)
  from public, anon, authenticated;
grant execute on function public.issuer_user_id(text),
  public.issuer_member_add(uuid, uuid, boolean, text, text[], text[], integer, boolean), public.issuer_members(),
  public.issuer_member_remove(uuid, uuid), public.issuer_add_device(uuid, text, text),
  public.issuer_remove_device(uuid, text, boolean)
  to service_role;
