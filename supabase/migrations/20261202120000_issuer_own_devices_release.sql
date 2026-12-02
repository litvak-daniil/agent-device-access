-- Replaced functions keep their signatures, so the v0.9.0 function runs on this schema (supabase/README.md).

-- ---- a rule covers the devices its member added

create or replace function public.issuer_rule_covers(p_rule public.rules, p_devices text[], p_kinds text[], p_days integer)
returns boolean
language sql stable set search_path = '' as $$
  select p_rule.user_id is not null
     and (p_rule.devices = '{*}'::text[]
          or p_devices <@ (p_rule.devices || array(select name from public.devices where added_by = p_rule.user_id)))
     and p_kinds <@ p_rule.kinds
     and p_days <= p_rule.max_days
$$;

-- ---- release: logout frees a place under the cap without taking one in the owner record

alter table public.passes add column released_at timestamptz;

alter table public.audit drop constraint audit_action_check;
alter table public.audit add constraint audit_action_check check (action in (
  'grant', 'refuse', 'pending', 'approve', 'revoke', 'publish', 'sign_invite', 'device', 'import',
  'member_add', 'member_remove', 'device_remove', 'release'
));

create function public.issuer_release(p_jti text, p_by uuid) returns jsonb
language plpgsql set search_path = '' as $$
begin
  if not exists (select 1 from public.passes where jti = p_jti and user_id = p_by) then
    return jsonb_build_object('outcome', 'not_yours');
  end if;
  update public.passes set released_at = now() where jti = p_jti and released_at is null;
  if found then
    insert into public.audit (user_id, action, detail) values (p_by, 'release', jsonb_build_object('jti', p_jti));
  end if;
  return jsonb_build_object('outcome', 'released');
end
$$;

-- As in 20261201200000_issuer_rules_only.sql, with released passes out of the cap.
create or replace function public.issuer_grant(
  p_user_id uuid, p_email text, p_jti text, p_sub text, p_sender_key text, p_hosts jsonb, p_kinds text[],
  p_days integer, p_exp bigint, p_via text
) returns jsonb
language plpgsql set search_path = '' as $$
declare
  c_max_live_passes constant integer := 8;
  v_rule public.rules;
  v_live integer;
begin
  if p_via is null or p_via not in ('owner', 'rule') then
    raise exception 'issuer_grant: via % is neither owner nor rule', p_via;
  end if;
  if p_via = 'rule' then
    perform pg_advisory_xact_lock(hashtextextended('issuer_grant:' || p_user_id::text, 0));
    select * into v_rule from public.rules where user_id = p_user_id;
    if not found then
      return jsonb_build_object('outcome', 'no_rule');
    end if;
    if split_part(p_sub, '_', 1) <> v_rule.sub
       or not public.issuer_rule_covers(v_rule, public.issuer_host_names(p_hosts), p_kinds, p_days) then
      return jsonb_build_object('outcome', 'outside_rule');
    end if;
    select count(*) into v_live from public.passes
     where user_id = p_user_id and via is distinct from 'owner' and revoked_at is null and released_at is null
       and exp > extract(epoch from now())::bigint;
    if v_live >= c_max_live_passes then
      return jsonb_build_object('outcome', 'too_many_passes', 'count', v_live, 'limit', c_max_live_passes);
    end if;
  end if;
  insert into public.passes (jti, user_id, email, sub, sender_key, hosts, kinds, exp, via)
  values (p_jti, p_user_id, lower(p_email), p_sub, p_sender_key, p_hosts, p_kinds, p_exp, p_via);
  insert into public.audit (user_id, action, detail) values (p_user_id, 'grant', jsonb_build_object(
    'jti', p_jti, 'sub', p_sub, 'hosts', p_hosts, 'kinds', p_kinds, 'days', p_days, 'exp', p_exp, 'via', p_via));
  return jsonb_build_object('outcome', 'granted');
end
$$;

-- Released passes, which the cap does not bound, take only the room the unreleased ones leave; `left` names the rest.
create or replace function public.issuer_revoke_member(p_by uuid, p_user_id uuid, p_email text, p_remove boolean)
returns jsonb
language plpgsql set search_path = '' as $$
declare
  c_max_listed constant integer := 24;
  c_max_listed_by_revoke constant integer := 16;
  v_limit integer;
  v_now bigint := extract(epoch from now())::bigint;
  v_now_us bigint := floor(extract(epoch from clock_timestamp()) * 1000000)::bigint;
  v_ids uuid[];
  v_rule public.rules;
  v_live text[];
  v_live_exps jsonb;
  v_released jsonb;
  v_fit text[];
  v_left jsonb;
  v_revoked text[];
  v_mine_listed integer;
  v_jtis text[];
  v_rev_seq bigint;
  v_timestamp_us bigint;
begin
  if p_remove is null then
    raise exception 'issuer_revoke_member: p_remove is null; the caller says whether a member remove revokes';
  end if;
  v_limit := case when p_remove then c_max_listed else c_max_listed_by_revoke end;
  perform 1 from public.owner_record where id = 1 for update;
  if p_user_id is not null then
    perform pg_advisory_xact_lock(hashtextextended('issuer_grant:' || p_user_id::text, 0));
  end if;
  v_ids := public.issuer_member_ids(p_user_id, p_email);
  select * into v_rule from public.rules where user_id = p_user_id;
  select coalesce(array_agg(p.jti order by p.jti collate "C") filter (where p.released_at is null), '{}'),
         coalesce(jsonb_agg(jsonb_build_object('jti', p.jti, 'exp', p.exp) order by p.exp, p.jti), '[]'::jsonb),
         coalesce(jsonb_agg(jsonb_build_object('jti', p.jti, 'exp', p.exp) order by p.exp desc, p.jti)
                    filter (where p.released_at is not null), '[]'::jsonb)
    into v_live, v_live_exps, v_released
    from public.passes as p
   where p.user_id = any (v_ids) and p.via is distinct from 'owner' and p.revoked_at is null and p.exp > v_now
     and not public.issuer_rule_covers(v_rule, public.issuer_host_names(p.hosts), p.kinds,
                                       public.issuer_pass_days(p.exp, p.issued_at));
  select count(*) into v_mine_listed from public.passes
   where user_id = any (v_ids) and via is distinct from 'owner' and revoked_at is not null and exp > v_now - 86400;
  if jsonb_array_length(v_live_exps) = 0 and v_mine_listed = 0 then
    return jsonb_build_object('outcome', 'nothing');
  end if;
  select coalesce(array_agg(listed.jti order by listed.jti collate "C"), '{}') into v_jtis
  from (
    select jti from public.issuer_listed(v_now - 86400) as jti
    union
    select unnest(v_live)
  ) as listed;
  select coalesce(array_agg(r.value ->> 'jti') filter (where r.n <= v_limit - cardinality(v_jtis)), '{}'),
         coalesce(jsonb_agg(r.value order by (r.value ->> 'exp')::bigint, r.value ->> 'jti')
                    filter (where r.n > v_limit - cardinality(v_jtis)), '[]'::jsonb)
    into v_fit, v_left
    from jsonb_array_elements(v_released) with ordinality as r(value, n);
  if cardinality(v_jtis) > v_limit or (cardinality(v_live) + cardinality(v_fit) = 0 and v_mine_listed = 0) then
    return jsonb_build_object('outcome', 'too_many', 'count', cardinality(v_jtis) + jsonb_array_length(v_released),
                              'limit', v_limit, 'live', v_live_exps);
  end if;
  v_revoked := array(select j from unnest(v_live || v_fit) as j order by j collate "C");
  v_jtis := array(select j from unnest(v_jtis || v_fit) as j order by j collate "C");
  update public.passes set revoked_at = now(), revoked_by = p_by where jti = any (v_revoked);
  update public.owner_record
     set rev_seq = rev_seq + 1, timestamp_us = greatest(v_now_us, timestamp_us + 1)
   where id = 1
  returning rev_seq, timestamp_us into v_rev_seq, v_timestamp_us;
  insert into public.audit (user_id, action, detail) values (p_by, 'revoke', jsonb_build_object(
    'member', p_user_id, 'revoked', to_jsonb(v_revoked), 'left', v_left, 'remove', p_remove, 'by_owner', true,
    'rev_seq', v_rev_seq, 'timestamp_us', v_timestamp_us, 'listed', cardinality(v_jtis)));
  return jsonb_build_object('outcome', 'revoked', 'revoked', to_jsonb(v_revoked), 'left', v_left, 'rev_seq', v_rev_seq,
                            'timestamp_us', v_timestamp_us, 'jtis', to_jsonb(v_jtis));
end
$$;

-- ---- every node key the issuer held: a member cannot point a removed device's passes at a name of his own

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

-- Keys removed before this migration, as the audit names them; whose they were is not kept, so only the owner re-pins.
insert into public.retired_keys (node_key)
select key from (
  select detail ->> 'key' as key from public.audit where action in ('device', 'device_remove')
  union
  select detail ->> 'previous_key' from public.audit where action = 'device'
) as seen
where key is not null and key not in (select node_key from public.devices)
on conflict do nothing;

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

-- ---- access: the replaced functions keep their grants

revoke execute on function public.issuer_release(text, uuid), public.issuer_retire_key() from public, anon, authenticated;
grant execute on function public.issuer_release(text, uuid) to service_role;
