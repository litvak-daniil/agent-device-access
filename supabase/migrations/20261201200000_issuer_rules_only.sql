-- Passes only by rule, and room in the owner record that member remove can always use (docs/design/supabase-issuer.md
-- §3.12). The four earlier migrations ran on live projects and stay as they are: everything here is a new or replaced
-- function, a new column, a new index, or a drop of the approval path's functions.
--
-- What changes, and why:
-- 1. No approvals. A pass comes from the member's current rule (POST /pass without sub) or from the owner's own `pass`
--    (with sub); a request outside the rule is refused with the `member add` that would widen it. issuer_request,
--    issuer_approve and issuer_pending are dropped: an approval never expired, and it outlived a member remove and a
--    narrowed rule. The table `requests` stays as it is, unused (nothing reads or writes it from here on): its rows are
--    history, and dropping a table needs the owner's own yes; a later release drops it. The audit rows (actions
--    'pending', 'approve') stay as history too.
-- 2. issuer_grant checks the rule again under the user's lock (a grant read before a member remove or a narrowed rule
--    gave a pass the rule no longer covers), counts only passes not granted via 'owner' toward the cap of 8, and keeps
--    `via` and the holder's email on the pass.
-- 3. Room in the owner record (24 listed revoked passes). Every revoke but member remove stops at 16 listed: a user's
--    own revoke, logout, the owner's revoke of one pass, import, and the revocation of a narrowed rule. The last 8
--    places are only for member remove (issuer_revoke_member with p_remove), and one user holds at most 8 live passes
--    not granted via 'owner' (the cap), so one member remove always lists them all. A second member remove before the
--    first one's passes leave the record (a day after they expire) may find no room: it deletes the rule and the
--    member's devices all the same and says until when the passes stay valid. Nothing listed is ever dropped before
--    its exp plus a day.
-- 4. member remove in two steps: issuer_member_remove deletes the rule (so no new pass is granted) and the devices the
--    member added, with no publication and no capacity check; then, after the function's board check,
--    issuer_revoke_member revokes the live passes and stores the next owner record. A member remove that failed to
--    publish republishes when run again (the member's revoked passes are still listed). A member whose Auth user was
--    deleted in the dashboard is found by the email kept on his passes.
-- 5. member add revokes the member's live passes that the new rule does not cover (devices, kinds, days), within the
--    16 of every revoke; the CLI then gets a pass by the new rule on the next command.
-- 6. devices: one node key per name (unique), at most 64 (the most one pass names), and an owner's re-pin with a new
--    key makes the device the owner's (added_by null).
--
-- Before `db push`: `select node_key, count(*) from public.devices group by 1 having count(*) > 1` must return no row,
-- or the unique index fails the migration (it runs in one transaction: nothing is applied).
--
-- Release order: `supabase db push --remote`, then `supabase functions deploy issuer` right after. Between the two the
-- function deployed before (v0.8.0) fails loud and grants nothing: its grant calls issuer_grant with p_request_id
-- (dropped: 500), /requests, /approve and a request outside the rule call issuer_pending, issuer_approve and
-- issuer_request (dropped: 500), member remove calls issuer_member_remove(uuid, uuid) (dropped: 500); nothing is
-- written to `requests`; its revoke, import and member add keep working, under the new limits; its POST /devices takes
-- an outcome 'key_taken' or 'full' for done (it does not read the outcome), so add no device in that minute. The new
-- function before this migration fails loud too (500 on every grant: no issuer_grant with p_days).
--
-- Rollback: the v0.8.0 function needs its functions back first, in a new migration (the table `requests` is still
-- there): issuer_request, issuer_approve, issuer_pending as 20261128215654_issuer.sql has them, issuer_grant with
-- p_request_id as 20261130120000_issuer_live_pass_cap.sql has it, issuer_member_remove(uuid, uuid) as
-- 20261201120000_issuer_lab_members.sql has it. The new columns, the index and the new functions may stay: the old
-- function names the columns it reads and never calls the new functions. Then deploy the v0.8.0 function. A pass the
-- new function granted keeps working either way.

-- ---- 1. the approval path goes

drop function public.issuer_request(uuid, text, text[], text[], integer, text);
drop function public.issuer_approve(uuid, uuid);
drop function public.issuer_pending();
drop function public.issuer_grant(uuid, uuid, text, text, text, jsonb, text[], bigint, text);
-- Kept, unused: its rows are the history of the approvals, and a DROP TABLE waits for the owner's own yes.
comment on table public.requests is 'unused since v0.9.0 (approvals removed); dropped in a later release';
-- Replaced below by issuer_member_remove(uuid, uuid, text) and issuer_revoke_member: no overload stays to choose from.
drop function public.issuer_member_remove(uuid, uuid);

-- ---- 2. a pass keeps how it was granted and the holder's email

-- via: 'owner' (the owner's `pass`), 'rule', or 'approval' (granted before this migration); null only for a pass whose
-- audit grant row was deleted before this migration, counted as a member's (it is not 'owner'). email: lowercase, from
-- Auth at the grant; null for a user without one or one already deleted when this migration ran.
alter table public.passes add column via text check (via in ('owner', 'rule', 'approval'));
alter table public.passes add column email text;
update public.passes as p set via = a.detail ->> 'via'
  from public.audit as a
 where a.action = 'grant' and a.detail ->> 'jti' = p.jti;
update public.passes as p set email = lower(u.email) from auth.users as u where u.id = p.user_id;
create index passes_user_id on public.passes (user_id);
create index passes_email on public.passes (email);

-- ---- 3. devices: one node key per name

create unique index devices_node_key on public.devices (node_key);

-- ---- helpers

-- The names of a pass's hosts ([{name, key}, ...]).
create function public.issuer_host_names(p_hosts jsonb) returns text[]
language sql immutable set search_path = '' as $$
  select coalesce(array_agg(host ->> 'name'), '{}') from jsonb_array_elements(p_hosts) as host
$$;

-- The whole days a stored pass was granted for: exp is the function's clock plus days * 86400, issued_at the database's
-- a moment later, so the difference rounds to the days asked.
create function public.issuer_pass_days(p_exp bigint, p_issued_at timestamptz) returns integer
language sql immutable set search_path = '' as $$
  select round((p_exp - extract(epoch from p_issued_at)) / 86400.0)::integer
$$;

-- A pass of these devices, kinds and days is inside the rule: every device (or the rule is every device, {*}), every
-- kind, at most max_days. No rule (a null row) covers nothing.
create function public.issuer_rule_covers(p_rule public.rules, p_devices text[], p_kinds text[], p_days integer)
returns boolean
language sql immutable set search_path = '' as $$
  select p_rule.user_id is not null
     and (p_rule.devices = '{*}'::text[] or p_devices <@ p_rule.devices)
     and p_kinds <@ p_rule.kinds
     and p_days <= p_rule.max_days
$$;

-- The jtis the owner record lists now: revoked passes of the three tables whose exp is later than p_cutoff (a day ago).
create function public.issuer_listed(p_cutoff bigint) returns setof text
language sql stable set search_path = '' as $$
  select jti from public.passes where revoked_at is not null and exp > p_cutoff
  union
  select jti from public.imported_passes where revoked_at is not null and exp > p_cutoff
  union
  select jti from public.imported_revocations where exp > p_cutoff
$$;

-- The user ids of a member: the Auth user of his email (null when it was deleted) and every user id that a pass of
-- that email names, granted other than via 'owner'.
create function public.issuer_member_ids(p_user_id uuid, p_email text) returns uuid[]
language sql stable set search_path = '' as $$
  select coalesce(array_agg(distinct id), '{}') from (
    select p_user_id as id where p_user_id is not null
    union
    select user_id from public.passes where email = lower(p_email) and via is distinct from 'owner'
  ) as ids
$$;

-- ---- POST /pass: the grant (§3.12.2)

-- Via 'rule': under the user's lock (member add, member remove and issuer_revoke_member take it too), the rule is read
-- again and must cover the pass ('no_rule', 'outside_rule' otherwise), and the user holds at most 8 live passes not
-- granted via 'owner' ('too_many_passes'). Via 'owner': the owner's pass, no rule and no cap. The pass is recorded with
-- its audit row before the function returns it.
create function public.issuer_grant(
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
     where user_id = p_user_id and via is distinct from 'owner' and revoked_at is null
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

-- ---- POST /revoke and POST /import: at most 16 listed (§3.12.3)

-- As 20261128225818_issuer_review_fixes.sql, with one limit for the owner and users alike: a revoke that adds a jti to
-- the list is refused when more than 16 would be listed ('too_many', nothing stored). A jti listed already adds nothing:
-- its revoke stores and republishes the next record whatever the count, so a state stored but not published (a 502)
-- is always published again by the same revoke.
create or replace function public.revoke_and_next(p_jti text, p_by uuid, p_by_owner boolean) returns jsonb
language plpgsql set search_path = '' as $$
declare
  c_max_listed_by_revoke constant integer := 16;
  v_cutoff bigint := extract(epoch from now())::bigint - 86400;
  v_now_us bigint := floor(extract(epoch from clock_timestamp()) * 1000000)::bigint;
  v_jtis text[];
  v_adds boolean;
  v_rev_seq bigint;
  v_timestamp_us bigint;
begin
  if p_by_owner is null then
    raise exception 'revoke_and_next: p_by_owner is null; the caller says whether the owner revokes';
  end if;
  perform 1 from public.owner_record where id = 1 for update;
  if not exists (select 1 from public.passes where jti = p_jti)
     and not exists (select 1 from public.imported_passes where jti = p_jti)
     and not exists (select 1 from public.imported_revocations where jti = p_jti) then
    return jsonb_build_object('outcome', 'unknown');
  end if;
  if not p_by_owner and not exists (select 1 from public.passes where jti = p_jti and user_id = p_by) then
    return jsonb_build_object('outcome', 'not_yours');
  end if;
  v_adds := not exists (select 1 from public.issuer_listed(v_cutoff) as listed where listed = p_jti)
    and (exists (select 1 from public.passes where jti = p_jti and exp > v_cutoff)
         or exists (select 1 from public.imported_passes where jti = p_jti and exp > v_cutoff));
  select coalesce(array_agg(listed.jti order by listed.jti collate "C"), '{}') into v_jtis
  from (
    select jti from public.issuer_listed(v_cutoff) as jti
    union
    select p_jti where v_adds
  ) as listed;
  if v_adds and cardinality(v_jtis) > c_max_listed_by_revoke then
    return jsonb_build_object('outcome', 'too_many', 'count', cardinality(v_jtis), 'limit', c_max_listed_by_revoke);
  end if;
  update public.passes set revoked_at = now(), revoked_by = p_by where jti = p_jti and revoked_at is null;
  update public.imported_passes set revoked_at = now(), revoked_by = p_by where jti = p_jti and revoked_at is null;
  update public.owner_record
     set rev_seq = rev_seq + 1, timestamp_us = greatest(v_now_us, timestamp_us + 1)
   where id = 1
  returning rev_seq, timestamp_us into v_rev_seq, v_timestamp_us;
  insert into public.audit (user_id, action, detail) values (p_by, 'revoke', jsonb_build_object(
    'jti', p_jti, 'by_owner', p_by_owner, 'rev_seq', v_rev_seq, 'timestamp_us', v_timestamp_us,
    'listed', cardinality(v_jtis)));
  return jsonb_build_object('outcome', 'revoked', 'rev_seq', v_rev_seq, 'timestamp_us', v_timestamp_us,
                            'jtis', to_jsonb(v_jtis));
end
$$;

-- As 20261128225818_issuer_review_fixes.sql, with the limit of every revoke but member remove: more than 16 listed
-- after the import stores nothing ('too_many').
create or replace function public.issuer_import(
  p_by uuid, p_rev_seq bigint, p_timestamp_us bigint, p_revoked jsonb, p_passes jsonb
) returns jsonb
language plpgsql set search_path = '' as $$
declare
  c_max_listed_by_revoke constant integer := 16;
  c_max_exp_ahead_s constant integer := 31 * 86400;
  v_now bigint := extract(epoch from now())::bigint;
  v_record public.owner_record;
  v_applied boolean;
  v_listed integer;
  v_revoked_stored integer;
  v_passes_stored integer;
begin
  if jsonb_typeof(p_revoked) is distinct from 'object' or jsonb_typeof(p_passes) is distinct from 'object' then
    raise exception 'issuer_import: revoked and passes are JSON objects {jti: exp}';
  end if;
  if exists (
    select 1
    from (select key, value from jsonb_each(p_revoked) union all select key, value from jsonb_each(p_passes)) as entry
    where not (entry.key ~ '^[0-9a-f]{32}$' and case
      when jsonb_typeof(entry.value) = 'number' and (entry.value #>> '{}') ~ '^[1-9][0-9]{0,15}$'
        then (entry.value #>> '{}')::bigint <= v_now + c_max_exp_ahead_s
      else false
    end)
  ) then
    raise exception 'issuer_import: a jti is not 32 lowercase hex, or an exp is not a whole number in (0, now + 31 d]';
  end if;
  select * into v_record from public.owner_record where id = 1 for update;
  select count(*) into v_listed from (
    select jti from public.issuer_listed(v_now - 86400) as jti
    union
    select key from jsonb_each(p_revoked) where (value #>> '{}')::bigint > v_now - 86400
  ) as listed;
  if v_listed > c_max_listed_by_revoke then
    return jsonb_build_object('outcome', 'too_many', 'count', v_listed, 'limit', c_max_listed_by_revoke);
  end if;
  v_applied := p_timestamp_us > v_record.timestamp_us;
  if v_applied then
    update public.owner_record set rev_seq = p_rev_seq, timestamp_us = p_timestamp_us where id = 1
    returning * into v_record;
  end if;
  insert into public.imported_revocations (jti, exp)
  select key, (value #>> '{}')::bigint from jsonb_each(p_revoked)
  on conflict (jti) do nothing;
  get diagnostics v_revoked_stored = row_count;
  insert into public.imported_passes (jti, exp)
  select key, (value #>> '{}')::bigint from jsonb_each(p_passes)
  on conflict (jti) do nothing;
  get diagnostics v_passes_stored = row_count;
  insert into public.audit (user_id, action, detail) values (p_by, 'import', jsonb_build_object(
    'applied', v_applied, 'rev_seq', p_rev_seq, 'timestamp_us', p_timestamp_us, 'listed', v_listed,
    'revoked_stored', v_revoked_stored, 'passes_stored', v_passes_stored));
  return jsonb_build_object('outcome', 'imported', 'applied', v_applied, 'rev_seq', v_record.rev_seq,
                            'timestamp_us', v_record.timestamp_us, 'revoked_stored', v_revoked_stored,
                            'passes_stored', v_passes_stored);
end
$$;

-- ---- POST /member-add: the rule, and how many live passes it no longer covers (§3.12.5)

-- As 20261201120000_issuer_lab_members.sql, plus the user's grant lock (a grant in flight ends before the rule changes,
-- or starts after and reads the new rule) and `uncovered`: the member's live passes not granted via 'owner' that the
-- rule as written now does not cover. The function revokes them with issuer_revoke_member.
create or replace function public.issuer_member_add(
  p_by uuid, p_user_id uuid, p_user_created boolean, p_sub_base text, p_devices text[], p_kinds text[],
  p_max_days integer, p_may_add_devices boolean
) returns jsonb
language plpgsql set search_path = '' as $$
declare
  v_rule public.rules;
  v_outcome text;
  v_n integer := 1;
  v_uncovered integer;
begin
  perform pg_advisory_xact_lock(hashtextextended('issuer_rules', 0));
  perform pg_advisory_xact_lock(hashtextextended('issuer_grant:' || p_user_id::text, 0));
  update public.rules
     set devices = p_devices, kinds = p_kinds, max_days = p_max_days, may_add_devices = p_may_add_devices
   where user_id = p_user_id
  returning * into v_rule;
  if found then
    v_outcome := 'updated';
  else
    v_rule.sub := p_sub_base;
    while exists (select 1 from public.rules where sub = v_rule.sub) loop
      v_n := v_n + 1;
      v_rule.sub := p_sub_base || '-' || v_n;
    end loop;
    insert into public.rules (user_id, sub, devices, kinds, max_days, may_add_devices)
    values (p_user_id, v_rule.sub, p_devices, p_kinds, p_max_days, p_may_add_devices)
    returning * into v_rule;
    v_outcome := 'added';
  end if;
  select count(*) into v_uncovered from public.passes as p
   where p.user_id = p_user_id and p.via is distinct from 'owner' and p.revoked_at is null
     and p.exp > extract(epoch from now())::bigint
     and not public.issuer_rule_covers(v_rule, public.issuer_host_names(p.hosts), p.kinds,
                                       public.issuer_pass_days(p.exp, p.issued_at));
  insert into public.audit (user_id, action, detail) values (p_by, 'member_add', jsonb_build_object(
    'user_id', p_user_id, 'user_created', p_user_created, 'outcome', v_outcome, 'sub', v_rule.sub, 'devices', p_devices,
    'kinds', p_kinds, 'max_days', p_max_days, 'may_add_devices', p_may_add_devices, 'uncovered', v_uncovered));
  return jsonb_build_object('outcome', v_outcome, 'sub', v_rule.sub, 'uncovered', v_uncovered);
end
$$;

-- ---- POST /member-remove, step 1: the rule and the member's devices (§3.12.4)

-- Under the user's grant lock: the rule is deleted, so no new pass is granted, and the devices the member added (by any
-- of his user ids) leave the list; nothing is revoked or published here, and nothing here depends on room in the owner
-- record. Answers what step 2 has to do: `live`, the member's live passes not granted via 'owner'; `listed`, his revoked
-- passes still listed (a member remove that did not publish is published again); `owner_passes`, the live passes the
-- owner signed with `pass` for the member's name (<sub> or <sub>_<agent>), which member remove names and does not
-- revoke; `found`, whether the email names any user or pass.
create function public.issuer_member_remove(p_by uuid, p_user_id uuid, p_email text) returns jsonb
language plpgsql set search_path = '' as $$
declare
  v_now bigint := extract(epoch from now())::bigint;
  v_ids uuid[];
  v_rule public.rules;
  v_devices text[];
  v_subs text[];
  v_live integer;
  v_listed integer;
  v_owner_passes jsonb;
begin
  if p_user_id is not null then
    perform pg_advisory_xact_lock(hashtextextended('issuer_grant:' || p_user_id::text, 0));
  end if;
  v_ids := public.issuer_member_ids(p_user_id, p_email);
  delete from public.rules where user_id = p_user_id returning * into v_rule;
  with removed as (delete from public.devices where added_by = any (v_ids) returning name)
  select coalesce(array_agg(name order by name collate "C"), '{}') into v_devices from removed;
  select coalesce(array_agg(distinct sub), '{}') into v_subs from (
    select v_rule.sub as sub where v_rule.sub is not null
    union
    select split_part(sub, '_', 1) from public.passes where user_id = any (v_ids) and via is distinct from 'owner'
  ) as subs;
  select count(*) filter (where revoked_at is null and exp > v_now),
         count(*) filter (where revoked_at is not null and exp > v_now - 86400)
    into v_live, v_listed
    from public.passes where user_id = any (v_ids) and via is distinct from 'owner';
  select coalesce(jsonb_agg(jsonb_build_object('jti', jti, 'sub', sub, 'exp', exp) order by exp, jti), '[]'::jsonb)
    into v_owner_passes
    from public.passes
   where via = 'owner' and revoked_at is null and exp > v_now and split_part(sub, '_', 1) = any (v_subs);
  insert into public.audit (user_id, action, detail) values (p_by, 'member_remove', jsonb_build_object(
    'user_id', p_user_id, 'user_ids', to_jsonb(v_ids), 'rule_deleted', v_rule.user_id is not null,
    'devices_removed', to_jsonb(v_devices), 'live', v_live, 'listed', v_listed));
  return jsonb_build_object('outcome', 'removed', 'found', cardinality(v_ids) > 0, 'rule_deleted',
                            v_rule.user_id is not null, 'devices_removed', to_jsonb(v_devices), 'live', v_live,
                            'listed', v_listed, 'owner_passes', v_owner_passes);
end
$$;

-- ---- step 2 of member remove and of a narrowed member add: revoke what the rule does not cover (§3.12.3, §3.12.4)

-- Under the owner record's row lock (as revoke_and_next) and the user's grant lock: the member's live passes not granted
-- via 'owner' that his rule does not cover now (every one when he has no rule) are revoked, and the next owner record is
-- stored. p_remove (member remove) may list up to 24, into the 8 places kept for it; a narrowed rule stops at 16 like
-- every other revoke, so it never takes those places. Nothing to revoke and none of his revoked passes listed:
-- 'nothing'. Nothing to revoke but some listed: the next record is stored all the same, so a member remove that failed
-- to publish publishes when run again. Over the limit: 'too_many', nothing stored, with the passes that stay live.
create function public.issuer_revoke_member(p_by uuid, p_user_id uuid, p_email text, p_remove boolean) returns jsonb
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
  select coalesce(array_agg(p.jti order by p.jti collate "C"), '{}'),
         coalesce(jsonb_agg(jsonb_build_object('jti', p.jti, 'exp', p.exp) order by p.exp, p.jti), '[]'::jsonb)
    into v_live, v_live_exps
    from public.passes as p
   where p.user_id = any (v_ids) and p.via is distinct from 'owner' and p.revoked_at is null and p.exp > v_now
     and not public.issuer_rule_covers(v_rule, public.issuer_host_names(p.hosts), p.kinds,
                                       public.issuer_pass_days(p.exp, p.issued_at));
  select count(*) into v_mine_listed from public.passes
   where user_id = any (v_ids) and via is distinct from 'owner' and revoked_at is not null and exp > v_now - 86400;
  if cardinality(v_live) = 0 and v_mine_listed = 0 then
    return jsonb_build_object('outcome', 'nothing');
  end if;
  select coalesce(array_agg(listed.jti order by listed.jti collate "C"), '{}') into v_jtis
  from (
    select jti from public.issuer_listed(v_now - 86400) as jti
    union
    select unnest(v_live)
  ) as listed;
  if cardinality(v_jtis) > v_limit then
    return jsonb_build_object('outcome', 'too_many', 'count', cardinality(v_jtis), 'limit', v_limit,
                              'live', v_live_exps);
  end if;
  update public.passes set revoked_at = now(), revoked_by = p_by where jti = any (v_live);
  update public.owner_record
     set rev_seq = rev_seq + 1, timestamp_us = greatest(v_now_us, timestamp_us + 1)
   where id = 1
  returning rev_seq, timestamp_us into v_rev_seq, v_timestamp_us;
  insert into public.audit (user_id, action, detail) values (p_by, 'revoke', jsonb_build_object(
    'member', p_user_id, 'revoked', to_jsonb(v_live), 'remove', p_remove, 'by_owner', true, 'rev_seq', v_rev_seq,
    'timestamp_us', v_timestamp_us, 'listed', cardinality(v_jtis)));
  return jsonb_build_object('outcome', 'revoked', 'revoked', to_jsonb(v_live), 'rev_seq', v_rev_seq,
                            'timestamp_us', v_timestamp_us, 'jtis', to_jsonb(v_jtis));
end
$$;

-- ---- POST /devices: one node key per name, at most 64 devices (§3.12.6)

-- The owner registers or re-pins a device. Under one lock for every device write: a key another name holds is
-- 'key_taken' (with that name); a new name when 64 are registered is 'full'. A re-pin with another key makes the
-- device the owner's (added_by null), so a member remove no longer takes it off the list.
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
  insert into public.devices as d (name, node_key) values (p_name, p_key)
  on conflict (name) do update set
    node_key = excluded.node_key,
    added_by = case when d.node_key = excluded.node_key then d.added_by end,
    updated_at = now();
  insert into public.audit (user_id, action, detail) values (p_by, 'device', jsonb_build_object(
    'name', p_name, 'key', p_key, 'previous_key', v_previous.node_key, 'previous_added_by', v_previous.added_by,
    'by_owner', true));
  return jsonb_build_object('outcome', 'stored');
end
$$;

-- A member who may add devices registers a new device only: a name the issuer holds keeps its node key ('taken'
-- unless it is the same key), a key another name holds is 'key_taken', a new name when 64 are registered is 'full'.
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

-- ---- access: as in the first migration, nothing for public, anon or authenticated; the service role executes the new
-- functions. The replaced ones keep their grants (same signatures).

revoke execute on function public.issuer_host_names(jsonb), public.issuer_pass_days(bigint, timestamptz),
  public.issuer_rule_covers(public.rules, text[], text[], integer), public.issuer_listed(bigint),
  public.issuer_member_ids(uuid, text),
  public.issuer_grant(uuid, text, text, text, text, jsonb, text[], integer, bigint, text),
  public.issuer_member_remove(uuid, uuid, text), public.issuer_revoke_member(uuid, uuid, text, boolean)
  from public, anon, authenticated;
grant execute on function public.issuer_host_names(jsonb), public.issuer_pass_days(bigint, timestamptz),
  public.issuer_rule_covers(public.rules, text[], text[], integer), public.issuer_listed(bigint),
  public.issuer_member_ids(uuid, text),
  public.issuer_grant(uuid, text, text, text, text, jsonb, text[], integer, bigint, text),
  public.issuer_member_remove(uuid, uuid, text), public.issuer_revoke_member(uuid, uuid, text, boolean)
  to service_role;
