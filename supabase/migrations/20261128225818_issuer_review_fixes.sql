-- The issuer's changes after the first review (docs/design/supabase-issuer.md §3.8). 20261128215654_issuer.sql has
-- already run on a stand and stays as it is: everything here is an ALTER, a CREATE OR REPLACE or a new object.
--
-- Release order: `supabase db push --remote`, then `supabase functions deploy issuer` right after. Between the two, the
-- function deployed before this migration fails loud on revoke and import (PostgREST finds no revoke_and_next or
-- issuer_import with the arguments it sends: 500, nothing stored). Rolling the function back alone keeps that
-- failure; the old bodies are in 20261128215654_issuer.sql.

-- ---- the two signatures this migration replaces

-- Renamed first, so each name has one function (no overload to choose between), and made to refuse below. The old
-- revoke_and_next cannot tell the owner from a user, so a user could fill the owner record (review finding 1); the
-- old issuer_import takes no Mac passes and no bounds (findings 4 and 7).
alter function public.revoke_and_next(text, uuid, integer) rename to retired_revoke_and_next;
alter function public.issuer_import(uuid, bigint, bigint, jsonb) rename to retired_issuer_import;

create or replace function public.retired_revoke_and_next(p_jti text, p_by uuid, p_max_revoked integer) returns jsonb
language plpgsql set search_path = '' as $$
begin
  raise exception 'retired by 20261128225818_issuer_review_fixes.sql: call revoke_and_next(p_jti, p_by, p_by_owner)';
end
$$;

create or replace function public.retired_issuer_import(
  p_by uuid, p_rev_seq bigint, p_timestamp_us bigint, p_revoked jsonb
) returns jsonb
language plpgsql set search_path = '' as $$
begin
  raise exception 'retired by 20261128225818_issuer_review_fixes.sql: call issuer_import with p_passes';
end
$$;

-- ---- passes the owner's Mac granted before the move (§3.8.5)

-- The Mac's ledger of granted passes (Keychain item `passes`: jti -> exp), sent by `device-access import`. A known
-- pass that only the owner revokes; once revoked it is listed in the owner record like any revoked pass, until a day
-- after it expires. user_id is unknown for these: the Mac's ledger does not name the holder.
create table public.imported_passes (
  jti text primary key check (jti ~ '^[0-9a-f]{32}$'),
  exp bigint not null check (exp > 0),
  imported_at timestamptz not null default now(),
  revoked_at timestamptz,
  revoked_by uuid,
  check ((revoked_at is null) = (revoked_by is null))
);

-- ---- revoke_and_next with room kept for the owner (§3.8.1)

-- §3.5.7 plus the capacity rule. One owner record lists at most 24 unexpired revoked jtis (lib.ts
-- MAX_REVOKED_IN_RECORD; lib.test.ts builds 24 and 25 against the 1000-byte packet). 8 of them are kept for the owner:
-- a revoke by a caller who is not the owner (p_by_owner false) is refused when the list would exceed 16; the owner's
-- may fill it to 24. A refusal stores nothing, and `limit_of` says which limit refused: 'users' (16) or 'record' (24).
-- A caller who is not the owner revokes only a pass of his own in `passes`: an imported pass or an imported revocation
-- is the owner's. Whether the caller is the owner (an ISSUER_ADMINS user with a second factor) is the function's
-- decision; this one only applies it.
create function public.revoke_and_next(p_jti text, p_by uuid, p_by_owner boolean) returns jsonb
language plpgsql set search_path = '' as $$
declare
  c_max_listed constant integer := 24;
  c_max_listed_by_users constant integer := 16;
  v_cutoff bigint := extract(epoch from now())::bigint - 86400;
  v_now_us bigint := floor(extract(epoch from clock_timestamp()) * 1000000)::bigint;
  v_limit integer;
  v_jtis text[];
  v_rev_seq bigint;
  v_timestamp_us bigint;
begin
  if p_by_owner is null then
    raise exception 'revoke_and_next: p_by_owner is null; the caller says whether the owner revokes';
  end if;
  v_limit := case when p_by_owner then c_max_listed else c_max_listed_by_users end;
  perform 1 from public.owner_record where id = 1 for update;
  if not exists (select 1 from public.passes where jti = p_jti)
     and not exists (select 1 from public.imported_passes where jti = p_jti)
     and not exists (select 1 from public.imported_revocations where jti = p_jti) then
    return jsonb_build_object('outcome', 'unknown');
  end if;
  if not p_by_owner and not exists (select 1 from public.passes where jti = p_jti and user_id = p_by) then
    return jsonb_build_object('outcome', 'not_yours');
  end if;
  select coalesce(array_agg(listed.jti order by listed.jti collate "C"), '{}') into v_jtis
  from (
    select jti from public.passes where (revoked_at is not null or jti = p_jti) and exp > v_cutoff
    union
    select jti from public.imported_passes where (revoked_at is not null or jti = p_jti) and exp > v_cutoff
    union
    select jti from public.imported_revocations where exp > v_cutoff
  ) as listed;
  if cardinality(v_jtis) > v_limit then
    return jsonb_build_object('outcome', 'too_many', 'count', cardinality(v_jtis), 'limit', v_limit,
                              'limit_of', case when p_by_owner then 'record' else 'users' end);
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

-- ---- POST /import with the Mac's passes and bounds (§3.8.5)

-- The owner record state of the owner's Mac (Keychain item `revocations`) and its ledger of granted passes. Every jti
-- is 32 lowercase hex and every exp a whole number in (0, now + 31 days]; the function checks the same first, so a
-- failure here is a bug and raises. More than 24 listed revocations after the import (the ones listed now plus the
-- unexpired imported ones) stores nothing and answers too_many. Otherwise, as before: the state replaces the stored
-- one only when its timestamp is newer, and the jtis are stored either way (a revocation is never undone).
create function public.issuer_import(
  p_by uuid, p_rev_seq bigint, p_timestamp_us bigint, p_revoked jsonb, p_passes jsonb
) returns jsonb
language plpgsql set search_path = '' as $$
declare
  c_max_listed constant integer := 24;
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
    select jti from public.passes where revoked_at is not null and exp > v_now - 86400
    union
    select jti from public.imported_passes where revoked_at is not null and exp > v_now - 86400
    union
    select jti from public.imported_revocations where exp > v_now - 86400
    union
    select key from jsonb_each(p_revoked) where (value #>> '{}')::bigint > v_now - 86400
  ) as listed;
  if v_listed > c_max_listed then
    return jsonb_build_object('outcome', 'too_many', 'count', v_listed, 'limit', c_max_listed);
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

-- ---- access: as in the first migration, RLS on and no policies, nothing for public, anon or authenticated, and the
-- service role alone reads the new table and executes the new functions. The two retired functions keep the grants
-- of the first migration (service_role only) through the rename and CREATE OR REPLACE.

alter table public.imported_passes enable row level security;
revoke all on table public.imported_passes from public, anon, authenticated;
grant select, insert, update, delete on table public.imported_passes to service_role;

revoke execute on function public.revoke_and_next(text, uuid, boolean),
  public.issuer_import(uuid, bigint, bigint, jsonb, jsonb)
  from public, anon, authenticated;
grant execute on function public.revoke_and_next(text, uuid, boolean),
  public.issuer_import(uuid, bigint, bigint, jsonb, jsonb)
  to service_role;
