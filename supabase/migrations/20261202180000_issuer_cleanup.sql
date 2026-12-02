-- The issuer's cleanup: what no function calls any more goes, and revoke_and_next loses the branch only a user's revoke
-- took. The earlier migrations ran on live projects and stay as they are.
--
-- What changes, and why:
-- 1. issuer_import goes with POST /import and `device-access import`: the issuer's owner key signs nowhere else, so
--    there is no Mac state to take over. The rows earlier imports stored (imported_passes, imported_revocations) stay:
--    a revoked one is listed in the owner record until a day after its exp, and the owner revokes an imported pass as
--    before.
-- 2. revoke_and_next(p_jti, p_by): only the owner revokes since v0.10.0 (the function's requireOwner), so the
--    parameter p_by_owner and the outcome 'not_yours' go. The limit of 16 listed is the same. A thin overload with
--    p_by_owner stays for the functions deployed before this one (v0.10.0, v0.11.0), which call it with three
--    arguments: it takes only p_by_owner true and calls revoke_and_next(p_jti, p_by). The first migration after every
--    deployed function calls revoke_and_next with two arguments drops it.
-- 3. The table requests goes: unused since v0.9.0 (approvals removed), and the owner said yes to the drop. No function
--    reads or writes it; the audit rows of the approvals ('pending', 'approve') stay as history.
-- 4. Functions nothing calls: the two raise-only stubs of 20261128225818_issuer_review_fixes.sql and the one-shot
--    backfill issuer_retire_audited_keys of 20261202120000_issuer_retired_keys.sql, which ran when that migration did.
--
-- Before `db push` on a project whose requests rows are wanted: export them (`select * from public.requests`).
--
-- Release order: `supabase db push --remote`, then `supabase functions deploy issuer`. Between the two the function
-- deployed before (v0.10.0, v0.11.0) works as before through the overload, except POST /import: issuer_import is gone
-- (PostgREST: no such function, a 500, nothing stored). The new function before this migration fails loud on revoke
-- (no revoke_and_next without p_by_owner: a 500, nothing stored), so push first.
--
-- Rollback of the function alone to v0.10.0 or v0.11.0 works on this schema (revoke through the overload); only its
-- POST /import stays a 500. The table requests is not needed by them. A pass granted either way keeps working.

-- ---- 1. import

drop function public.issuer_import(uuid, bigint, bigint, jsonb, jsonb);

-- ---- 2. revoke_and_next: the owner's revoke only

-- As 20261201200000_issuer_rules_only.sql without p_by_owner: under the owner record's row lock, a jti the issuer knows
-- (a pass, an imported pass or an imported revocation) is revoked and the next owner record is stored; a revoke that
-- adds a jti to the list is refused when more than 16 would be listed ('too_many', nothing stored). A jti listed
-- already adds nothing: its revoke stores and republishes the next record whatever the count, so a state stored but not
-- published (a 502) is always published again by the same revoke.
drop function public.revoke_and_next(text, uuid, boolean);
create function public.revoke_and_next(p_jti text, p_by uuid) returns jsonb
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
  perform 1 from public.owner_record where id = 1 for update;
  if not exists (select 1 from public.passes where jti = p_jti)
     and not exists (select 1 from public.imported_passes where jti = p_jti)
     and not exists (select 1 from public.imported_revocations where jti = p_jti) then
    return jsonb_build_object('outcome', 'unknown');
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
    'jti', p_jti, 'rev_seq', v_rev_seq, 'timestamp_us', v_timestamp_us, 'listed', cardinality(v_jtis)));
  return jsonb_build_object('outcome', 'revoked', 'rev_seq', v_rev_seq, 'timestamp_us', v_timestamp_us,
                            'jtis', to_jsonb(v_jtis));
end
$$;

-- For the functions deployed before this one, which pass p_by_owner (always true since v0.10.0). Dropped by the first
-- migration after every deployed function calls revoke_and_next(p_jti, p_by).
create function public.revoke_and_next(p_jti text, p_by uuid, p_by_owner boolean) returns jsonb
language plpgsql set search_path = '' as $$
begin
  if p_by_owner is distinct from true then
    raise exception 'revoke_and_next: only the owner revokes; p_by_owner is %', p_by_owner;
  end if;
  return public.revoke_and_next(p_jti, p_by);
end
$$;

-- ---- 3. the approvals' table

drop table public.requests;

-- ---- 4. functions nothing calls

drop function public.retired_revoke_and_next(text, uuid, integer);
drop function public.retired_issuer_import(uuid, bigint, bigint, jsonb);
drop function public.issuer_retire_audited_keys();

-- ---- access: as in the first migration, nothing for public, anon or authenticated; the service role executes them.

revoke execute on function public.revoke_and_next(text, uuid), public.revoke_and_next(text, uuid, boolean)
  from public, anon, authenticated;
grant execute on function public.revoke_and_next(text, uuid), public.revoke_and_next(text, uuid, boolean)
  to service_role;
