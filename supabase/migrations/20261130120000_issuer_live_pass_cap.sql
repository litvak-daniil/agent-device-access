-- The issuer's change after review round 2, finding B1 (docs/design/supabase-issuer.md §3.9). The two earlier
-- migrations already ran on a stand and stay as they are; this one replaces only the body of issuer_grant (same
-- signature, so its grants stay: service_role only).
--
-- Why: the owner record lists at most 24 unexpired revoked passes and users may fill 16 of them, so the owner keeps 8.
-- A user's live passes were not counted: a stolen user session could take 30 passes inside its rule and the owner
-- could revoke only 8 (or 24) of them, the rest acting until they expire. Now a user holds at most 8 live passes
-- (unrevoked, unexpired) through a rule or an approval, the owner's reserve, so the owner can always revoke every pass
-- of one user. The owner's own passes (via 'owner') are not counted: he revokes them himself.
--
-- Release order: `supabase functions deploy issuer` first (it knows the outcome too_many_passes and refuses any
-- outcome it does not know), then `supabase db push`. The function deployed before this change would take
-- too_many_passes for a grant and hand out a pass that was not recorded.

create or replace function public.issuer_grant(
  p_user_id uuid, p_request_id uuid, p_jti text, p_sub text, p_sender_key text, p_hosts jsonb, p_kinds text[],
  p_exp bigint, p_via text
) returns jsonb
language plpgsql set search_path = '' as $$
declare
  c_max_live_passes constant integer := 8;
  v_live integer;
begin
  if p_via not in ('owner', 'rule', 'approval') or ((p_via = 'approval') <> (p_request_id is not null)) then
    raise exception 'issuer_grant: via % does not fit request %', p_via, p_request_id;
  end if;
  if p_via <> 'owner' then
    -- The same per-user lock as issuer_request: two grants of one user count one after the other.
    perform pg_advisory_xact_lock(hashtextextended('issuer_grant:' || p_user_id::text, 0));
    select count(*) into v_live from public.passes
     where user_id = p_user_id and revoked_at is null
       and exp > extract(epoch from now())::bigint;
    if v_live >= c_max_live_passes then
      return jsonb_build_object('outcome', 'too_many_passes', 'count', v_live, 'limit', c_max_live_passes);
    end if;
  end if;
  if p_request_id is not null then
    update public.requests set status = 'used'
     where id = p_request_id and user_id = p_user_id and status = 'approved';
    if not found then
      return jsonb_build_object('outcome', 'approval_used');
    end if;
  end if;
  insert into public.passes (jti, user_id, sub, sender_key, hosts, kinds, exp)
  values (p_jti, p_user_id, p_sub, p_sender_key, p_hosts, p_kinds, p_exp);
  insert into public.audit (user_id, action, detail) values (p_user_id, 'grant', jsonb_build_object(
    'jti', p_jti, 'sub', p_sub, 'hosts', p_hosts, 'kinds', p_kinds, 'exp', p_exp, 'via', p_via,
    'request_id', p_request_id));
  return jsonb_build_object('outcome', 'granted');
end
$$;
