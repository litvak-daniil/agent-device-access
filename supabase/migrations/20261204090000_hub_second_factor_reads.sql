-- The second factor for reads, after 20261203180000_hub_day_budget.sql. A login with a verified factor reads his
-- orders and answers only from a session that used it (aal2), as the function hub takes his calls (CONTRACT.md
-- "Parties and keys" 5): with a password alone (aal1) PostgREST and Realtime showed them. A login without a verified
-- factor, every device's among them, reads as before. Every statement can run again.
-- 1. session_meets_second_factor: the rule, read as its owner, since authenticated cannot read auth.mfa_factors.
-- 2. hub_orders and hub_answers: a restrictive policy each, which every read of authenticated must pass besides
--    hub_orders_of_caller or hub_answers_of_caller. Realtime checks the same policies before it sends an INSERT or an
--    UPDATE of hub_orders.
-- Supabase's "Enforce only for users that have opted-in" (https://supabase.com/docs/guides/auth/auth-mfa, "Enforce
-- rules for MFA logins") reads auth.mfa_factors in the policy itself, which authenticated is refused here.
--
-- Rollout: the new function first, then this migration.
-- 1. The new function on the migrations before this one refuses a member with a verified factor whose session is
--    aal1, as it refuses such an owner; his reads stay open until this migration runs, as before.
-- 2. The old function on this migration still signs the order of such a member, which he then cannot read: the CLI
--    would see no row while the device runs it. No member has a factor on the live hub today, so nobody meets it.
-- Undo: drop the two policies, then the function; the function hub stays as it is.

-- ---- 1. the rule: aal2, or a login without a verified factor. A JWT without the claim aal is aal1 (Supabase).

create or replace function public.session_meets_second_factor() returns boolean
language sql stable security definer set search_path = '' as $$
  select coalesce(auth.jwt() ->> 'aal', 'aal1') = 'aal2'
    or not exists (select 1 from auth.mfa_factors where user_id = auth.uid() and status = 'verified')
$$;

revoke execute on function public.session_meets_second_factor() from public, anon, service_role;
grant execute on function public.session_meets_second_factor() to authenticated;

-- ---- 2. the policies; (select ...) makes the rule one InitPlan per query, not a call per row

drop policy if exists hub_orders_second_factor on public.hub_orders;
create policy hub_orders_second_factor on public.hub_orders as restrictive for select to authenticated
  using ((select public.session_meets_second_factor()));

drop policy if exists hub_answers_second_factor on public.hub_answers;
create policy hub_answers_second_factor on public.hub_answers as restrictive for select to authenticated
  using ((select public.session_meets_second_factor()));
