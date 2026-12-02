-- The issuer's SQL functions on a real Postgres (docs/design/supabase-issuer.md §3.12): pgTAP scenarios that
-- `supabase test db` runs against the local stack, all in this one transaction, rolled back at the end, so the database
-- keeps what it held. The function's tests (supabase/functions/issuer/*.test.ts) run against an in-memory fake of these
-- functions; this file checks their real semantics: the approval path gone, the grant against the rule and at the cap,
-- the revoke limits, member remove and its reserve in the owner record, a narrowed rule, a member whose Auth user was
-- deleted, the devices' keys and count, the devices a member added, and release. Setup steps run in DO blocks, so that
-- only TAP lines are printed.
-- Run: supabase start, then supabase test db (CONTRIBUTING.md, "The issuer's SQL on a local Supabase").
begin;
create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(81);

-- ---- a clean slate in this transaction: the scenarios count every listed revoked pass of the database

delete from public.passes;
delete from public.imported_passes;
delete from public.imported_revocations;
delete from public.rules;
delete from public.devices;
update public.owner_record set rev_seq = 0, timestamp_us = 0 where id = 1;

create temp table t_user (name text primary key, id uuid not null, email text not null) on commit drop;
insert into t_user values
  ('owner', '00000000-0000-4000-8000-00005100000a', 'sql-owner@example.test'),
  ('anna', '00000000-0000-4000-8000-0000510000a1', 'sql-anna@example.test'),
  ('bob', '00000000-0000-4000-8000-0000510000b0', 'sql-bob@example.test'),
  ('carol', '00000000-0000-4000-8000-0000510000c0', 'sql-carol@example.test'),
  ('dave', '00000000-0000-4000-8000-0000510000d0', 'sql-dave@example.test'),
  ('erin', '00000000-0000-4000-8000-0000510000e0', 'sql-erin@example.test'),
  ('frank', '00000000-0000-4000-8000-0000510000f0', 'sql-frank@example.test'),
  ('gina', '00000000-0000-4000-8000-000051000090', 'sql-gina@example.test'),
  ('hana', '00000000-0000-4000-8000-0000510000a2', 'sql-hana@example.test'),
  ('ivan', '00000000-0000-4000-8000-0000510000a3', 'sql-ivan@example.test'),
  ('jack', '00000000-0000-4000-8000-0000510000a4', 'sql-jack@example.test'),
  ('kim', '00000000-0000-4000-8000-0000510000a5', 'sql-kim@example.test'),
  ('lena', '00000000-0000-4000-8000-0000510000a6', 'sql-lena@example.test');
insert into auth.users (id, email) select id, email from t_user;

create function pg_temp.uid(p_name text) returns uuid language sql as $$
  select id from t_user where name = p_name
$$;
create function pg_temp.email(p_name text) returns text language sql as $$
  select email from t_user where name = p_name
$$;
-- A node key of 43 b64 characters, one per label.
create function pg_temp.key(p_label text) returns text language sql as $$
  select rpad(replace(p_label, '_', '-'), 43, 'k')
$$;
create function pg_temp.hosts(p_devices text[]) returns jsonb language sql as $$
  select jsonb_agg(jsonb_build_object('name', d, 'key', pg_temp.key(d))) from unnest(p_devices) as d
$$;
-- A member's rule, as issuer_member_add writes it (may add devices).
create function pg_temp.rule(p_name text, p_devices text[], p_kinds text[], p_max_days integer) returns jsonb
language sql as $$
  select public.issuer_member_add(pg_temp.uid('owner'), pg_temp.uid(p_name), false, p_name, p_devices, p_kinds,
                                  p_max_days, true)
$$;
-- A grant as POST /pass makes it: the SQL answer and the jti.
create function pg_temp.give(p_name text, p_sub text, p_devices text[], p_kinds text[], p_days integer,
                             p_via text default 'rule') returns jsonb
language plpgsql as $$
declare
  v_jti text := md5(random()::text || clock_timestamp()::text);
begin
  return public.issuer_grant(pg_temp.uid(p_name), pg_temp.email(p_name), v_jti, p_sub, pg_temp.key('sender'),
                             pg_temp.hosts(p_devices), p_kinds, p_days,
                             extract(epoch from now())::bigint + p_days * 86400, p_via)
         || jsonb_build_object('jti', v_jti);
end
$$;
create function pg_temp.listed() returns integer language sql as $$
  select count(*)::integer from public.issuer_listed(extract(epoch from now())::bigint - 86400)
$$;

insert into public.devices (name, node_key) values ('jetson', pg_temp.key('jetson')), ('pi-2', pg_temp.key('pi-2'));

-- ---- 1. the approval path is gone (finding 4)

select has_table('public', 'requests', 'the table requests stays, its rows being history');
select is(obj_description('public.requests'::regclass, 'pg_class'),
          'unused since v0.9.0 (approvals removed); dropped in a later release', 'and says it is unused');
select is((select count(*)::integer from pg_proc as p join pg_namespace as n on n.oid = p.pronamespace
            where n.nspname = 'public' and p.prosrc ~* '\mrequests\M'), 0,
          'no function of the issuer reads or writes requests');
select hasnt_function('public', 'issuer_request', 'issuer_request is dropped');
select hasnt_function('public', 'issuer_approve', 'issuer_approve is dropped');
select hasnt_function('public', 'issuer_pending', 'issuer_pending is dropped');
select is((select count(*)::integer from pg_proc where proname = 'issuer_grant'), 1,
          'one issuer_grant: the one with p_request_id is dropped');

-- ---- 2. the grant reads the rule again under the user's lock (review: a grant from a rule read before a change)

do $$ begin perform pg_temp.rule('anna', '{jetson}', '{info,exec}', 3); end $$;
select is(pg_temp.give('anna', 'anna', '{pi-2}', '{info}', 1) ->> 'outcome', 'outside_rule',
          'a device the rule does not name is outside it');
select is(pg_temp.give('anna', 'anna', '{jetson}', '{info}', 4) ->> 'outcome', 'outside_rule',
          'more days than max_days is outside the rule');
select is(pg_temp.give('anna', 'other', '{jetson}', '{info}', 1) ->> 'outcome', 'outside_rule',
          'a sub that is not the rule''s is outside it');
select is(pg_temp.give('anna', 'anna_claude', '{jetson}', '{info,exec}', 3) ->> 'outcome', 'granted',
          '<sub>_<agent> inside the rule is granted');
select is((select via || ' ' || email from public.passes where user_id = pg_temp.uid('anna')),
          'rule sql-anna@example.test', 'the pass keeps via and the holder''s email');

-- ---- 3. the cap of 8 counts only passes not granted via owner (finding 10)

do $$
begin
  perform pg_temp.rule('owner', '{*}', '{info,exec}', 7);
  perform pg_temp.give('owner', 'ci-' || n, '{jetson}', '{info}', 1, 'owner') from generate_series(1, 8) as n;
end
$$;
select is(pg_temp.give('owner', 'owner', '{jetson}', '{info}', 1) ->> 'outcome', 'granted',
          'the owner holding 8 passes he signed with pass still gets a pass by his rule');
do $$ begin perform pg_temp.give('owner', 'owner', '{jetson}', '{info}', 1) from generate_series(2, 8); end $$;
select is(pg_temp.give('owner', 'owner', '{jetson}', '{info}', 1) - 'jti',
          '{"outcome": "too_many_passes", "count": 8, "limit": 8}'::jsonb,
          'the ninth pass by rule is refused at 8; the 8 passes via owner are not counted');

-- ---- 4. a deleted rule grants nothing, whatever the owner record holds (finding 1, review 3)

select is((public.issuer_member_remove(pg_temp.uid('owner'), pg_temp.uid('anna'), pg_temp.email('anna'))
           ->> 'rule_deleted')::boolean, true, 'member remove deletes the rule');
select is(pg_temp.give('anna', 'anna', '{jetson}', '{info}', 1) ->> 'outcome', 'no_rule',
          'after member remove the grant finds no rule');

-- ---- 5. every revoke but member remove stops at 16 listed (finding 1)

do $$
declare
  v_jti text;
begin
  perform pg_temp.rule('bob', '{jetson}', '{info,exec}', 1);
  for n in 1 .. 16 loop
    v_jti := pg_temp.give('bob', 'bob', '{jetson}', '{info}', 1) ->> 'jti';
    if public.revoke_and_next(v_jti, pg_temp.uid('bob'), false) ->> 'outcome' <> 'revoked' then
      raise exception 'bob''s revoke % was not taken', n;
    end if;
  end loop;
end
$$;
select is(pg_temp.listed(), 16, 'a user''s 16 revokes fit');
select is(public.revoke_and_next(pg_temp.give('bob', 'bob', '{jetson}', '{info}', 1) ->> 'jti',
                                 pg_temp.uid('bob'), false),
          '{"outcome": "too_many", "count": 17, "limit": 16}'::jsonb, 'the 17th is refused: 16 listed');
select is(public.revoke_and_next((select jti from public.passes where via = 'owner' and revoked_at is null limit 1),
                                 pg_temp.uid('owner'), true) ->> 'outcome', 'too_many',
          'the owner''s revoke of one pass stops at 16 too: the last 8 places are member remove''s');
select is(public.issuer_import(pg_temp.uid('owner'), 0, 1,
                               jsonb_build_object(md5('mac'), extract(epoch from now())::bigint + 3600),
                               '{}'::jsonb) ->> 'outcome', 'too_many', 'an import stops at 16 too');

-- ---- 6. member remove: the rule and the devices first, then the passes into the 8 kept places (finding 1, 8)

do $$
begin
  perform pg_temp.rule('carol', '{*}', '{info,exec}', 7);
  perform pg_temp.give('carol', 'carol', '{jetson,pi-2}', '{info,exec}', 7) from generate_series(1, 8);
end
$$;
insert into public.devices (name, node_key, added_by)
values ('carol-box', pg_temp.key('carol-box'), pg_temp.uid('carol'));
select is(public.issuer_member_remove(pg_temp.uid('owner'), pg_temp.uid('carol'), pg_temp.email('carol'))
            - 'owner_passes',
          '{"outcome": "removed", "found": true, "rule_deleted": true, "devices_removed": ["carol-box"], "live": 8,
            "listed": 0}'::jsonb,
          'step 1 deletes the rule and the devices carol added, with 16 listed: no room is needed');
select is((select count(*)::integer from public.devices where name = 'carol-box'), 0, 'carol-box is off the list');
select is(public.issuer_revoke_member(pg_temp.uid('owner'), pg_temp.uid('carol'), pg_temp.email('carol'), true)
            ->> 'outcome', 'revoked', 'step 2 revokes carol''s 8 live passes');
select is(pg_temp.listed(), 24, 'into the 8 places kept for it: 24 listed');
select is((select count(*)::integer from public.passes
            where user_id = pg_temp.uid('carol') and revoked_at is null), 0, 'carol holds no live pass');
select is(public.revoke_and_next((select jti from public.passes where user_id = pg_temp.uid('bob')
                                    and revoked_at is not null limit 1), pg_temp.uid('bob'), false) ->> 'outcome',
          'revoked', 'a jti listed already is revoked again with 24 listed (a republish): it adds nothing');

-- ---- 7. a second member remove while the places are taken: the rule goes, the passes say until when (finding 1)

do $$
begin
  perform pg_temp.rule('dave', '{jetson}', '{info}', 2);
  perform pg_temp.give('dave', 'dave', '{jetson}', '{info}', 2) from generate_series(1, 2);
end
$$;
select is((public.issuer_member_remove(pg_temp.uid('owner'), pg_temp.uid('dave'), pg_temp.email('dave'))
           ->> 'rule_deleted')::boolean, true, 'dave''s rule is deleted with the owner record full');
select is(public.issuer_revoke_member(pg_temp.uid('owner'), pg_temp.uid('dave'), pg_temp.email('dave'), true) -> 'live',
          (select jsonb_agg(jsonb_build_object('jti', jti, 'exp', exp) order by exp, jti) from public.passes
            where user_id = pg_temp.uid('dave')),
          'his passes do not fit: too_many names each with its exp');
select is((select count(*)::integer from public.passes
            where user_id = pg_temp.uid('dave') and revoked_at is null), 2, 'and nothing is stored');

-- ---- 8. a member remove run again publishes again (review: a second run answered "removed" and published nothing)

create temp table t_before on commit drop as select rev_seq from public.owner_record;
select is(public.issuer_member_remove(pg_temp.uid('owner'), pg_temp.uid('carol'), pg_temp.email('carol'))
            ->> 'listed', '8', 'run again, carol has 8 revoked passes listed');
select is((public.issuer_revoke_member(pg_temp.uid('owner'), pg_temp.uid('carol'), pg_temp.email('carol'), true)
            ->> 'rev_seq')::bigint, (select rev_seq + 1 from t_before),
          'step 2 stores the next owner record, which the function publishes');

-- ---- 9. member add revokes the live passes the new rule does not cover (finding 6)

-- More than a day after the revoked passes expired: the owner record no longer lists them.
update public.passes set exp = extract(epoch from now())::bigint - 2 * 86400 where revoked_at is not null;
do $$ begin perform pg_temp.rule('erin', '{jetson,pi-2}', '{info,exec}', 7); end $$;
create temp table t_erin on commit drop as
select 'p1' as label, pg_temp.give('erin', 'erin', '{jetson}', '{info}', 1) ->> 'jti' as jti
union all select 'p2', pg_temp.give('erin', 'erin', '{pi-2}', '{info}', 1) ->> 'jti'
union all select 'p3', pg_temp.give('erin', 'erin', '{jetson}', '{exec}', 1) ->> 'jti'
union all select 'p4', pg_temp.give('erin', 'erin', '{jetson}', '{info}', 7) ->> 'jti';
select is(pg_temp.rule('erin', '{jetson}', '{info}', 3),
          '{"outcome": "updated", "sub": "erin", "uncovered": 3}'::jsonb,
          'narrowed to jetson, info, 3 days: 3 live passes are wider (pi-2, exec, 7 days)');
select is(public.issuer_revoke_member(pg_temp.uid('owner'), pg_temp.uid('erin'), pg_temp.email('erin'), false) -> 'revoked',
          (select jsonb_agg(jti order by jti collate "C") from t_erin where label in ('p2', 'p3', 'p4')),
          'exactly those are revoked');
select is((select revoked_at is null from public.passes where jti = (select jti from t_erin where label = 'p1')), true,
          'the pass inside the new rule stays');
select is(pg_temp.rule('erin', '{*}', '{info,exec}', 7) ->> 'uncovered', '0', 'a widened rule revokes nothing');
-- With 16 listed, a narrowed rule's revocation stops like every revoke but member remove: the 8 places stay its.
insert into public.imported_revocations (jti, exp)
select md5('filler-' || n), extract(epoch from now())::bigint + 3600 from generate_series(1, 16 - pg_temp.listed()) as n;
select is(pg_temp.rule('erin', '{jetson}', '{exec}', 7) ->> 'uncovered', '1', 'narrowed to exec: the info pass is wider');
select is(public.issuer_revoke_member(pg_temp.uid('owner'), pg_temp.uid('erin'), pg_temp.email('erin'), false)
            - 'live', '{"outcome": "too_many", "count": 17, "limit": 16}'::jsonb,
          'a narrowed rule stops at 16 listed: it never takes member remove''s places');
delete from public.imported_revocations;

-- ---- 10. a member whose Auth user was deleted is found by the email on his passes (review 6)

do $$
begin
  perform pg_temp.rule('frank', '{jetson}', '{info}', 1);
  perform pg_temp.give('frank', 'frank', '{jetson}', '{info}', 1) from generate_series(1, 2);
end
$$;
delete from auth.users where id = pg_temp.uid('frank');
select is(public.issuer_member_remove(pg_temp.uid('owner'), null, pg_temp.email('frank')) ->> 'live', '2',
          'member remove by email finds the passes of a deleted user');
select is(jsonb_array_length(public.issuer_revoke_member(pg_temp.uid('owner'), null, pg_temp.email('frank'), true)
            -> 'revoked'), 2, 'and revokes them');
select is((public.issuer_member_remove(pg_temp.uid('owner'), null, 'nobody@example.test') ->> 'found')::boolean,
          false, 'an email of no user and no pass is not found');

-- ---- 11. member remove names the owner's passes for the member's name and revokes none of them (finding 7)

do $$
begin
  perform pg_temp.rule('gina', '{jetson}', '{info}', 1);
  perform pg_temp.give('gina', 'gina', '{jetson}', '{info}', 1);
  perform pg_temp.give('owner', 'gina_ci', '{jetson}', '{info}', 1, 'owner');
end
$$;
select is(jsonb_array_length(public.issuer_member_remove(pg_temp.uid('owner'), pg_temp.uid('gina'),
                                                          pg_temp.email('gina')) -> 'owner_passes'), 1,
          'the owner''s pass for gina_ci is named');
select is((select count(*)::integer from public.passes where sub = 'gina_ci' and revoked_at is null), 1,
          'and stays live');

-- ---- 12. devices: one node key per name, at most 64, an owner's re-pin is the owner's (review 2 and 4)

select is(public.issuer_upsert_device(pg_temp.uid('owner'), 'x', pg_temp.key('jetson')),
          '{"outcome": "key_taken", "name": "jetson"}'::jsonb, 'the owner cannot put a key under a second name');
do $$ begin perform pg_temp.rule('gina', '{*}', '{info}', 1); end $$;
select is(public.issuer_add_device(pg_temp.uid('gina'), 'y', pg_temp.key('jetson')) ->> 'outcome', 'key_taken',
          'nor can a member');
select is(public.issuer_add_device(pg_temp.uid('gina'), 'gina-box', pg_temp.key('gina-box')) ->> 'outcome', 'stored',
          'a member adds a new device');
select is(public.issuer_upsert_device(pg_temp.uid('owner'), 'gina-box', pg_temp.key('gina-box')) ->> 'outcome',
          'stored', 'the owner registers it again with the same key');
select is((select added_by from public.devices where name = 'gina-box'), pg_temp.uid('gina'),
          'the same key keeps the member as the one who added it');
select is(public.issuer_upsert_device(pg_temp.uid('owner'), 'gina-box', pg_temp.key('gina-box-2')) ->> 'outcome',
          'stored', 'the owner re-pins it with a new key');
select is((select added_by from public.devices where name = 'gina-box'), null::uuid,
          'a re-pin with a new key makes the device the owner''s');
insert into public.devices (name, node_key)
select 'filler-' || n, pg_temp.key('filler-' || n)
  from generate_series(1, 64 - (select count(*)::integer from public.devices)) as n;
select is(public.issuer_upsert_device(pg_temp.uid('owner'), 'one-more', pg_temp.key('one-more')) ->> 'outcome', 'full',
          'the owner''s 65th device is refused');
select is(public.issuer_add_device(pg_temp.uid('gina'), 'one-more', pg_temp.key('one-more')) ->> 'outcome', 'full',
          'a member''s 65th too');
select is(public.issuer_upsert_device(pg_temp.uid('owner'), 'jetson', pg_temp.key('jetson-2')) ->> 'outcome', 'stored',
          'a re-pin at 64 is taken: the count does not grow');

-- ---- 13. a rule covers the devices its member added besides its list; kinds and days stay the rule's

do $$ begin perform pg_temp.rule('hana', '{jetson}', '{info}', 2); end $$;
insert into public.devices (name, node_key, added_by) values ('hana-box', pg_temp.key('hana-box'), pg_temp.uid('hana'));
create temp table t_hana on commit drop as
select 'both' as label, pg_temp.give('hana', 'hana', '{jetson,hana-box}', '{info}', 2) as answer
union all select 'own', pg_temp.give('hana', 'hana', '{hana-box}', '{info}', 1);
select is((select array_agg(answer ->> 'outcome' order by label) from t_hana), '{granted,granted}',
          'a device hana added is inside her rule, alone or with the rule''s own');
select is(pg_temp.give('hana', 'hana', '{hana-box}', '{exec}', 1) ->> 'outcome', 'outside_rule',
          'the kinds stay the rule''s');
select is(pg_temp.give('hana', 'hana', '{hana-box}', '{info}', 3) ->> 'outcome', 'outside_rule',
          'and so do the days');
select is(pg_temp.give('bob', 'bob', '{hana-box}', '{info}', 1) ->> 'outcome', 'outside_rule',
          'another member''s rule does not cover it');
select is(pg_temp.rule('hana', '{pi-2}', '{info}', 2) ->> 'uncovered', '1',
          'narrowed to pi-2: the pass that names jetson is wider, the one for hana-box is not');
select is(public.issuer_revoke_member(pg_temp.uid('owner'), pg_temp.uid('hana'), pg_temp.email('hana'), false)
            -> 'revoked', (select jsonb_agg(answer -> 'jti') from t_hana where label = 'both'),
          'only that one is revoked');
select is(public.issuer_member_remove(pg_temp.uid('owner'), pg_temp.uid('hana'), pg_temp.email('hana'))
            -> 'devices_removed', '["hana-box"]'::jsonb, 'member remove takes hana-box off the list');
select is(public.issuer_revoke_member(pg_temp.uid('owner'), pg_temp.uid('hana'), pg_temp.email('hana'), true)
            -> 'revoked', (select jsonb_agg(answer -> 'jti') from t_hana where label = 'own'),
          'and revokes the pass for it');

-- ---- 14. release (logout): out of the cap and of the live passes, nothing listed; member remove still revokes it

do $$
begin
  perform pg_temp.rule('ivan', '{jetson}', '{info}', 1);
  perform pg_temp.give('ivan', 'ivan', '{jetson}', '{info}', 1) from generate_series(1, 8);
end
$$;
create temp table t_ivan on commit drop as
select (select jti from public.passes where user_id = pg_temp.uid('ivan') order by jti limit 1) as jti,
       pg_temp.listed() as listed, (select rev_seq from public.owner_record) as rev_seq;
select is(pg_temp.give('ivan', 'ivan', '{jetson}', '{info}', 1) ->> 'outcome', 'too_many_passes', 'ivan is at the cap');
select is(public.issuer_release((select jti from t_ivan), pg_temp.uid('ivan')), '{"outcome": "released"}'::jsonb,
          'ivan releases his pass');
select is(public.issuer_release((select jti from t_ivan), pg_temp.uid('ivan')) ->> 'outcome', 'released',
          'released again: the same answer');
select is((select count(*)::integer from public.audit where action = 'release' and user_id = pg_temp.uid('ivan')), 1,
          'one audit row');
select is(public.issuer_release((select jti from t_ivan), pg_temp.uid('bob')) ->> 'outcome', 'not_yours',
          'another user may not release it');
select is(public.issuer_release(md5('no such pass'), pg_temp.uid('ivan')) ->> 'outcome', 'not_yours',
          'an unknown jti is not his');
select is((select pg_temp.listed() || ' ' || rev_seq from public.owner_record),
          (select listed || ' ' || rev_seq from t_ivan), 'nothing is listed or stored for the board');
select is(pg_temp.give('ivan', 'ivan', '{jetson}', '{info}', 1) ->> 'outcome', 'granted',
          'the place is free: a ninth pass is granted');
do $$ begin perform public.issuer_member_remove(pg_temp.uid('owner'), pg_temp.uid('ivan'), pg_temp.email('ivan')); end $$;
select is(public.issuer_revoke_member(pg_temp.uid('owner'), pg_temp.uid('ivan'), pg_temp.email('ivan'), true)
            -> 'revoked' ? (select jti from t_ivan), true, 'member remove revokes the released pass too');

-- ---- 15. member remove: the unreleased passes always fit; released ones take the room left, the latest first

update public.passes set exp = extract(epoch from now())::bigint - 2 * 86400 where revoked_at is not null;
delete from public.imported_revocations;
do $$
begin
  perform pg_temp.rule('jack', '{jetson}', '{info}', 1);
  perform pg_temp.give('jack', 'jack', '{jetson}', '{info}', 1) from generate_series(1, 4);
end
$$;
create temp table t_jack on commit drop as
select jti, row_number() over (order by jti) as n from public.passes where user_id = pg_temp.uid('jack');
update public.passes as p set exp = extract(epoch from now())::bigint + 3600 * t.n from t_jack as t where p.jti = t.jti;
do $$
begin
  perform public.issuer_release(jti, pg_temp.uid('jack')) from t_jack;
  perform pg_temp.give('jack', 'jack', '{jetson}', '{info}', 1) from generate_series(1, 8);
  perform public.issuer_member_remove(pg_temp.uid('owner'), pg_temp.uid('jack'), pg_temp.email('jack'));
end
$$;
insert into public.imported_revocations (jti, exp)
select md5('room-' || n), extract(epoch from now())::bigint + 3600 from generate_series(1, 14 - pg_temp.listed()) as n;
create temp table t_jack_removed on commit drop as
select public.issuer_revoke_member(pg_temp.uid('owner'), pg_temp.uid('jack'), pg_temp.email('jack'), true) as answer;
select is((select jsonb_array_length(answer -> 'revoked') from t_jack_removed), 10,
          'with 14 listed, 8 unreleased and 2 released passes are revoked');
select is((select answer -> 'left' from t_jack_removed),
          (select jsonb_agg(jsonb_build_object('jti', p.jti, 'exp', p.exp) order by p.exp)
             from public.passes as p join t_jack as t using (jti) where t.n <= 2),
          'the two released passes that expire first are left, with their exp');
select is((select count(*)::integer from public.passes
            where user_id = pg_temp.uid('jack') and revoked_at is null and released_at is null), 0,
          'no unreleased pass of jack stays');
select is(public.issuer_revoke_member(pg_temp.uid('owner'), pg_temp.uid('jack'), pg_temp.email('jack'), true)
            - 'rev_seq' - 'timestamp_us' - 'jtis',
          jsonb_build_object('outcome', 'revoked', 'revoked', '[]'::jsonb,
                             'left', (select answer -> 'left' from t_jack_removed)),
          'run again with no room: it republishes and names the same two');

-- ---- 16. every node key the issuer held: a member cannot register one held for someone else

delete from public.devices where name like 'filler-%';
do $$
begin
  perform pg_temp.rule('kim', '{jetson}', '{info}', 1);
  perform pg_temp.rule('lena', '{jetson}', '{info}', 1);
  perform public.issuer_upsert_device(pg_temp.uid('owner'), 'old-box', pg_temp.key('old-box'));
  perform public.issuer_remove_device(pg_temp.uid('owner'), 'old-box', true);
end
$$;
select is(public.issuer_add_device(pg_temp.uid('kim'), 'kim-new', pg_temp.key('old-box')),
          '{"outcome": "taken", "retired": true}'::jsonb, 'a removed device''s key is not a member''s to register');
select is(public.issuer_add_device(pg_temp.uid('kim'), 'kim-box', pg_temp.key('kim-box')) ->> 'outcome', 'stored',
          'kim adds her device');
select is(public.issuer_remove_device(pg_temp.uid('kim'), 'kim-box', false) ->> 'outcome', 'removed',
          'and removes it');
select is(public.issuer_add_device(pg_temp.uid('lena'), 'lena-box', pg_temp.key('kim-box')) ->> 'outcome', 'taken',
          'lena cannot register its key');
select is(public.issuer_add_device(pg_temp.uid('kim'), 'kim-box', pg_temp.key('kim-box')) ->> 'outcome', 'stored',
          'kim can: she added it');
do $$ begin perform public.issuer_member_remove(pg_temp.uid('owner'), pg_temp.uid('kim'), pg_temp.email('kim')); end $$;
select is(public.issuer_add_device(pg_temp.uid('lena'), 'lena-box', pg_temp.key('kim-box')) ->> 'outcome', 'taken',
          'member remove retires the keys of kim''s devices');
do $$
begin
  perform public.issuer_upsert_device(pg_temp.uid('owner'), 'pin-box', pg_temp.key('pin-box'));
  perform public.issuer_upsert_device(pg_temp.uid('owner'), 'pin-box', pg_temp.key('pin-box-2'));
end
$$;
select is(public.issuer_add_device(pg_temp.uid('lena'), 'lena-2', pg_temp.key('pin-box')) ->> 'outcome', 'taken',
          'a re-pin retires the replaced key');
select is(public.issuer_upsert_device(pg_temp.uid('owner'), 'old-box', pg_temp.key('old-box')) ->> 'outcome', 'stored',
          'the owner re-pins a retired key');

select * from finish();
rollback;
