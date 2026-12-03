-- The hub's tables, policies and RPCs on a real Postgres (CONTRACT.md "The hub's tables", "The RPCs"): pgTAP
-- scenarios that `supabase test db` runs in this one transaction and rolls back. A caller is played by
-- `set local role` and the claims auth.uid() reads. Setup steps run as postgres, the owner of the hub_* functions, as
-- the function hub's service role calls them.
-- Run: supabase start, supabase db reset, supabase test db (CONTRIBUTING.md).
begin;
create extension if not exists pgtap with schema extensions;
set local search_path = extensions, public;

select plan(264);

-- ---- the users, devices and members the scenarios start from

insert into auth.users (id, email) values
  ('00000000-0000-4000-8000-00000000000a', 'sql-owner@example.invalid'),
  ('00000000-0000-4000-8000-0000000000a1', 'sql-anna@example.invalid'),
  ('00000000-0000-4000-8000-0000000000b0', 'sql-bob@example.invalid'),
  ('00000000-0000-4000-8000-0000000000c0', 'sql-carl@example.invalid'),
  ('00000000-0000-4000-8000-0000000000e0', 'sql-eve@example.invalid'),
  ('00000000-0000-4000-8000-0000000000d1', 'device-sql-jetson-00000001@devices.invalid'),
  ('00000000-0000-4000-8000-0000000000d2', 'device-sql-pi-00000002@devices.invalid'),
  ('00000000-0000-4000-8000-0000000000d3', 'device-sql-new-00000003@devices.invalid'),
  ('00000000-0000-4000-8000-0000000000d4', 'device-sql-void-00000004@devices.invalid');

insert into public.hub_devices (name, user_id, node_key, kinds, added_by) values
  ('sql-jetson', '00000000-0000-4000-8000-0000000000d1', rpad('jetson', 43, 'k'), '{echo,exec}',
   '00000000-0000-4000-8000-00000000000a'),
  ('sql-pi', '00000000-0000-4000-8000-0000000000d2', rpad('pi', 43, 'k'), '{echo}',
   '00000000-0000-4000-8000-00000000000a');
insert into public.hub_members (user_id, email, name, devices, kinds) values
  ('00000000-0000-4000-8000-0000000000a1', 'sql-anna@example.invalid', 'sql-anna', '{sql-jetson}', '{echo}'),
  ('00000000-0000-4000-8000-0000000000b0', 'sql-bob@example.invalid', 'sql-bob', '{*}', '{echo,exec}');

-- The caller auth.uid() names, with the claim aal as Auth sets it: aal1, or aal2 after a second factor; a role switch
-- follows it.
create function pg_temp.claims(p_id text, p_aal text default 'aal1') returns void language plpgsql as $$
begin
  perform set_config('request.jwt.claims', json_build_object('sub', p_id, 'role', 'authenticated', 'aal', p_aal)::text,
                     true);
end
$$;

-- An order as POST /order stores it: the outcome of hub_order_add. p_member null is the owner.
create function pg_temp.order_add(p_by text, p_member text, p_id text, p_device text, p_kind text,
                                  p_exp_in_s integer default 300, p_node_key text default null) returns text
language sql as $$
  select public.hub_order_add(p_by::uuid, p_member, p_id, p_device,
                              coalesce(p_node_key, rpad(replace(p_device, 'sql-', ''), 43, 'k')),
                              coalesce(p_member, 'owner'), p_kind, 'blob-' || p_id,
                              extract(epoch from now())::double precision + p_exp_in_s)
$$;

-- ---- 1. hub_order_add: the rule and the device read again (o1..o4 are stored)

select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a1', 'sql-anna', repeat('1', 32), 'sql-jetson', 'echo'),
          'granted', 'anna orders echo on sql-jetson, inside her rule');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000b0', 'sql-bob', repeat('2', 32), 'sql-pi', 'echo'),
          'granted', 'bob (devices *) orders echo on sql-pi');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000b0', 'sql-bob', repeat('3', 32), 'sql-jetson', 'exec'),
          'granted', 'bob orders exec on sql-jetson');
select is(pg_temp.order_add('00000000-0000-4000-8000-00000000000a', null, repeat('4', 32), 'sql-pi', 'echo'),
          'granted', 'the owner orders without a member row');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a1', 'sql-anna', repeat('5', 32), 'sql-pi', 'echo'),
          'changed', 'anna''s rule does not name sql-pi');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a1', 'sql-anna', repeat('5', 32), 'sql-jetson', 'exec'),
          'changed', 'anna''s rule does not allow exec');
select is(pg_temp.order_add('00000000-0000-4000-8000-00000000000a', null, repeat('5', 32), 'sql-pi', 'exec'),
          'changed', 'sql-pi does not allow exec, for the owner either');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a1', 'sql-anna', repeat('5', 32), 'sql-jetson', 'echo',
                            300, rpad('other', 43, 'k')),
          'changed', 'a node key other than the one signed');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a1', 'sql-renamed', repeat('5', 32), 'sql-jetson', 'echo'),
          'changed', 'a member name other than the one signed');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000e0', 'sql-eve', repeat('5', 32), 'sql-jetson', 'echo'),
          'changed', 'eve has no member row');
select is((select count(*)::integer from public.hub_orders where order_id = repeat('5', 32)), 0,
          'a changed order is not stored');
select is((select count(*)::integer from public.hub_audit where action = 'order' and detail ->> 'order_id' = repeat('1', 32)),
          1, 'a granted order has its audit row');

-- ---- 2. who sees which rows

select pg_temp.claims('00000000-0000-4000-8000-0000000000d1');
set local role authenticated;
select is((select array_agg(order_id order by order_id) from public.hub_orders),
          array[repeat('1', 32), repeat('3', 32)], 'sql-jetson sees its own orders only');
reset role;

select pg_temp.claims('00000000-0000-4000-8000-0000000000d2');
set local role authenticated;
select is((select array_agg(order_id order by order_id) from public.hub_orders),
          array[repeat('2', 32), repeat('4', 32)], 'sql-pi sees its own orders only, never sql-jetson''s');
reset role;

select pg_temp.claims('00000000-0000-4000-8000-0000000000a1');
set local role authenticated;
select is((select array_agg(order_id order by order_id) from public.hub_orders), array[repeat('1', 32)],
          'anna sees only the order she asked');
reset role;

select pg_temp.claims('00000000-0000-4000-8000-0000000000b0');
set local role authenticated;
select is((select array_agg(order_id order by order_id) from public.hub_orders),
          array[repeat('2', 32), repeat('3', 32)], 'bob sees only the orders he asked');
reset role;

select pg_temp.claims('00000000-0000-4000-8000-0000000000e0');
set local role authenticated;
select is((select count(*)::integer from public.hub_orders), 0, 'eve sees no order');
select throws_ok('select * from public.hub_devices', '42501', null, 'authenticated cannot read hub_devices');
select throws_ok('select * from public.hub_members', '42501', null, 'authenticated cannot read hub_members');
select throws_ok('select * from public.hub_invites', '42501', null, 'authenticated cannot read hub_invites');
select throws_ok('select * from public.hub_audit', '42501', null, 'authenticated cannot read hub_audit');
select throws_ok('insert into public.hub_orders (order_id) values (repeat(''9'', 32))', '42501', null,
                 'authenticated cannot insert an order');
select throws_ok('update public.hub_orders set status = ''taken''', '42501', null,
                 'authenticated cannot update an order');
select throws_ok($$select public.hub_order_add(null, null, null, null, null, null, null, null, null)$$, '42501', null,
                 'authenticated cannot call the function hub''s SQL functions');
reset role;

set local role anon;
select throws_ok('select * from public.hub_orders', '42501', null, 'anon cannot read hub_orders');
select throws_ok('select * from public.hub_answers', '42501', null, 'anon cannot read hub_answers');
select throws_ok('select * from public.hub_members', '42501', null, 'anon cannot read hub_members');
select throws_ok($$select public.node_take('x')$$, '42501', null, 'anon cannot call node_take');
reset role;

select is(
  (select count(*)::integer from pg_catalog.pg_proc as p join pg_catalog.pg_namespace as n on n.oid = p.pronamespace
   where n.nspname = 'public' and p.proname like 'hub\_%'
     and (has_function_privilege('anon', p.oid, 'execute') or has_function_privilege('authenticated', p.oid, 'execute'))),
  0, 'no hub_* SQL function is executable by anon or authenticated');
select is(
  (select array_agg(p.proname::text order by p.proname) from pg_catalog.pg_proc as p
   join pg_catalog.pg_namespace as n on n.oid = p.pronamespace
   where n.nspname = 'public' and p.proname in ('node_take', 'node_answer', 'order_ring')
     and has_function_privilege('authenticated', p.oid, 'execute')
     and not has_function_privilege('anon', p.oid, 'execute')
     and not has_function_privilege('service_role', p.oid, 'execute')),
  array['node_answer', 'node_take', 'order_ring'], 'the RPCs are executable by authenticated only');
select ok(has_function_privilege('service_role', 'public.hub_member_of_email(text)', 'execute')
          and has_function_privilege('service_role', 'public.hub_members_list()', 'execute')
          and has_function_privilege('service_role', 'public.hub_invites_void(text)', 'execute'),
          'the function hub''s new SQL functions are executable by the service role');
select ok(not has_function_privilege('service_role', 'public.hub_retention()', 'execute')
          and not has_function_privilege('authenticated', 'public.hub_retention()', 'execute')
          and not has_function_privilege('anon', 'public.hub_retention()', 'execute'),
          'hub_retention is executable by no API role, only by its owner, who runs the job');

-- ---- 3. node_take

select is(pg_temp.order_add('00000000-0000-4000-8000-00000000000a', null, repeat('6', 32), 'sql-jetson', 'echo', -10),
          'granted', 'an order that expires before the take is stored');

select pg_temp.claims('00000000-0000-4000-8000-0000000000a1');
set local role authenticated;
select throws_ok($$select public.node_take('v-test')$$, 'P0001', 'not a device', 'a member is not a device');
reset role;

select pg_temp.claims('00000000-0000-4000-8000-0000000000d1');
set local role authenticated;
select is(public.node_take('v-test') -> 'orders',
          jsonb_build_array(jsonb_build_object('order_id', repeat('1', 32), 'signed', 'blob-' || repeat('1', 32))),
          'sql-jetson takes one new unexpired order, with its blob');
select is(public.node_take('v-test') -> 'orders',
          jsonb_build_array(jsonb_build_object('order_id', repeat('3', 32), 'signed', 'blob-' || repeat('3', 32))),
          'the next take takes the next order');
select is(public.node_take('v-test') -> 'orders', '[]'::jsonb, 'a take with no new order returns nothing');
select is(jsonb_typeof(public.node_take('v-test') -> 'now'), 'number', 'node_take returns the hub''s time');
reset role;

select is((select status from public.hub_orders where order_id = repeat('6', 32)), 'expired',
          'the take expired the order past its exp');
select is((select array_agg(status order by order_id) from public.hub_orders
           where order_id in (repeat('1', 32), repeat('3', 32))), array['taken', 'taken'], 'the taken orders are taken');
select ok((select taken_at is not null from public.hub_orders where order_id = repeat('1', 32)), 'taken_at is set');
select is((select status from public.hub_orders where order_id = repeat('2', 32)), 'new',
          'another device''s order stays new');
select ok((select last_seen is not null and node_version = 'v-test' from public.hub_devices where name = 'sql-jetson'),
          'the take sets last_seen and node_version');
select is((select jsonb_agg(detail order by id) from public.hub_audit
           where action = 'take' and actor = '00000000-0000-4000-8000-0000000000d1'),
          jsonb_build_array(
            jsonb_build_object('taken', jsonb_build_array(repeat('1', 32)),
                               'expired', jsonb_build_array(repeat('6', 32))),
            jsonb_build_object('taken', jsonb_build_array(repeat('3', 32)), 'expired', '[]'::jsonb)),
          'an audit row for each take that took or expired an order, none for the empty one');

-- ---- 4. node_answer

select pg_temp.claims('00000000-0000-4000-8000-0000000000d2');
set local role authenticated;
select throws_ok(format($$select public.node_answer(%L, 'answer')$$, repeat('1', 32)), 'P0001',
                 'not a taken order of this device', 'sql-pi cannot answer sql-jetson''s order');
select throws_ok(format($$select public.node_answer(%L, 'answer')$$, repeat('2', 32)), 'P0001',
                 'not a taken order of this device', 'sql-pi cannot answer its order that is not taken');
reset role;

select pg_temp.claims('00000000-0000-4000-8000-0000000000d1');
set local role authenticated;
select throws_ok(format($$select public.node_answer(%L, repeat('a', 262145))$$, repeat('3', 32)), 'P0001',
                 'the answer is empty or over 256 KiB', 'an answer over 256 KiB is refused');
select lives_ok(format($$select public.node_answer(%L, 'answer-1')$$, repeat('1', 32)),
                'sql-jetson answers its taken order');
select throws_ok(format($$select public.node_answer(%L, 'again')$$, repeat('1', 32)), 'P0001',
                 'not a taken order of this device', 'an answered order is not answered again');
select is((select signed from public.hub_answers where order_id = repeat('1', 32)), 'answer-1',
          'the device sees the answer of its order');
reset role;

select ok((select status = 'answered' and answered_at is not null from public.hub_orders where order_id = repeat('1', 32)),
          'the order is answered');
select is((select count(*)::integer from public.hub_audit where action = 'answer' and detail ->> 'order_id' = repeat('1', 32)),
          1, 'the answer has its audit row');

select pg_temp.claims('00000000-0000-4000-8000-0000000000a1');
set local role authenticated;
select is((select signed from public.hub_answers where order_id = repeat('1', 32)), 'answer-1',
          'anna sees the answer of her order');
reset role;

select pg_temp.claims('00000000-0000-4000-8000-0000000000b0');
set local role authenticated;
select is((select count(*)::integer from public.hub_answers), 0, 'bob does not see the answer of anna''s order');
reset role;

-- ---- 5. order_ring

select pg_temp.claims('00000000-0000-4000-8000-0000000000a1');
set local role authenticated;
select throws_ok(format($$select public.order_ring(%L)$$, repeat('2', 32)), 'P0001', 'not your order',
                 'anna cannot ring bob''s order');
reset role;

select pg_temp.claims('00000000-0000-4000-8000-0000000000b0');
set local role authenticated;
select is(public.order_ring(repeat('2', 32)), 'new', 'bob rings his new order');
select is(public.order_ring(repeat('3', 32)), 'taken', 'a taken order answers its status');
reset role;

select ok((select rung_at is not null from public.hub_orders where order_id = repeat('2', 32)), 'the ring sets rung_at');
select ok((select rung_at is null from public.hub_orders where order_id = repeat('3', 32)),
          'a taken order is not rung');

create temp table first_ring as select rung_at from public.hub_orders where order_id = repeat('2', 32);
select pg_temp.claims('00000000-0000-4000-8000-0000000000b0');
set local role authenticated;
select is(public.order_ring(repeat('2', 32)), 'new', 'a ring within 5 s of the last answers the status');
reset role;
select is((select rung_at from public.hub_orders where order_id = repeat('2', 32)), (select rung_at from first_ring),
          'a ring within 5 s of the last leaves rung_at');
select is((select count(*)::integer from public.hub_audit where action = 'ring' and detail ->> 'order_id' = repeat('2', 32)),
          0, 'a ring writes no audit row: it is a doorbell, not an action');
update public.hub_orders set rung_at = rung_at - interval '6 seconds' where order_id = repeat('2', 32);
select pg_temp.claims('00000000-0000-4000-8000-0000000000b0');
set local role authenticated;
select is(public.order_ring(repeat('2', 32)), 'new', 'bob rings 6 s after the last ring');
reset role;
select ok((select o.rung_at > f.rung_at from public.hub_orders as o, first_ring as f where o.order_id = repeat('2', 32)),
          'a ring 5 s or more after the last sets rung_at again');
select is((select count(*)::integer from public.hub_audit where action = 'ring' and detail ->> 'order_id' = repeat('2', 32)),
          0, 'nor does a ring 5 s or more after the last');

-- ---- 6. deleted users take their rows and orders with them

delete from auth.users where id = '00000000-0000-4000-8000-0000000000d2';
select is((select count(*)::integer from public.hub_orders where order_id in (repeat('2', 32), repeat('4', 32))), 0,
          'a deleted device user loses its orders');
select is((select count(*)::integer from public.hub_devices where name = 'sql-pi'), 0,
          'a deleted device user loses its row');

delete from auth.users where id = '00000000-0000-4000-8000-0000000000b0';
select is((select count(*)::integer from public.hub_orders where order_id = repeat('3', 32)), 0,
          'a deleted member loses the orders he asked');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000b0', 'sql-bob', repeat('7', 32), 'sql-jetson', 'echo'),
          'changed', 'a member removed a moment ago is refused at once');

-- ---- 7. invites and join

select is(public.hub_invite_add('00000000-0000-4000-8000-00000000000a', repeat('a', 64), 'sql-jetson', '{echo}',
                                extract(epoch from now())::double precision + 3600),
          'taken', 'no invite while a device of that name exists');
select is(public.hub_invite_add('00000000-0000-4000-8000-00000000000a', repeat('b', 64), 'sql-new', '{echo,info}',
                                extract(epoch from now())::double precision + 3600),
          'added', 'an invite for a new name');
select is(public.hub_join(repeat('b', 64), '00000000-0000-4000-8000-0000000000d3', rpad('new', 43, 'k')), 'joined',
          'join with the token stores the device');
select is((select kinds from public.hub_devices where name = 'sql-new'), '{echo,info}'::text[],
          'the device gets the invite''s kinds');
select is(public.hub_join(repeat('b', 64), '00000000-0000-4000-8000-0000000000d3', rpad('new', 43, 'k')), 'unknown',
          'a used token is refused');
select is(public.hub_join(repeat('c', 64), '00000000-0000-4000-8000-0000000000d3', rpad('new', 43, 'k')), 'unknown',
          'an unknown token is refused');

insert into public.hub_invites (token_sha256, name, kinds, created_by, exp) values
  (repeat('d', 64), 'sql-late', '{echo}', '00000000-0000-4000-8000-00000000000a', now() - interval '1 second'),
  (repeat('e', 64), 'sql-new', '{echo}', '00000000-0000-4000-8000-00000000000a', now() + interval '1 hour');
select is(public.hub_join(repeat('d', 64), '00000000-0000-4000-8000-0000000000e0', rpad('late', 43, 'k')), 'unknown',
          'an expired token is refused');
select is(public.hub_join(repeat('e', 64), '00000000-0000-4000-8000-0000000000e0', rpad('dup', 43, 'k')), 'taken',
          'a second invite of a name that joined meanwhile is refused');

select is(public.hub_invite_add('00000000-0000-4000-8000-00000000000a', repeat('1', 64), 'sql-void', '{echo}',
                                extract(epoch from now())::double precision + 3600),
          'added', 'an invite for sql-void');
select is(public.hub_invite_add('00000000-0000-4000-8000-00000000000a', repeat('2', 64), 'sql-void', '{echo}',
                                extract(epoch from now())::double precision + 3600),
          'added', 'a second invite for sql-void');
select is((select array_agg(token_sha256) from public.hub_invites where name = 'sql-void'), array[repeat('2', 64)],
          'the second invite of a name deletes the first, unused one');
select is(public.hub_join(repeat('1', 64), '00000000-0000-4000-8000-0000000000d4', rpad('void', 43, 'k')), 'unknown',
          'the voided invite does not join');
select is(public.hub_join(repeat('2', 64), '00000000-0000-4000-8000-0000000000d4', rpad('void', 43, 'k')), 'joined',
          'the newest invite joins');

-- An unused invite of a joined name is inserted directly: hub_invite_add refuses that name.
insert into public.hub_invites (token_sha256, name, kinds, created_by, exp) values
  (repeat('9', 64), 'sql-new', '{echo}', '00000000-0000-4000-8000-00000000000a', now() + interval '1 hour');
select is(public.hub_invite_add('00000000-0000-4000-8000-00000000000a', repeat('f', 64), 'sql-new', '{echo}',
                                extract(epoch from now())::double precision + 3600),
          'taken', 'no invite while sql-new exists');
select is((select count(*)::integer from public.hub_invites where token_sha256 = repeat('9', 64)), 1,
          'an invite refused as taken voids nothing');
select is(public.hub_invites_void('sql-new'), 1, 'hub_invites_void deletes the unused invite and counts it');
select is((select array_agg(token_sha256 order by token_sha256) from public.hub_invites where name = 'sql-new'),
          array[repeat('b', 64), repeat('e', 64)], 'hub_invites_void deleted the unused invite and kept the used ones');
select is(public.hub_invites_void('sql-new'), 0, 'a second hub_invites_void finds none');

select is(public.hub_invite_add('00000000-0000-4000-8000-00000000000a', repeat('3', 64), 'sql-pending', '{echo}',
                                extract(epoch from now())::double precision + 3600),
          'added', 'an invite for sql-pending');
select is(public.hub_invites_void('sql-pending'), 1, 'hub_invites_void counts the invite of a device not joined');
select is(public.hub_join(repeat('3', 64), '00000000-0000-4000-8000-0000000000e0', rpad('pending', 43, 'k')), 'unknown',
          'the voided invite of a device not joined does not join');

-- ---- 8. members

select is(public.hub_user_id('SQL-Carl@Example.Invalid'), '00000000-0000-4000-8000-0000000000c0'::uuid,
          'hub_user_id finds an email in any case');
select is(public.hub_member_add('00000000-0000-4000-8000-00000000000a', '00000000-0000-4000-8000-0000000000c0',
                                'sql-carl@example.invalid', 'sql-carl', '{*}', '{info}'), 'added', 'a new member');
select is(public.hub_member_add('00000000-0000-4000-8000-00000000000a', '00000000-0000-4000-8000-0000000000c0',
                                'sql-carl@example.invalid', 'sql-carl', '{sql-jetson}', '{info,echo}'), 'updated',
          'the same user again replaces his rule');
select is(public.hub_member_add('00000000-0000-4000-8000-00000000000a', '00000000-0000-4000-8000-0000000000e0',
                                'sql-eve@example.invalid', 'sql-carl', '{*}', '{info}'), 'name_taken',
          'another user cannot take a member''s name');

-- A member is found by his row: anna's login changes its email, then carl's login takes anna's old one.
update auth.users set email = 'sql-anna-new@example.invalid' where id = '00000000-0000-4000-8000-0000000000a1';
select is(public.hub_member_of_email('SQL-Anna@Example.Invalid'), '00000000-0000-4000-8000-0000000000a1'::uuid,
          'the email anna was added with finds her after her login changed it, in any case');
select is(public.hub_member_of_email('sql-anna-new@example.invalid'), '00000000-0000-4000-8000-0000000000a1'::uuid,
          'the email her login has now finds her too');
select is(public.hub_member_of_email('sql-eve@example.invalid'), null::uuid,
          'the email of a user who is no member finds none');
select is((select array_agg(name || ' ' || email || ' ' || login_email order by name) from public.hub_members_list()
           where name like 'sql-%'),
          array['sql-anna sql-anna@example.invalid sql-anna-new@example.invalid',
                'sql-carl sql-carl@example.invalid sql-carl@example.invalid'],
          'hub_members_list gives each member, by name, with the email added and the one his login has now');
update auth.users set email = 'sql-anna@example.invalid' where id = '00000000-0000-4000-8000-0000000000c0';
select is(public.hub_member_of_email('sql-anna@example.invalid'), '00000000-0000-4000-8000-0000000000c0'::uuid,
          'the member whose login has the email now comes before the member added with it');
update public.hub_members set email = 'sql-dup@example.invalid' where name like 'sql-%';
select throws_ok($$select public.hub_member_of_email('sql-dup@example.invalid')$$, 'P0001',
                 'hub_member_of_email: 2 members have that email', 'two members added with one email are an error');

-- ---- 9. the doorbell and retention

select is((select array_agg(tablename::text) from pg_catalog.pg_publication_tables
           where pubname = 'supabase_realtime' and schemaname = 'public' and tablename like 'hub\_%'),
          array['hub_orders'], 'hub_orders, and no other hub table, is in the publication supabase_realtime');
select is((select array_agg(schedule || ' ' || command) from cron.job where jobname = 'hub-orders-retention'),
          array['17 3 * * * select public.hub_retention()'], 'one job, once a day, runs hub_retention');

insert into public.hub_orders (order_id, device, device_name, asked_by, sub, kind, signed, exp, created_at) values
  (repeat('a', 32), '00000000-0000-4000-8000-0000000000d1', 'sql-jetson', '00000000-0000-4000-8000-0000000000a1',
   'sql-anna', 'echo', 'blob-old', now() - interval '49 hours' + interval '300 seconds', now() - interval '49 hours'),
  (md5('anna-47h'), '00000000-0000-4000-8000-0000000000d1', 'sql-jetson', '00000000-0000-4000-8000-0000000000a1',
   'sql-anna', 'echo', 'blob-47h', now() - interval '47 hours' + interval '300 seconds', now() - interval '47 hours');
insert into public.hub_audit (actor, action, at) values
  ('00000000-0000-4000-8000-00000000000a', 'ring', now() - interval '91 days'),
  ('00000000-0000-4000-8000-00000000000a', 'take', now() - interval '89 days');
select lives_ok('select public.hub_retention()', 'hub_retention runs');
select is((select count(*)::integer from public.hub_orders where order_id = repeat('a', 32)), 0,
          'the order created 49 hours ago is deleted');
select is((select count(*)::integer from public.hub_orders where order_id in (repeat('1', 32), md5('anna-47h'))), 2,
          'an order created 47 hours ago stays, and one created today');
select is((select count(*)::integer from public.hub_audit where at < now() - interval '90 days'), 0,
          'the audit rows older than 90 days are deleted');
select is((select count(*)::integer from public.hub_audit where at = now() - interval '89 days'), 1,
          'an audit row 89 days old stays');

-- ---- 10. node_take: one order per call, the oldest first (by created_at, which here differs from the id order)

select is(pg_temp.order_add('00000000-0000-4000-8000-00000000000a', null, repeat('b', 32), 'sql-void', 'echo')
          || pg_temp.order_add('00000000-0000-4000-8000-00000000000a', null, repeat('c', 32), 'sql-void', 'echo')
          || pg_temp.order_add('00000000-0000-4000-8000-00000000000a', null, repeat('d', 32), 'sql-void', 'echo'),
          'grantedgrantedgranted', 'three orders for sql-void');
update public.hub_orders set created_at = now() - case order_id
    when repeat('c', 32) then interval '3 seconds'
    when repeat('d', 32) then interval '2 seconds'
    else interval '1 second' end
where device = '00000000-0000-4000-8000-0000000000d4';

select pg_temp.claims('00000000-0000-4000-8000-0000000000d4');
set local role authenticated;
select is(public.node_take('v-test') -> 'orders',
          jsonb_build_array(jsonb_build_object('order_id', repeat('c', 32), 'signed', 'blob-' || repeat('c', 32))),
          'the first take takes only the oldest order');
select is(public.node_take('v-test') -> 'orders',
          jsonb_build_array(jsonb_build_object('order_id', repeat('d', 32), 'signed', 'blob-' || repeat('d', 32))),
          'the second take takes the next oldest');
select is(public.node_take('v-test') -> 'orders',
          jsonb_build_array(jsonb_build_object('order_id', repeat('b', 32), 'signed', 'blob-' || repeat('b', 32))),
          'the third take takes the last');
select is(public.node_take('v-test') -> 'orders', '[]'::jsonb, 'a fourth take takes none');
reset role;

-- ---- 11. at most 60 orders per caller in the last minute

-- Answered, so that they reserve no 256 KiB for an answer in carl's day (15).
insert into public.hub_orders (order_id, device, device_name, asked_by, sub, kind, signed, exp, status)
select md5('carl-' || i), '00000000-0000-4000-8000-0000000000d1', 'sql-jetson', '00000000-0000-4000-8000-0000000000c0',
       'sql-carl', 'echo', 'blob', now() + interval '300 seconds', 'answered'
from generate_series(1, 59) as i;
insert into public.hub_answers (order_id, signed) select md5('carl-' || i), 'answer' from generate_series(1, 59) as i;
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000c0', 'sql-carl', repeat('e', 32), 'sql-jetson', 'echo'),
          'granted', 'carl''s 60th order of the minute is granted');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000c0', 'sql-carl', repeat('f', 32), 'sql-jetson', 'echo'),
          'too_many', 'his 61st is refused');
select is((select count(*)::integer from public.hub_orders where order_id = repeat('f', 32)), 0,
          'an order refused as too many is not stored');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a1', 'sql-anna', repeat('0', 32), 'sql-jetson', 'echo'),
          'granted', 'another caller''s orders are counted apart');
update public.hub_orders set created_at = now() - interval '61 seconds' where order_id = md5('carl-1');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000c0', 'sql-carl', repeat('8', 32), 'sql-jetson', 'echo'),
          'granted', 'an order older than a minute is not counted');

-- ---- 12. a narrowed rule deletes the member's new orders it does not cover; taken orders and others' orders stay

insert into auth.users (id, email) values ('00000000-0000-4000-8000-0000000000f0', 'sql-fred@example.invalid');
select is(public.hub_member_add('00000000-0000-4000-8000-00000000000a', '00000000-0000-4000-8000-0000000000f0',
                                'sql-fred@example.invalid', 'sql-fred', '{*}', '{echo,exec}'), 'added', 'fred is added');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000f0', 'sql-fred', md5('fred-keep'), 'sql-jetson', 'echo')
          || pg_temp.order_add('00000000-0000-4000-8000-0000000000f0', 'sql-fred', md5('fred-kind'), 'sql-jetson', 'exec')
          || pg_temp.order_add('00000000-0000-4000-8000-0000000000f0', 'sql-fred', md5('fred-device'), 'sql-void', 'echo')
          || pg_temp.order_add('00000000-0000-4000-8000-0000000000f0', 'sql-fred', md5('fred-taken'), 'sql-jetson', 'exec')
          || pg_temp.order_add('00000000-0000-4000-8000-00000000000a', null, md5('owner-void'), 'sql-void', 'echo'),
          'grantedgrantedgrantedgrantedgranted', 'four orders of fred and one of the owner');
update public.hub_orders set status = 'taken', taken_at = now() where order_id = md5('fred-taken');

select is(public.hub_member_add('00000000-0000-4000-8000-00000000000a', '00000000-0000-4000-8000-0000000000f0',
                                'sql-fred@example.invalid', 'sql-fred', '{sql-jetson}', '{echo}'), 'updated',
          'the owner narrows fred to echo on sql-jetson');
select is((select array_agg(order_id || ' ' || status order by order_id) from public.hub_orders
           where asked_by = '00000000-0000-4000-8000-0000000000f0'),
          (select array_agg(id || ' ' || status order by id)
           from (values (md5('fred-keep'), 'new'), (md5('fred-taken'), 'taken')) as kept (id, status)),
          'the new orders of another kind or device are deleted; the covered one and the taken one stay');
select is((select count(*)::integer from public.hub_orders where order_id = md5('owner-void')), 1,
          'the owner''s order on a device fred lost stays');
select is(public.hub_member_add('00000000-0000-4000-8000-00000000000a', '00000000-0000-4000-8000-0000000000f0',
                                'sql-fred@example.invalid', 'sql-fred', '{*}', '{echo,exec}'), 'updated',
          'the owner widens fred again');
select is((select count(*)::integer from public.hub_orders where asked_by = '00000000-0000-4000-8000-0000000000f0'), 2,
          'a wider rule deletes nothing');
select is((select array_agg(detail ->> 'orders_deleted' order by id) from public.hub_audit
           where action = 'member_add' and detail ->> 'user_id' = '00000000-0000-4000-8000-0000000000f0'),
          array['0', '2', '0'], 'each member_add audit row counts the orders it deleted');

-- ---- 13. at most 60 refusal rows per actor per minute, whoever writes them

insert into public.hub_audit (actor, action, detail)
select '00000000-0000-4000-8000-0000000000e0', 'refuse', jsonb_build_object('n', i) from generate_series(1, 61) as i;
select is((select count(*)::integer from public.hub_audit
           where actor = '00000000-0000-4000-8000-0000000000e0' and action = 'refuse'), 60,
          'of 61 refusal rows of eve in a minute, 60 are written');
set local role service_role;
select lives_ok($$insert into public.hub_audit (actor, action, detail)
                  values ('00000000-0000-4000-8000-0000000000e0', 'refuse', '{"n": 62}')$$,
                'the service role''s insert of the 62nd refusal row succeeds');
reset role;
select is((select count(*)::integer from public.hub_audit
           where actor = '00000000-0000-4000-8000-0000000000e0' and action = 'refuse'), 60,
          'and writes no row');
insert into public.hub_audit (actor, action) values
  ('00000000-0000-4000-8000-0000000000a1', 'refuse'), ('00000000-0000-4000-8000-0000000000e0', 'ring');
select is((select count(*)::integer from public.hub_audit
           where actor = '00000000-0000-4000-8000-0000000000a1' and action = 'refuse'), 1,
          'another actor''s refusals are counted apart');
select is((select count(*)::integer from public.hub_audit
           where actor = '00000000-0000-4000-8000-0000000000e0' and action = 'ring'), 1,
          'other actions of eve are not bounded');
update public.hub_audit set at = now() - interval '61 seconds'
where id = (select min(id) from public.hub_audit where actor = '00000000-0000-4000-8000-0000000000e0' and action = 'refuse');
insert into public.hub_audit (actor, action) values ('00000000-0000-4000-8000-0000000000e0', 'refuse');
select is((select count(*)::integer from public.hub_audit
           where actor = '00000000-0000-4000-8000-0000000000e0' and action = 'refuse'), 61,
          'a refusal row older than a minute is not counted');
select ok(not has_function_privilege('service_role', 'public.hub_audit_refusal_bound()', 'execute')
          and not has_function_privilege('authenticated', 'public.hub_audit_refusal_bound()', 'execute')
          and not has_function_privilege('anon', 'public.hub_audit_refusal_bound()', 'execute'),
          'the trigger function is executable by no API role');

-- ---- 14. at most 500 orders per caller in the last 24 hours, the owner too

insert into auth.users (id, email) values
  ('00000000-0000-4000-8000-0000000000a2', 'sql-gina@example.invalid'),
  ('00000000-0000-4000-8000-0000000000a3', 'sql-hank@example.invalid');
insert into public.hub_members (user_id, email, name, devices, kinds) values
  ('00000000-0000-4000-8000-0000000000a2', 'sql-gina@example.invalid', 'sql-gina', '{*}', '{echo}'),
  ('00000000-0000-4000-8000-0000000000a3', 'sql-hank@example.invalid', 'sql-hank', '{*}', '{echo}');

select is((select array_agg(indexdef order by indexname) from pg_catalog.pg_indexes
           where schemaname = 'public' and tablename = 'hub_orders' and indexdef like '%(asked_by%'),
          array['CREATE INDEX hub_orders_asked_by_created_at ON public.hub_orders USING btree (asked_by, created_at)'],
          'one index on hub_orders serves the reads by asked_by and the caller''s counts');

-- Orders an hour old and past their exp, never taken: in the caller's day, not in his minute, no answer to come.
create function pg_temp.past_orders(p_by text, p_sub text, p_count integer) returns void
language sql as $$
  insert into public.hub_orders (order_id, device, device_name, asked_by, sub, kind, signed, exp, created_at)
  select md5(p_by || '-' || i), '00000000-0000-4000-8000-0000000000d1', 'sql-jetson', p_by::uuid, p_sub, 'echo', 'blob',
         now() - interval '1 hour' + interval '300 seconds', now() - interval '1 hour'
  from generate_series(1, p_count) as i
$$;

select pg_temp.past_orders('00000000-0000-4000-8000-0000000000a2', 'sql-gina', 499);
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a2', 'sql-gina', md5('gina-500'), 'sql-jetson', 'echo'),
          'granted', 'gina''s 500th order of the last 24 hours is granted');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a2', 'sql-gina', md5('gina-501'), 'sql-jetson', 'echo'),
          'day_orders_full', 'her 501st is refused');
select is((select count(*)::integer from public.hub_orders where order_id = md5('gina-501')), 0,
          'an order refused for the day is not stored');
select is((select count(*)::integer from public.hub_audit where action = 'order' and detail ->> 'order_id' = md5('gina-501')),
          0, 'and has no order row in the audit');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a3', 'sql-hank', md5('hank-1'), 'sql-jetson', 'echo'),
          'granted', 'another caller''s orders of the day are counted apart');
update public.hub_orders set created_at = now() - interval '24 hours 1 second'
where order_id = md5('00000000-0000-4000-8000-0000000000a2-1');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a2', 'sql-gina', md5('gina-501'), 'sql-jetson', 'echo'),
          'granted', 'an order older than 24 hours is not counted');
insert into public.hub_orders (order_id, device, device_name, asked_by, sub, kind, signed, exp)
select md5('gina-now-' || i), '00000000-0000-4000-8000-0000000000d1', 'sql-jetson', '00000000-0000-4000-8000-0000000000a2',
       'sql-gina', 'echo', 'blob', now() + interval '300 seconds'
from generate_series(1, 58) as i;
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a2', 'sql-gina', md5('gina-both'), 'sql-jetson', 'echo'),
          'day_orders_full', 'with her minute and her day both full, the day is answered');

select pg_temp.past_orders('00000000-0000-4000-8000-00000000000a', 'owner',
                           499 - (select count(*)::integer from public.hub_orders
                                  where asked_by = '00000000-0000-4000-8000-00000000000a'
                                    and created_at > now() - interval '24 hours'));
select is(pg_temp.order_add('00000000-0000-4000-8000-00000000000a', null, md5('owner-500'), 'sql-jetson', 'echo'),
          'granted', 'the owner''s 500th order of the last 24 hours is granted');
select is(pg_temp.order_add('00000000-0000-4000-8000-00000000000a', null, md5('owner-501'), 'sql-jetson', 'echo'),
          'day_orders_full', 'the owner''s 501st is refused too');

-- ---- 15. at most 12 MiB (12582912 bytes) of signed orders with their answers per caller in the last 24 hours, the
-- owner too; an order whose answer is still due counts 256 KiB (262144 bytes) for it: new before its exp, or taken
-- less than 930 s ago. pg_temp.order_add signs 37 bytes ('blob-' and 32 hex), so a new order counts 37 + 262144.
-- hank's day holds hank-1, new and open.

insert into public.hub_orders (order_id, device, device_name, asked_by, sub, kind, signed, exp, created_at, status,
                               taken_at)
values (md5('hank-big'), '00000000-0000-4000-8000-0000000000d1', 'sql-jetson', '00000000-0000-4000-8000-0000000000a3',
        'sql-hank', 'echo', repeat('x', 12582912 - 3 * 262144 - 2 * 37 + 1), now(), now() - interval '5 minutes', 'taken',
        now() - interval '4 minutes');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a3', 'sql-hank', md5('hank-2'), 'sql-jetson', 'echo'),
          'day_bytes_full', 'one byte past 12 MiB is refused, each order whose answer is due (new, or taken 4 minutes '
                            || 'ago) and this one counting 256 KiB for it');
select is((select count(*)::integer from public.hub_orders where order_id = md5('hank-2')), 0,
          'an order refused for the day''s bytes is not stored');
update public.hub_orders set status = 'answered', answered_at = now() where order_id = md5('hank-big');
insert into public.hub_answers (order_id, signed) values (md5('hank-big'), repeat('y', 100));
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a3', 'sql-hank', md5('hank-2'), 'sql-jetson', 'echo'),
          'granted', 'an answer of 100 bytes replaces its order''s 256 KiB');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a3', 'sql-hank', md5('hank-3'), 'sql-jetson', 'echo'),
          'day_bytes_full', 'with hank-1 and hank-2 open, his next is refused');
update public.hub_orders set exp = now() - interval '1 second' where order_id = md5('hank-1');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a3', 'sql-hank', md5('hank-3'), 'sql-jetson', 'echo'),
          'granted', 'a new order past its exp, which no take will hand out, reserves nothing');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a1', 'sql-anna', md5('anna-day'), 'sql-jetson', 'echo'),
          'granted', 'another caller''s bytes of the day are counted apart');
update public.hub_orders set created_at = now() - interval '24 hours 1 second' where order_id = md5('hank-big');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a3', 'sql-hank', md5('hank-4'), 'sql-jetson', 'echo'),
          'granted', 'an order older than 24 hours is not counted, nor its answer');

-- A device that took 47 of ivy's orders and died: 47 × (4 + 262144) bytes, and her next order's 37 + 262144 would
-- pass 12 MiB by 225 bytes while their answers are due. Each was taken 71 s after it was made, before its exp.
insert into auth.users (id, email) values ('00000000-0000-4000-8000-0000000000a5', 'sql-ivy@example.invalid');
insert into public.hub_members (user_id, email, name, devices, kinds) values
  ('00000000-0000-4000-8000-0000000000a5', 'sql-ivy@example.invalid', 'sql-ivy', '{*}', '{echo}');
insert into public.hub_orders (order_id, device, device_name, asked_by, sub, kind, signed, exp, created_at, status,
                               taken_at)
select md5('ivy-taken-' || i), '00000000-0000-4000-8000-0000000000d1', 'sql-jetson',
       '00000000-0000-4000-8000-0000000000a5', 'sql-ivy', 'echo', 'blob', now() - interval '700 seconds',
       now() - interval '1000 seconds', 'taken', now() - interval '929 seconds'
from generate_series(1, 47) as i;
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a5', 'sql-ivy', md5('ivy-1'), 'sql-jetson', 'echo'),
          'day_bytes_full', '47 orders taken 929 s ago without an answer still reserve 256 KiB each');
select pg_temp.claims('00000000-0000-4000-8000-0000000000d1');
set local role authenticated;
select lives_ok(format($$select public.node_answer(%L, repeat('a', 262144))$$, md5('ivy-taken-1')),
                'node_answer takes a full answer 929 s after the take');
reset role;
update public.hub_orders set taken_at = now() - interval '930 seconds'
where asked_by = '00000000-0000-4000-8000-0000000000a5' and status = 'taken';
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a5', 'sql-ivy', md5('ivy-1'), 'sql-jetson', 'echo'),
          'granted', '930 s after their take they reserve nothing: a device that died does not block the login');
update public.hub_orders set taken_at = now() - interval '931 seconds'
where asked_by = '00000000-0000-4000-8000-0000000000a5' and status = 'taken';
set local role authenticated;
select lives_ok(format($$select public.node_answer(%L, repeat('a', 1024))$$, md5('ivy-taken-2')),
                '931 s after the take node_answer takes an answer of 1024 bytes');
select throws_ok(format($$select public.node_answer(%L, repeat('a', 1025))$$, md5('ivy-taken-3')), 'P0001',
                 'the answer came after its due time and is over 1024 bytes', 'and refuses one of 1025');
reset role;
select ok((select status = 'taken' and answered_at is null from public.hub_orders where order_id = md5('ivy-taken-3'))
          and not exists (select from public.hub_answers where order_id = md5('ivy-taken-3')),
          'the order of a refused late answer stays taken, without an answer');

update public.hub_orders set created_at = now() - interval '25 hours'
where asked_by = '00000000-0000-4000-8000-00000000000a';
select is(public.hub_order_add('00000000-0000-4000-8000-00000000000a', null, md5('owner-big'), 'sql-jetson',
                               rpad('jetson', 43, 'k'), 'owner', 'echo', repeat('x', 12582912 - 262144),
                               extract(epoch from now())::double precision + 300),
          'granted', 'the owner''s order that with its 256 KiB for the answer comes to 12 MiB is granted');
select is(pg_temp.order_add('00000000-0000-4000-8000-00000000000a', null, md5('owner-next'), 'sql-jetson', 'echo'),
          'day_bytes_full', 'the owner''s next is refused');

-- ---- 16. at most 250 refusal rows per actor in the last 24 hours, the owner too

insert into public.hub_audit (actor, action, at)
select '00000000-0000-4000-8000-0000000000a4', 'refuse', now() - interval '1 hour' from generate_series(1, 249);
select is((select count(*)::integer from public.hub_audit
           where actor = '00000000-0000-4000-8000-0000000000a4' and action = 'refuse'), 249,
          '249 refusal rows of the last 24 hours, none in the last minute, are written');
insert into public.hub_audit (actor, action) values ('00000000-0000-4000-8000-0000000000a4', 'refuse');
select is((select count(*)::integer from public.hub_audit
           where actor = '00000000-0000-4000-8000-0000000000a4' and action = 'refuse'), 250,
          'the 250th is written');
insert into public.hub_audit (actor, action) values ('00000000-0000-4000-8000-0000000000a4', 'refuse');
select is((select count(*)::integer from public.hub_audit
           where actor = '00000000-0000-4000-8000-0000000000a4' and action = 'refuse'), 250,
          'the 251st is not');
set local role service_role;
select lives_ok($$insert into public.hub_audit (actor, action) values ('00000000-0000-4000-8000-0000000000a4', 'refuse')$$,
                'the service role''s insert of a refusal row past the day succeeds');
reset role;
select is((select count(*)::integer from public.hub_audit
           where actor = '00000000-0000-4000-8000-0000000000a4' and action = 'refuse'), 250,
          'and writes no row');
insert into public.hub_audit (actor, action) values ('00000000-0000-4000-8000-0000000000a3', 'refuse');
select is((select count(*)::integer from public.hub_audit
           where actor = '00000000-0000-4000-8000-0000000000a3' and action = 'refuse'), 1,
          'another actor''s refusals of the day are counted apart');
update public.hub_audit set at = now() - interval '24 hours 1 second'
where id = (select min(id) from public.hub_audit where actor = '00000000-0000-4000-8000-0000000000a4' and action = 'refuse');
insert into public.hub_audit (actor, action) values ('00000000-0000-4000-8000-0000000000a4', 'refuse');
select is((select count(*)::integer from public.hub_audit
           where actor = '00000000-0000-4000-8000-0000000000a4' and action = 'refuse'), 251,
          'a refusal row older than 24 hours is not counted');

insert into public.hub_audit (actor, action, at)
select '00000000-0000-4000-8000-00000000000a', 'refuse', now() - interval '1 hour' from generate_series(1, 250);
select is((select count(*)::integer from public.hub_audit
           where actor = '00000000-0000-4000-8000-00000000000a' and action = 'refuse'), 250,
          'the owner''s 250 refusal rows of the last 24 hours are written');
insert into public.hub_audit (actor, action) values ('00000000-0000-4000-8000-00000000000a', 'refuse');
select is((select count(*)::integer from public.hub_audit
           where actor = '00000000-0000-4000-8000-00000000000a' and action = 'refuse'), 250,
          'the owner''s 251st is not');

-- ---- 17. a login with a verified factor reads his orders and answers only from a session that used it (aal2)

insert into auth.users (id, email) values ('00000000-0000-4000-8000-0000000000a6', 'sql-fay@example.invalid');
insert into public.hub_members (user_id, email, name, devices, kinds) values
  ('00000000-0000-4000-8000-0000000000a6', 'sql-fay@example.invalid', 'sql-fay', '{sql-jetson}', '{echo}');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a6', 'sql-fay', md5('fay-1'), 'sql-jetson', 'echo'),
          'granted', 'fay orders echo on sql-jetson');
insert into public.hub_answers (order_id, signed) values (md5('fay-1'), 'answer-fay');

select pg_temp.claims('00000000-0000-4000-8000-0000000000a6', 'aal1');
set local role authenticated;
select is((select array_agg(order_id) from public.hub_orders), array[md5('fay-1')],
          'fay without a factor reads her order from an aal1 session, and no other');
select is((select array_agg(signed) from public.hub_answers), array['answer-fay'], 'and its answer');
reset role;

insert into auth.mfa_factors (id, user_id, friendly_name, factor_type, status, created_at, updated_at)
values ('00000000-0000-4000-8000-00000000fa01', '00000000-0000-4000-8000-0000000000a6', 'sql-unverified', 'totp',
        'unverified', now(), now());
set local role authenticated;
select is((select array_agg(order_id) from public.hub_orders), array[md5('fay-1')],
          'an unverified factor changes nothing: fay reads her order from an aal1 session');
reset role;

insert into auth.mfa_factors (id, user_id, friendly_name, factor_type, status, created_at, updated_at)
values ('00000000-0000-4000-8000-00000000fa02', '00000000-0000-4000-8000-0000000000a6', 'sql-verified', 'totp',
        'verified', now(), now());
set local role authenticated;
select is((select count(*)::integer from public.hub_orders), 0,
          'with a verified factor fay reads none of her orders from an aal1 session');
select is((select count(*)::integer from public.hub_answers), 0, 'nor their answers');
reset role;

select pg_temp.claims('00000000-0000-4000-8000-0000000000a6', null);
set local role authenticated;
select is((select count(*)::integer from public.hub_orders), 0, 'nor from a session without the claim aal');
reset role;

select pg_temp.claims('00000000-0000-4000-8000-0000000000a6', 'aal2');
set local role authenticated;
select is((select array_agg(order_id) from public.hub_orders), array[md5('fay-1')],
          'fay reads her order from an aal2 session, and no other');
select is((select array_agg(signed) from public.hub_answers), array['answer-fay'], 'and its answer');
reset role;

select pg_temp.claims('00000000-0000-4000-8000-0000000000d1', 'aal1');
set local role authenticated;
select ok(exists (select from public.hub_orders where order_id = md5('fay-1'))
          and exists (select from public.hub_answers where order_id = md5('fay-1')),
          'sql-jetson, a login without a factor, reads fay''s order on it and its answer from an aal1 session');
reset role;

select ok(has_function_privilege('authenticated', 'public.session_meets_second_factor()', 'execute')
          and not has_function_privilege('anon', 'public.session_meets_second_factor()', 'execute'),
          'the policies'' rule is executable by authenticated, not by anon');

-- ---- 18. the boundaries of an order's time: exp = now is past; an answer 930 s after the take is late

insert into auth.users (id, email) values
  ('00000000-0000-4000-8000-0000000000d5', 'device-sql-edge-00000005@devices.invalid'),
  ('00000000-0000-4000-8000-0000000000d6', 'device-sql-gone-00000006@devices.invalid'),
  ('00000000-0000-4000-8000-0000000000a7', 'sql-jo@example.invalid');
insert into public.hub_devices (name, user_id, node_key, kinds, added_by) values
  ('sql-edge', '00000000-0000-4000-8000-0000000000d5', rpad('edge', 43, 'k'), '{echo}',
   '00000000-0000-4000-8000-00000000000a');
insert into public.hub_members (user_id, email, name, devices, kinds) values
  ('00000000-0000-4000-8000-0000000000a7', 'sql-jo@example.invalid', 'sql-jo', '{*}', '{echo}');

select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a7', 'sql-jo', md5('jo-take'), 'sql-edge', 'echo'),
          'granted', 'jo orders echo on sql-edge');
-- node_take reads its clock once and writes it to last_seen before it expires orders, so this trigger can set the exp
-- of sql-edge's new orders to exactly that clock.
create function pg_temp.exp_at_take() returns trigger language plpgsql as $$
begin
  update public.hub_orders set exp = new.last_seen where device = new.user_id and status = 'new';
  return new;
end
$$;
create trigger exp_at_take before update on public.hub_devices
for each row when (new.name = 'sql-edge') execute function pg_temp.exp_at_take();
select pg_temp.claims('00000000-0000-4000-8000-0000000000d5');
set local role authenticated;
select is(public.node_take('v-test') -> 'orders', '[]'::jsonb, 'node_take takes no order whose exp is its clock');
reset role;
drop trigger exp_at_take on public.hub_devices;
select is((select status from public.hub_orders where order_id = md5('jo-take')), 'expired',
          'it expires the order: exp = now is past');

-- order_ring reads clock_timestamp() on entry, before anything a test sees, so exp = now() (the transaction's start,
-- which that clock never precedes) is the nearest a test comes to its boundary.
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a7', 'sql-jo', md5('jo-ring'), 'sql-edge', 'echo'),
          'granted', 'jo orders again');
update public.hub_orders set exp = now() where order_id = md5('jo-ring');
select pg_temp.claims('00000000-0000-4000-8000-0000000000a7');
set local role authenticated;
select is(public.order_ring(md5('jo-ring')), 'new', 'order_ring answers new for a new order whose exp has passed');
select is(public.order_ring(md5('jo-take')), 'expired', 'and expired for the order a take expired');
reset role;
select ok((select bool_and(rung_at is null) from public.hub_orders
           where order_id in (md5('jo-ring'), md5('jo-take'))),
          'it rings neither');

-- jo's day: jo-take (expired) and jo-ring (new) of 37 bytes each, and an answered order of 12320656 bytes with an
-- answer of 1 byte. Her next order's 37 + 262144 bytes bring it to exactly 12 MiB, unless jo-ring reserves 256 KiB.
insert into public.hub_orders (order_id, device, device_name, asked_by, sub, kind, signed, exp, status) values
  (md5('jo-big'), '00000000-0000-4000-8000-0000000000d5', 'sql-edge', '00000000-0000-4000-8000-0000000000a7', 'sql-jo',
   'echo', repeat('x', 12582912 - 262144 - 3 * 37 - 1), now() + interval '300 seconds', 'answered');
insert into public.hub_answers (order_id, signed) values (md5('jo-big'), 'y');
update public.hub_orders set exp = now() + interval '1 microsecond' where order_id = md5('jo-ring');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a7', 'sql-jo', md5('jo-next'), 'sql-edge', 'echo'),
          'day_bytes_full', 'a new order whose exp is a microsecond ahead reserves 256 KiB in hub_order_add');
update public.hub_orders set exp = now() where order_id = md5('jo-ring');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a7', 'sql-jo', md5('jo-next'), 'sql-edge', 'echo'),
          'granted', 'at exp = now it reserves nothing');

insert into public.hub_orders (order_id, device, device_name, asked_by, sub, kind, signed, exp, created_at, status,
                               taken_at)
values (md5('jo-late'), '00000000-0000-4000-8000-0000000000d5', 'sql-edge', '00000000-0000-4000-8000-0000000000a7',
        'sql-jo', 'echo', 'blob', now() - interval '700 seconds', now() - interval '1000 seconds', 'taken',
        now() - interval '930 seconds');
select pg_temp.claims('00000000-0000-4000-8000-0000000000d5');
set local role authenticated;
select throws_ok(format($$select public.node_answer(%L, null)$$, md5('jo-late')), 'P0001',
                 'the answer is empty or over 256 KiB', 'node_answer refuses a null answer');
select throws_ok(format($$select public.node_answer(%L, repeat('a', 1025))$$, md5('jo-late')), 'P0001',
                 'the answer came after its due time and is over 1024 bytes',
                 'exactly 930 s after the take an answer of 1025 bytes is late');
reset role;

select is(public.hub_invite_add('00000000-0000-4000-8000-00000000000a', repeat('4', 64), 'sql-gone', '{echo}',
                                extract(epoch from now())::double precision + 3600),
          'added', 'an invite for sql-gone');
select is(public.hub_join(repeat('4', 64), '00000000-0000-4000-8000-0000000000d6', rpad('gone', 43, 'k')), 'joined',
          'sql-gone joins');
delete from auth.users where id = '00000000-0000-4000-8000-0000000000d6';
select is(public.hub_invite_add('00000000-0000-4000-8000-00000000000a', repeat('5', 64), 'sql-gone', '{echo}',
                                extract(epoch from now())::double precision + 3600),
          'added', 'the name of a removed device gets a new invite');
select is((select array_agg(token_sha256 order by token_sha256) from public.hub_invites where name = 'sql-gone'),
          array[repeat('4', 64), repeat('5', 64)], 'a new invite deletes no used invite of its name');

-- ---- 19. the rules the order's functions share

select ok(public.hub_rule_covers('{sql-a}', '{echo}', 'sql-a', 'echo'),
          'a rule that names the device and the kind covers the order');
select ok(public.hub_rule_covers('{*}', '{echo}', 'sql-a', 'echo'), 'devices {*} name every device');
select ok(not public.hub_rule_covers('{sql-b}', '{echo}', 'sql-a', 'echo'),
          'a rule that names another device does not');
select ok(not public.hub_rule_covers('{sql-a}', '{info}', 'sql-a', 'echo'), 'nor one that names another kind');
select ok(not public.hub_rule_covers('{*}', '{info}', 'sql-a', 'echo'), 'devices {*} name no kind');

select is(public.hub_answer_max_bytes(), 262144, 'the largest answer is 256 KiB');
select throws_ok(format($$insert into public.hub_answers (order_id, signed)
                          values (%L, repeat('a', public.hub_answer_max_bytes() + 1))$$, md5('jo-late')), '23514', null,
                 'the check on hub_answers refuses one byte more');
select lives_ok(format($$insert into public.hub_answers (order_id, signed)
                         values (%L, repeat('a', public.hub_answer_max_bytes()))$$, md5('jo-late')),
                'and takes that size');

select is(public.hub_order_state('new', now(), null, now()), 'expired', 'a new order is expired at its exp');
select is(public.hub_order_state('new', now() + interval '1 microsecond', null, now()), 'new',
          'and new a microsecond before');
select is(public.hub_order_state('taken', now(), now() - interval '930 seconds', now()), 'overdue',
          'a taken order is overdue 930 s after its take');
select is(public.hub_order_state('taken', now(), now() - interval '930 seconds' + interval '1 microsecond', now()),
          'taken', 'and taken a microsecond before');
select is(public.hub_order_state('taken', now(), null, now()), 'taken',
          'a taken order without taken_at, which node_take never writes, is not overdue');
select is(array[public.hub_order_state('answered', now() - interval '1 hour', now() - interval '1 hour', now()),
                public.hub_order_state('expired', now() - interval '1 hour', null, now())],
          array['answered', 'expired'], 'an answered or expired order keeps its status');

select is(
  (select array_agg(p.proname::text order by p.proname) from pg_catalog.pg_proc as p
   join pg_catalog.pg_namespace as n on n.oid = p.pronamespace
   where n.nspname = 'public'
     and p.proname in ('hub_answer_due', 'hub_answer_max_bytes', 'hub_order_state', 'hub_rule_covers', 'hub_order_add',
                       'hub_member_add', 'hub_invite_add')
     and has_function_privilege('service_role', p.oid, 'execute')
     and not has_function_privilege('anon', p.oid, 'execute')
     and not has_function_privilege('authenticated', p.oid, 'execute')),
  array['hub_answer_due', 'hub_answer_max_bytes', 'hub_invite_add', 'hub_member_add', 'hub_order_add',
        'hub_order_state', 'hub_rule_covers'],
  'the rules and the function hub''s writers of orders are executable by the service role only');

-- The function hub calls hub_order_add, hub_member_add and hub_invite_add as the service role, so they run the rules
-- with its rights; every other test here calls them as postgres.
insert into auth.users (id, email) values ('00000000-0000-4000-8000-0000000000a8', 'sql-kim@example.invalid');
insert into public.hub_members (user_id, email, name, devices, kinds) values
  ('00000000-0000-4000-8000-0000000000a8', 'sql-kim@example.invalid', 'sql-kim', '{sql-edge}', '{echo}');
set local role service_role;
select is(public.hub_order_add('00000000-0000-4000-8000-0000000000a8', 'sql-kim', md5('kim-1'), 'sql-edge',
                               rpad('edge', 43, 'k'), 'sql-kim', 'echo', 'blob-' || md5('kim-1'),
                               extract(epoch from now())::double precision + 300),
          'granted', 'the service role orders through hub_order_add');
select is(public.hub_member_add('00000000-0000-4000-8000-00000000000a', '00000000-0000-4000-8000-0000000000a8',
                                'sql-kim@example.invalid', 'sql-kim', '{sql-edge}', '{echo}'),
          'updated', 'and gives a member with a new order his rule through hub_member_add');
select is(public.hub_invite_add('00000000-0000-4000-8000-00000000000a', repeat('6', 64), 'sql-kim-pi', '{echo}',
                                extract(epoch from now())::double precision + 3600),
          'added', 'and adds an invite through hub_invite_add');
reset role;

-- ---- 20. each order function decides by the rules: a rule replaced by one that says otherwise changes what every
-- function that calls it does. Each rule is put back from the definition kept here.

create temp table rules_kept as
select p.oid as rule, p.proname::text as name, pg_get_functiondef(p.oid) as definition
from pg_catalog.pg_proc as p join pg_catalog.pg_namespace as n on n.oid = p.pronamespace
where n.nspname = 'public'
  and p.proname in ('hub_rule_covers', 'hub_answer_max_bytes', 'hub_order_state', 'hub_invites_void');
create function pg_temp.put_back(p_name text) returns void language plpgsql as $$
begin
  execute (select definition from rules_kept where name = p_name);
end
$$;

create or replace function public.hub_rule_covers(p_devices text[], p_kinds text[], p_device text, p_kind text)
returns boolean language sql immutable set search_path = '' as $$ select false $$;
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a8', 'sql-kim', md5('kim-2'), 'sql-edge', 'echo'),
          'changed', 'with a rule that covers nothing, hub_order_add refuses an order inside kim''s rule');
select is(public.hub_member_add('00000000-0000-4000-8000-00000000000a', '00000000-0000-4000-8000-0000000000a8',
                                'sql-kim@example.invalid', 'sql-kim', '{sql-edge}', '{echo}'),
          'updated', 'hub_member_add gives kim the same rule');
select is((select count(*)::integer from public.hub_orders where order_id = md5('kim-1')), 0,
          'and deletes his new order, which the rule no longer covers');
select pg_temp.put_back('hub_rule_covers');

-- kim's day: an answered order of 12058624 bytes with an answer of 1 byte, and an order of 4 bytes taken now. With
-- 256 KiB reserved for its answer and for his next order's, the next one's 37 bytes pass 12 MiB.
insert into public.hub_orders (order_id, device, device_name, asked_by, sub, kind, signed, exp, status, taken_at) values
  (md5('kim-big'), '00000000-0000-4000-8000-0000000000d5', 'sql-edge', '00000000-0000-4000-8000-0000000000a8',
   'sql-kim', 'echo', repeat('x', 12582912 - 2 * 262144), now() + interval '300 seconds', 'answered', now()),
  (md5('kim-taken'), '00000000-0000-4000-8000-0000000000d5', 'sql-edge', '00000000-0000-4000-8000-0000000000a8',
   'sql-kim', 'echo', 'blob', now() + interval '300 seconds', 'taken', now());
insert into public.hub_answers (order_id, signed) values (md5('kim-big'), 'y');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a8', 'sql-kim', md5('kim-3'), 'sql-edge', 'echo'),
          'day_bytes_full', 'kim''s next order is refused for the day''s bytes');
create or replace function public.hub_answer_max_bytes() returns integer
language sql immutable set search_path = '' as $$ select 10 $$;
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a8', 'sql-kim', md5('kim-3'), 'sql-edge', 'echo'),
          'granted', 'with answers of at most 10 bytes, hub_order_add reserves 10 for each and grants it');
select pg_temp.claims('00000000-0000-4000-8000-0000000000d5');
set local role authenticated;
select throws_ok(format($$select public.node_answer(%L, repeat('a', 11))$$, md5('kim-taken')), 'P0001',
                 'the answer is empty or over 256 KiB', 'and node_answer refuses an answer of 11 bytes');
reset role;
select pg_temp.put_back('hub_answer_max_bytes');

-- jo-ring, new and past its exp since 18, becomes sql-edge's oldest order.
update public.hub_orders set created_at = now() - interval '1 second' where order_id = md5('jo-ring');
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a8', 'sql-kim', md5('kim-4'), 'sql-edge', 'echo'),
          'day_bytes_full', 'with kim-3 new and kim-taken taken now, kim''s next order is refused again');
create or replace function public.hub_order_state(p_status text, p_exp timestamptz, p_taken_at timestamptz,
                                                  p_at timestamptz) returns text
language sql immutable set search_path = '' as $$ select 'overdue' $$;
select is(pg_temp.order_add('00000000-0000-4000-8000-0000000000a8', 'sql-kim', md5('kim-4'), 'sql-edge', 'echo'),
          'granted', 'with every order overdue, hub_order_add reserves for none and grants it');
select pg_temp.claims('00000000-0000-4000-8000-0000000000d5');
set local role authenticated;
select is(public.node_take('v-test') -> 'orders' -> 0 ->> 'order_id', md5('jo-ring'),
          'node_take expires nothing and takes the new order past its exp');
select throws_ok(format($$select public.node_answer(%L, repeat('a', 1025))$$, md5('kim-taken')), 'P0001',
                 'the answer came after its due time and is over 1024 bytes',
                 'node_answer calls an answer to an order taken now late');
reset role;
select pg_temp.claims('00000000-0000-4000-8000-0000000000a8');
set local role authenticated;
select is(public.order_ring(md5('kim-3')), 'new', 'order_ring answers the status of kim''s new order');
reset role;
select ok((select rung_at is null from public.hub_orders where order_id = md5('kim-3')), 'and does not ring it');
select pg_temp.put_back('hub_order_state');

create or replace function public.hub_invites_void(p_name text) returns integer
language sql set search_path = '' as $$ select 0 $$;
select is(public.hub_invite_add('00000000-0000-4000-8000-00000000000a', repeat('7', 64), 'sql-gone', '{echo}',
                                extract(epoch from now())::double precision + 3600),
          'added', 'with hub_invites_void voiding nothing, hub_invite_add adds an invite for sql-gone');
select is((select array_agg(token_sha256 order by token_sha256) from public.hub_invites
           where name = 'sql-gone' and used_at is null),
          array[repeat('5', 64), repeat('7', 64)], 'and keeps the earlier unused one');
select pg_temp.put_back('hub_invites_void');

select is((select count(*)::integer from rules_kept where definition = pg_get_functiondef(rule)), 4,
          'every rule is put back as it was');

-- ---- 21. who may call hub_order_add and hub_member_add, the service role calling them as the function hub does, and
-- the deletes that cascade from auth.users and run the retention job

insert into auth.users (id, email) values
  ('00000000-0000-4000-8000-0000000000a9', 'sql-lea@example.invalid'),
  ('00000000-0000-4000-8000-0000000000aa', 'sql-max@example.invalid'),
  ('00000000-0000-4000-8000-0000000000ab', 'sql-oscar@example.invalid'),
  ('00000000-0000-4000-8000-0000000000ac', 'sql-ned@example.invalid'),
  ('00000000-0000-4000-8000-0000000000d7', 'device-sql-rights-00000007@devices.invalid');
insert into public.hub_devices (name, user_id, node_key, kinds, added_by) values
  ('sql-rights', '00000000-0000-4000-8000-0000000000d7', rpad('rights', 43, 'k'), '{echo,exec}',
   '00000000-0000-4000-8000-00000000000a');
insert into public.hub_members (user_id, email, name, devices, kinds) values
  ('00000000-0000-4000-8000-0000000000a9', 'sql-lea@example.invalid', 'sql-lea', '{sql-rights}', '{echo,exec}'),
  ('00000000-0000-4000-8000-0000000000aa', 'sql-max@example.invalid', 'sql-max', '{*}', '{echo}');

-- A function whose ACL is null has the default one, which lets PUBLIC execute it.
select is(
  (select array_agg(p.proname::text order by p.proname) from pg_catalog.pg_proc as p
   where p.oid in ('public.hub_order_add(uuid, text, text, text, text, text, text, text, double precision)'::regprocedure,
                   'public.hub_member_add(uuid, uuid, text, text, text[], text[])'::regprocedure)
     and not exists (select 1 from aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) as a
                     where a.grantee = 0 and a.privilege_type = 'EXECUTE')),
  array['hub_member_add', 'hub_order_add'], 'PUBLIC may execute neither hub_order_add nor hub_member_add');
select is(
  (select array_agg(p.proname || ' ' || r.rolname order by p.proname, r.rolname)
   from pg_catalog.pg_proc as p, pg_catalog.pg_roles as r
   where p.oid in ('public.hub_order_add(uuid, text, text, text, text, text, text, text, double precision)'::regprocedure,
                   'public.hub_member_add(uuid, uuid, text, text, text[], text[])'::regprocedure)
     and r.rolname in ('anon', 'authenticated', 'service_role')
     and has_function_privilege(r.oid, p.oid, 'execute')),
  array['hub_member_add service_role', 'hub_order_add service_role'],
  'of anon, authenticated and the service role, only the service role may execute them');

select pg_temp.claims('00000000-0000-4000-8000-0000000000a9');
set local role authenticated;
select throws_ok($$select public.hub_member_add('00000000-0000-4000-8000-0000000000a9',
                   '00000000-0000-4000-8000-0000000000a9', 'sql-lea@example.invalid', 'sql-lea', '{*}', '{exec}')$$,
                 '42501', null, 'a member cannot give himself a rule through hub_member_add');
select throws_ok($$select public.hub_order_add('00000000-0000-4000-8000-0000000000aa', 'sql-max', md5('lea-as-max'),
                   'sql-rights', rpad('rights', 43, 'k'), 'sql-max', 'echo', 'blob',
                   extract(epoch from now())::double precision + 300)$$,
                 '42501', null, 'nor store an order of another member through hub_order_add');
reset role;
set local role anon;
select throws_ok($$select public.hub_member_add('00000000-0000-4000-8000-0000000000a9',
                   '00000000-0000-4000-8000-0000000000a9', 'sql-lea@example.invalid', 'sql-lea', '{*}', '{exec}')$$,
                 '42501', null, 'anon cannot call hub_member_add');
select throws_ok($$select public.hub_order_add('00000000-0000-4000-8000-0000000000aa', 'sql-max', md5('anon-as-max'),
                   'sql-rights', rpad('rights', 43, 'k'), 'sql-max', 'echo', 'blob',
                   extract(epoch from now())::double precision + 300)$$,
                 '42501', null, 'nor hub_order_add');
reset role;

-- The function hub calls PostgREST with the secret key alone: its claims name the role service_role and no user.
select set_config('request.jwt.claims', '{"role": "service_role"}', true);
set local role service_role;
select is(public.hub_order_add('00000000-0000-4000-8000-0000000000a9', 'sql-lea', md5('lea-new'), 'sql-rights',
                               rpad('rights', 43, 'k'), 'sql-lea/claude', 'exec', 'blob-' || md5('lea-new'),
                               extract(epoch from now())::double precision + 300),
          'granted', 'the service role with the function''s claims stores lea''s order through hub_order_add');
select is(public.hub_order_add('00000000-0000-4000-8000-0000000000a9', 'sql-lea', md5('lea-taken'), 'sql-rights',
                               rpad('rights', 43, 'k'), 'sql-lea/claude', 'exec', 'blob-' || md5('lea-taken'),
                               extract(epoch from now())::double precision + 300),
          'granted', 'and another of hers');
select is(public.hub_order_add('00000000-0000-4000-8000-0000000000ab', null, md5('oscar-1'), 'sql-rights',
                               rpad('rights', 43, 'k'), 'owner', 'echo', 'blob-' || md5('oscar-1'),
                               extract(epoch from now())::double precision + 300),
          'granted', 'and an owner''s');
select is(public.hub_order_add('00000000-0000-4000-8000-0000000000aa', 'sql-max', md5('max-exec'), 'sql-rights',
                               rpad('rights', 43, 'k'), 'sql-max', 'exec', 'blob-' || md5('max-exec'),
                               extract(epoch from now())::double precision + 300),
          'changed', 'and answers changed to an order outside max''s rule');
reset role;
select is((select array_agg(sub || ' ' || status order by sub) from public.hub_orders where device_name = 'sql-rights'),
          array['owner new', 'sql-lea/claude new', 'sql-lea/claude new'],
          'the three orders granted are stored new, the one changed is not');

update public.hub_orders set status = 'taken', taken_at = now() where order_id = md5('lea-taken');
select set_config('request.jwt.claims', '{"role": "service_role"}', true);
set local role service_role;
select is(public.hub_member_add('00000000-0000-4000-8000-00000000000a', '00000000-0000-4000-8000-0000000000a9',
                                'sql-lea@example.invalid', 'sql-lea', '{sql-rights}', '{echo}'),
          'updated', 'the service role narrows lea''s rule to echo through hub_member_add');
select is(public.hub_member_add('00000000-0000-4000-8000-00000000000a', '00000000-0000-4000-8000-0000000000ac',
                                'sql-ned@example.invalid', 'sql-ned', '{sql-rights}', '{echo}'),
          'added', 'and adds ned');
reset role;
select is((select array_agg(order_id) from public.hub_orders where asked_by = '00000000-0000-4000-8000-0000000000a9'),
          array[md5('lea-taken')], 'the narrowed rule deletes lea''s new exec order and keeps her taken one');
select is((select array_agg(detail ->> 'orders_deleted') from public.hub_audit
           where action = 'member_add' and detail ->> 'user_id' = '00000000-0000-4000-8000-0000000000a9'),
          array['1'], 'and its audit row counts the order deleted');
select is((select array_agg(name || ' ' || kinds::text order by name) from public.hub_members
           where user_id in ('00000000-0000-4000-8000-0000000000a9', '00000000-0000-4000-8000-0000000000ac')),
          array['sql-lea {echo}', 'sql-ned {echo}'], 'lea has her new rule and ned his');

-- Auth deletes a user (the admin API the function calls) as supabase_auth_admin, the owner of auth.users.
select ok(not has_table_privilege('supabase_auth_admin', 'public.hub_orders', 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE')
          and not has_table_privilege('supabase_auth_admin', 'public.hub_answers',
                                      'SELECT, INSERT, UPDATE, DELETE, TRUNCATE'),
          'Auth''s role has no right on hub_orders or hub_answers');

update public.hub_orders set status = 'answered', answered_at = now()
where order_id in (md5('lea-taken'), md5('oscar-1'));
insert into public.hub_orders (order_id, device, device_name, asked_by, sub, kind, signed, exp, status, answered_at) values
  (md5('max-jetson'), '00000000-0000-4000-8000-0000000000d1', 'sql-jetson', '00000000-0000-4000-8000-0000000000aa',
   'sql-max', 'echo', 'blob', now() + interval '300 seconds', 'answered', now());
insert into public.hub_answers (order_id, signed) values
  (md5('lea-taken'), 'answer-lea'), (md5('oscar-1'), 'answer-oscar'), (md5('max-jetson'), 'answer-max');

delete from auth.users where id = '00000000-0000-4000-8000-0000000000a9';
select is((select count(*)::integer from public.hub_orders where asked_by = '00000000-0000-4000-8000-0000000000a9'), 0,
          'deleting a member''s Auth user deletes the orders he asked');
select is((select count(*)::integer from public.hub_answers where order_id = md5('lea-taken')), 0, 'and their answers');
select is((select count(*)::integer from public.hub_members where user_id = '00000000-0000-4000-8000-0000000000a9'), 0,
          'and his member row');
select is((select count(*)::integer from public.hub_orders where order_id = md5('oscar-1')), 1,
          'another caller''s order to the same device stays');

delete from auth.users where id = '00000000-0000-4000-8000-0000000000d7';
select is((select count(*)::integer from public.hub_orders where device = '00000000-0000-4000-8000-0000000000d7'), 0,
          'deleting a device''s Auth user deletes the orders to it');
select is((select count(*)::integer from public.hub_answers where order_id = md5('oscar-1')), 0, 'and their answers');
select is((select count(*)::integer from public.hub_devices where name = 'sql-rights'), 0, 'and its device row');
select is((select count(*)::integer from public.hub_answers where order_id = md5('max-jetson')), 1,
          'the answer of an order to another device stays');

-- Postgres runs a referential action as the owner of the referencing table, whoever deleted the referenced row: a role
-- with no right on hub_answers deletes an answered order, and a trigger sees the delete of its answer run as the owner.
create role hub_test_deleter nologin;
grant hub_test_deleter to postgres;
grant usage on schema extensions to hub_test_deleter;
grant select, delete on table public.hub_orders to hub_test_deleter;
create policy hub_test_deleter_all on public.hub_orders for all to hub_test_deleter using (true);
create temp table cascade_seen (relname text, by_role text);
grant insert on table cascade_seen to hub_test_deleter;
create function public.hub_test_cascade_seen() returns trigger language plpgsql as $$
begin
  insert into pg_temp.cascade_seen values (tg_table_name, current_user);
  return old;
end
$$;
create trigger hub_test_cascade_seen before delete on public.hub_answers
  for each row execute function public.hub_test_cascade_seen();
select ok(not has_table_privilege('hub_test_deleter', 'public.hub_answers', 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE'),
          'hub_test_deleter has no right on hub_answers');
set local role hub_test_deleter;
select lives_ok(format('delete from public.hub_orders where order_id = %L', md5('max-jetson')),
                'hub_test_deleter deletes max''s answered order');
reset role;
select is((select array_agg(relname || ' ' || by_role) from pg_temp.cascade_seen),
          array['hub_answers ' || (select pg_get_userbyid(relowner) from pg_catalog.pg_class
                                   where oid = 'public.hub_answers'::regclass)],
          'the cascade deletes its answer as the owner of hub_answers');
select is((select count(*)::integer from public.hub_answers where order_id = md5('max-jetson')), 0,
          'and the answer is gone');
drop trigger hub_test_cascade_seen on public.hub_answers;

select is((select username::text from cron.job where jobname = 'hub-orders-retention'),
          (select pg_get_userbyid(relowner)::text from pg_catalog.pg_class where oid = 'public.hub_orders'::regclass),
          'pg_cron runs hub_retention as the owner of hub_orders');

-- ---- 22. only SQL functions write hub_orders and hub_answers: hub_order_add and hub_member_add run as their owner,
-- and the service role may only read the two tables

select is(
  (select array_agg(p.proname::text order by p.proname) from pg_catalog.pg_proc as p
   where p.oid in ('public.hub_order_add(uuid, text, text, text, text, text, text, text, double precision)'::regprocedure,
                   'public.hub_member_add(uuid, uuid, text, text, text[], text[])'::regprocedure)
     and p.prosecdef and p.proconfig = array['search_path=""']),
  array['hub_member_add', 'hub_order_add'], 'hub_order_add and hub_member_add are security definer, search_path empty');
select is(
  (select array_agg(t || ' ' || p order by t, p)
   from unnest(array['hub_orders', 'hub_answers']) as t, unnest(array['INSERT', 'UPDATE', 'DELETE', 'TRUNCATE']) as p
   where has_table_privilege('service_role', 'public.' || t, p)),
  null::text[], 'the service role may neither insert, update, delete nor truncate hub_orders or hub_answers');
select is(
  (select array_agg(c.relname || ' ' || a.privilege_type order by c.relname, a.privilege_type)
   from pg_catalog.pg_class as c, aclexplode(c.relacl) as a
   where c.oid in ('public.hub_orders'::regclass, 'public.hub_answers'::regclass)
     and a.grantee = 'service_role'::regrole),
  array['hub_answers SELECT', 'hub_orders SELECT'], 'it holds select on them, and nothing else');

select set_config('request.jwt.claims', '{"role": "service_role"}', true);
set local role service_role;
select throws_ok($$insert into public.hub_orders (order_id, device, device_name, asked_by, sub, kind, signed, exp)
                   values (md5('direct'), '00000000-0000-4000-8000-0000000000d1', 'sql-jetson',
                           '00000000-0000-4000-8000-0000000000aa', 'sql-max', 'echo', 'blob', now())$$,
                 '42501', null, 'the service role cannot insert an order but through hub_order_add');
select throws_ok($$update public.hub_orders set status = 'expired' where order_id = md5('none')$$, '42501', null,
                 'nor update one');
select throws_ok($$delete from public.hub_orders where order_id = md5('none')$$, '42501', null, 'nor delete one');
select throws_ok($$insert into public.hub_answers (order_id, signed) values (md5('none'), 'answer')$$, '42501', null,
                 'nor insert an answer');
select throws_ok($$update public.hub_answers set signed = 'other' where order_id = md5('none')$$, '42501', null,
                 'nor update one');
select throws_ok($$delete from public.hub_answers where order_id = md5('none')$$, '42501', null, 'nor delete one');
reset role;

select * from finish();
rollback;
