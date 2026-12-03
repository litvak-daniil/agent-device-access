-- Only SQL functions write hub_orders and hub_answers, after 20261205090000_hub_order_rule.sql: hub_order_add and
-- hub_member_add run as their owner, and the service role keeps only select on the two tables. Every statement can
-- run again.
--
-- Rollout: the function hub is the same before and after, so this migration alone. A call of either function that
-- began as its caller before the commit and writes after it is refused with 42501: that one request gets 500.
-- Undo, in this order: grant insert, update, delete on the two tables to service_role, then alter both functions
-- security invoker. Undo this before the undo of 20261205090000.
--
-- A create or replace of either function resets it to security invoker and keeps its rights: it must say security
-- definer again, or every order and rule change is refused with 42501.

alter function public.hub_order_add(uuid, text, text, text, text, text, text, text, double precision) security definer;
alter function public.hub_member_add(uuid, uuid, text, text, text[], text[]) security definer;

-- The deletes that cascade from auth.users run as the owner of each table, and so does the job hub-orders-retention.
revoke insert, update, delete on table public.hub_orders, public.hub_answers from service_role;
