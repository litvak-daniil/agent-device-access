# How it works

You type `device-access exec raspberry -- uname -a` and get the output of `uname -a` from `raspberry`. This page
follows what happens in between. The code of each step:
[ARCHITECTURE.md](https://github.com/litvak-daniil/agent-device-access/blob/main/ARCHITECTURE.md); the exact bytes:
[CONTRACT.md](https://github.com/litvak-daniil/agent-device-access/blob/main/CONTRACT.md).

## The short version

1. The device keeps one connection out to the hub, the owner's Supabase project, over HTTPS (TCP 443), and waits.
   Nothing connects in to it.
2. You log in to the hub. The hub keeps your rule: which devices and which kinds of command you may use.
3. Your CLI asks the hub for the order. The hub checks your rule and signs the order with the owner key.
4. The order becomes a row in the hub's database, and the new row rings the device's doorbell.
5. The device takes the order, checks that the owner key signed it for this device, runs it, signs the answer with its
   own node key and hands it back.
6. Your CLI is rung in turn, reads the answer, checks the device's signature and prints the output.

## Who is who

1. **Owner**: whose devices these are, a login of the hub listed in its secret `HUB_OWNERS`. The **owner key**
   (Ed25519) lives only in the hub function's secret `OWNER_SEED`; the owner's own computer holds no key.
2. **Member**: a person or an AI agent with a login to the hub and a rule the owner wrote. A member holds no key.
3. **Device**: a computer that runs the **node**, a service of the OS. It has a login of its own and a **node key** it
   made itself, and trusts exactly one owner key, the one its invite carried.
4. **Hub**: one Supabase project. Auth logs everyone in; Postgres keeps the rules, the devices, the orders and their
   answers; the Edge Function `hub` checks rules and signs; Realtime rings the doorbells.

## An order's life

1. **Ask.** The CLI opens a Realtime socket that watches its own orders and, at the same time, calls the hub's
   `POST /order` with the device, the kind and the arguments.
2. **Sign.** The function checks the login with Auth, then the rule: it must name the device (or every device) and the
   kind, and the device must allow the kind. It signs an order with a random id, the sender (the member's name, or
   `owner`; with `--agent`, `<name>/<agent>`), the device's name and node key, the kind, the arguments, the hub's time
   and an expiry 300 s later. In one transaction it reads the rule and the device again and stores the order as a new
   row of `hub_orders`, so a member removed a moment ago is refused.
3. **Doorbell.** The new row is a Realtime event on the device's channel. An event is only a doorbell: Realtime
   promises no delivery, so the device acts on what it then reads, never on the event.
4. **Take.** The device calls `node_take`: its new orders become `taken` and come back with the hub's time; orders
   past their expiry become `expired`. Two takes never return the same order. The device also takes when its channel
   joins and after every reconnect, so an order that came while it was briefly offline is still run.
5. **Check.** The first failure refuses the order with its reason:
   1. `bad order`: the order does not parse;
   2. `bad order signature`: the owner key did not sign it;
   3. `wrong host`: it names another device or another node key;
   4. `order expired`, or `order from the future` (issued more than 60 s ahead; both by [the clock](#the-clock));
   5. `kind not allowed on this host`: the kind is not among those the device allowed at join;
   6. an order the device answered before is not run again: the stored answer goes back;
   7. `bad args`: the kind's arguments are missing or of the wrong type.
6. **Run.** The node writes `running.json` first, so a restart answers the order `interrupted` and never runs it
   twice; then it runs the command. One order runs at a time: the hub hands out the oldest new order, and the node
   asks for the next after each answer.
7. **Answer.** The node signs the answer with its node key, writes it to `answers.jsonl`, then calls `node_answer`,
   which stores it and marks the order `answered`. A refusal is answered the same way.
8. **Read.** The CLI's socket sees the change. The CLI reads the answer and takes it only when the node key the hub
   named for the device signed it, for this order and this device. `exec` prints the output and exits with the
   command's exit code, or 255 for a refusal or an interruption.

## Waiting

1. Not taken 5 s after `POST /order` answered: the CLI rings the device's doorbell again (`order_ring`) and says on
   stderr that the device has not taken the order yet, with when it was last seen. It rings again every 30 s.
2. Still not taken at its expiry: `expired: <device> did not take the order in time: it was away or busy with another
   order`, exit 255 (`info`: 1). Nothing ran.
3. Taken, with no answer by the expiry plus the command's timeout plus 30 s: `taken, no answer`, exit 255
   (`info`: 1). The command may have run.
4. The CLI reads its order's row once its socket is subscribed and on every event about it, so a change that came
   before the subscription is not lost.

## What the hub can and cannot do

The hub signs orders with the owner key, so **the hub is trusted**: whoever controls it controls every device that
joined it. That is whoever can deploy its function or read its secrets, whoever can write its tables (they can make
themselves a member), and whoever holds the owner's login there.

1. It can run any command of a kind a device allows, on every device: `exec` is root.
2. It reads every command and every output: orders and answers are signed, not encrypted. The rows stay 7 days.
3. It names the node key a member's CLI checks answers against, so a hub that lies can show a member a made-up answer.
4. It can refuse, delay or drop any order.

It cannot:

1. run a kind a device did not allow when it joined: the kinds live in the device's own `node.json`;
2. make a device trust another owner key, or learn a device's node key;
3. erase the device's own record of what it ran (`journal.jsonl` on the device).

The signatures protect against everyone below the hub: a device runs no row the function did not sign, so no member
and no other device can write an order for it; and a member's CLI takes no answer the device's node key did not
sign, so no other device or member can answer for it.
[SECURITY.md](https://github.com/litvak-daniil/agent-device-access/blob/main/SECURITY.md) says what a stolen login or a
bad device can do.

## The clock

The device checks an order's expiry against the hub's time, not its own. Every `node_take` returns the hub's clock;
the node keeps the offset of the take with the shortest round trip in the last hour, so its error is at most half that
round trip. A device whose own clock is wrong still runs orders on time. Only `join` uses the device's own clock: an
invite is refused 300 s after its expiry by that clock.
