---
load: nostr-relays
callers: [channel]
scenarios: [run-command, hand-colleague-kit]
---
# Load: the public Nostr relays

Status: draft of 2026-11-29, code at 5922864. How many events each relay gets per order, and where a relay starts
refusing. The limits come from [`probes/nostr-relays-capability.md`](../probes/nostr-relays-capability.md). Every
event goes to every connected relay of the device, so each line below is per relay, and there are three.

## Formula

O orders a day; t the seconds until an answer arrives; P the pieces of one answer.

1. Sender, `run-command` 4: one connection and one `REQ` per relay (`channel/channel.go:58`), then one `EVENT`
   (`channel/channel.go:179`); one more `EVENT` every 10 s without an answer: 1 + ⌊t / 10⌋ events.
2. Node, `run-command` 8: P `EVENT`s, P = ⌈signed answer bytes / 40,960⌉, 1 for a short answer and about 13 for
   64 KiB of control bytes, each escaped in JSON (CONTRACT.md E24) (`node/link.go:361`).
3. Node, `run-command` 8a: the same P again every 5 s while no relay took them, for at most 10 minutes
   (`node/link.go:434`).
4. Node, a resubmission that arrives after the answer: the stored answer again, at most once per 5 s per order id
   and never after 1230 s (`node/link.go:344`): P more each time.
5. Node, idle: one `REQ` per connection; websocket pings every 30 s (`nostr/conn.go:22`), not events.
6. Total per order: events = (1 + ⌊t / 10⌋) + P · (1 + repeats). An `info` answered in 2.5 s costs 2 events per
   relay; an `exec` of 60 s with a full escaped output costs 7 + 13 = 20 or more.

## Volume

1. O today: not counted; assumed ≤ 100 a day, one agent at a time. Count: `journalctl -u device-access-node |
   grep -c ' via nostr: '` on the device (not run).
2. Growth: one more device and one more agent planned (FLOW, portraits); orders do not multiply across devices.
3. Horizon: 12 months, assumed.

## Limit

1. `relay.damus.io`: `rate-limited`, then `banned`, after about 5 events within 7 s from one public address; the ban
   lasted at least 3 minutes (transport probe, result 5 and Not checked 2). Hard, its own.
2. `nos.lol`: refuses an event of 82,495 bytes; a piece of 40 KiB is about 55 KB, under it (result 6).
3. `relay.primal.net`: no limit seen in any run.
4. Shared with: everything else that sends from the same public address, the device and an agent on the same
   network count together (the probe's device and Mac shared one).

## Break point

1. One `exec` whose answer needs 13 pieces sends 13 events within seconds, over `relay.damus.io`'s 5 in 7 s: that
   relay bans the device's address (inference from the limit and the formula).
2. An agent that sends 5 orders within 7 s from one address is banned there the same way.
3. On breach: the node skips a relay 10 s after `rate-limited` and 5 minutes after `banned` (`node/link.go:35-36`),
   the sender carries on with the others, and one relay is enough (decision
   [0006](../decisions/0006-channel-on-nostr-ephemeral-events.md)). The design breaks only when all three refuse
   at once; never seen.

## Check

1. Pieces per answer: `go test ./node -run TestALongAnswerGoesOutInChunksThatReassemble`. Events at two values of O:
   not checked; a test could run 10 and 20 orders against the fake relays and assert the difference in events.
2. In production: the node's journal names a relay that answered `rate-limited` or `banned` (`node/link.go:534`).
