---
load: pkarr-gateways
callers: [board, issuer]
scenarios: [add-device, run-command, revoke-pass]
---
# Load: the public Pkarr gateways

Status: draft of 2026-11-29, code at 5922864. How many requests each gateway gets, and where that may break. The
limits come from [`probes/pkarr-gateways-capability.md`](../probes/pkarr-gateways-capability.md). Every caller
writes to and reads from every gateway, so each line below is per gateway, and there are two.

## Formula

D devices, O orders and S `status` calls a day, R revokes a day, A `add`s waiting W minutes each.

1. Owner record fetch, `revoke-pass` 6: one GET every 300 s per device, 288·D a day (`node/board.go:58`, the
   interval written by join).
2. Device record publish: one PUT an hour per device, 24·D; one more after a 409 or 60 s after a miss
   (`node/board.go:103`, `:72`).
3. Owner record re-announce, `revoke-pass` 7: one PUT an hour per device that holds one, 24·D (`node/board.go:139`).
4. Ping at each start of a node: one GET (`pkarr/client.go:90`); a few a day, not counted.
5. Per order, `run-command` 2: one GET of the device record, O (`cli/board.go:82`); `status`: one GET per device of
   the pass, S·d.
6. Per revoke, `revoke-pass` 3 and 5: a GET before, a PUT, a GET after; 3·R, the same in local mode
   (`cli/owner.go:525`, `:496`, `:503`) and in the issuer (`supabase/functions/issuer/handlers.ts:477`).
   A revoke of a pass revoked already publishes again, at the same cost (review round 2, NOTE 2).
7. Per `add`, `add-device` 2, 3, 7, 8: two PUTs, then one GET every 5 s for the enrollment or the device record and
   one every 15 s for the code's record: 16 GETs a minute while it waits (`cli/owner.go:30`, `cli/code.go:22`).
8. Total a day: calls = 336·D + O + S·d + 3·R + A·(16·W + 2). Each call is one request; the gateways meter requests.

## Volume

1. D today: 1 device in the field (`docs/status.md`, "The real device"), plus a test VM during a test run.
2. O, S, R, A today: not counted. Assumed: O ≤ 100, R ≤ 2, A ≤ 1 a day. The device's journal would count O
   (`journalctl -u device-access-node | grep -c ' via nostr: '`, not run).
3. Growth: a second device is planned (a Raspberry Pi, FLOW, portraits); each device adds 336 a day.
4. Horizon: 12 months, assumed; longer than moving to a third gateway would take.

## Limit

1. Advertised per gateway: `relay.pkarr.org` 10, `pkarr.pubky.org` 50 (the same host as `pkarr.pubky.app`),
   `pkarr.pubky.app` 1000; the window and the key (address or record) were not recorded. Not checked.
2. Seen: no HTTP 429 in any transcript (`grep -c ' 429' docs/probes/evidence-2026-11-28/issuer-run*.txt
   docs/probes/evidence-2026-11-20/v3-live-run*.txt`: 0 in each).
3. Soft threshold: none set. Shared with: every other user of the same gateway from the same address.

## Break point

1. Worked example, assuming the window of `relay.pkarr.org` is one minute per client address (not checked): one
   device's background is 336 / 1440 = 0.23 a minute; about 43 devices behind one address reach 10 a minute.
2. The `add` wait loop alone makes 16 GETs a minute per gateway, over 10; under that assumption an `add` that waits
   longer than about 40 s would see 429s from `relay.pkarr.org` (inference). The live runs waited 15 to 66 s and saw
   none, which argues against a one-minute window.
3. On breach: a 429 is an answer like a refusal; the other gateway still takes and serves the record, since every
   caller writes to and reads from both (decision [0005](../decisions/0005-board-on-pkarr-through-two-gateways.md)).
   With both refusing, the node logs an outage and keeps the last owner record it took.

## Check

1. Not checked: no test counts gateway requests at two volumes. A test could run `add` against the fakes of
   `internal/fakes` for 1 and 2 minutes and assert that the GETs differ by 16 per gateway.
2. In production: none; the node logs a board outage when it starts and ends (`node/outage.go`).
