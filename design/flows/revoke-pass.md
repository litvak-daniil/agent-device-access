---
scenario: revoke-pass
users: [lab-device-owner, colleague-with-a-kit]
modules: [cli, board, node, issuer]
---
# Revoke a pass

Status: draft of 2026-11-29. The last part of the main flow of [`FLOW.md`](../FLOW.md): the owner takes the hand
back before the pass expires. Sources: CONTRACT.md "Board" 5.2, E7, "Senders" 5; issuer design §3.3.5, §3.7,
§3.8.1 to §3.8.3; `cli/owner.go` `revoke` (:448), `supabase/functions/issuer/handlers.ts` `revokeRoute` (:477).
The main steps are the local mode that runs on the real device today; the issuer's differences are extensions.

## Actors

1. The owner ([`lab-device-owner`](../users/lab-device-owner.md)); in issuer mode also a user revoking her own pass
   ([`colleague-with-a-kit`](../users/colleague-with-a-kit.md)).
2. Every device that trusts the owner key, and the public gateways.

## Steps

1. The owner runs `revoke <jti>`, the id `pass` printed, when the work is done → `cli`
2. The CLI finds the id in its ledger of granted or revoked passes; an unknown id, or one that expired over a day
   ago, stops it → `cli`
3. The CLI reads the newest owner record from every gateway; one newer than its own last state stops it
   (`cli/owner.go:525`) → `board`
4. The CLI adds the id, drops ids that expired over a day ago, raises the sequence number and the timestamp, checks
   that the record fits, and stores the state before it publishes → `cli`
5. The CLI writes the owner record through every gateway and reads it back: the newest served must be its own → `board`
6. Each online node fetches the owner record every 300 s, takes it only if the owner key signed it and it is newer,
   keeps it on disk and then refuses the pass `token revoked` (`node/board.go:80`) → `node`
7. Each node re-announces the record it holds every hour, so that it outlives the 2-hour DHT expiry → `node`

## Extensions

1a. Issuer mode: the CLI asks the issuer (`POST /revoke`); the owner revokes any pass at aal2, a user only her own
   → `issuer`
1b. A user names someone else's pass: the same 404 as for a missing one; nothing stored → `issuer`
3a. Issuer: no gateway answers the read of the board: 502, nothing stored or published → `issuer`
3b. Issuer: the board holds a newer verified record (the Mac published after the move): 409 "import the state of
   the Mac", nothing stored → `issuer`
3c. The Mac after the move: the board holds a record it did not publish: refused, "revoke through the issuer";
   when no gateway answers this read, the check lets the write go ([`OPEN.md`](../OPEN.md) item 2) → `cli`
4a. Local: the unexpired revoked ids no longer fit one record (about 24): refused, nothing stored → `cli`
4b. Issuer: a user's revoke that would list over 16 is refused 409 "ask the owner"; the owner's over 24 is refused
   (`supabase/migrations/20261128225818_issuer_review_fixes.sql:89`) → `issuer`
5a. No gateway took the record: the state stays stored and the same revoke again publishes it → `board`
5b. Issuer: no gateway serves the new timestamp after the write: 502 "published but not read back"; one gateway
   that serves it is enough, even when another serves a newer one ([`OPEN.md`](../OPEN.md) item 3) → `issuer`
6a. Every device was offline over about 2 hours: a device that comes back may not find the record; run the same
   revoke again when it is back (README, "Known limits" 2) → `node`
6b. The issuer is paused or down: the revoke fails loud; the pass works until it expires (design §3.7.1) → `issuer`

## Frequency and target

1. Once per pass whose work ends before its expiry, and at once for a leaked pass. Today: none on the real device
   ("Revoking a real pass on the Jetson was never tried", `docs/status.md`, "Security now").
2. Target: every online device refuses the pass within 5 minutes (one fetch interval and the publish). The list's
   capacity is a limited resource: [`load/board.md`](../load/board.md); the gateway calls:
   [`load/pkarr-gateways.md`](../load/pkarr-gateways.md).

## Live test on a stand

1. Given claude's pass, when the owner revokes it and the node restarts, then `exec` is refused `token revoked`
   (`tests/flow/test_flow.py` F8).
1a. Given user A's pass, when A revokes it through the issuer, then `exec` with a copy of it is refused within 360 s:
   234.79, 266.45, 249.83 and 242.03 s in runs 1 to 4 (I6; `issuer-run{1,2,3,4}.json`, `measured`).
1b. Given the owner's pass, when A revokes it, then 404 and nothing stored (I5).

## Only production shows

1. A revoke while every device has been offline for hours; gateways that rate-limit repeated revokes.
