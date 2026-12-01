---
module: board
serves: [add-device, run-command, revoke-pass]
external: [pkarr-gateways]
probes: [pkarr-gateways-capability, pkarr-gateways-data, issuer-node-seam]
---
# board

Status: draft of 2026-11-29, code at 5922864. Packages `pkarr/` (signed packets, the gateway client), `records/`
(the four records) and `shortcode/` (the code's keys and seal), used by [`node`](node.md) and [`cli`](cli.md); the
[`issuer`](issuer.md) writes the owner record with a TypeScript copy checked against the same vectors. Contract C2
of [`SYSTEM.md`](../SYSTEM.md); the wire is CONTRACT.md, "Board" and "Short code".

> Signed records in the Mainline DHT, written and read through public HTTPS gateways that are trusted for nothing.

## Business rules

1. A record counts only when the key it is read under signed it, and the newest verified record wins.
   Kind: invariant. Example: `run-command` 2, `revoke-pass` 6.
   Check: `go test ./pkarr -run TestTheNewestVerifiedPacketWinsAndDatesAreObserved`; flow F10 (an impostor record).
2. A reader never goes back to a record older than one it verified before. Kind: invariant.
   Example: `run-command` 2b. Check: `go test ./node -run TestTheDeviceRecordTimestampNeverGoesBackAcrossARestart`,
   `go test ./contract -run TestRevokeAndTheBoard` (`contract/cli_test.go:494`, the rollback case).
3. A writer writes through every gateway and fails loud above 1000 bytes of record, never cuts one.
   Kind: invariant. Example: `add-device` 2, `revoke-pass` 4a.
   Check: `go test ./pkarr -run TestARecordRoundTripsAndTheLimitHolds`.
4. One owner record lists at most 24 unexpired revoked passes. Kind: invariant. Example: `revoke-pass` 4a.
   Check: `supabase/functions/issuer/lib.test.ts:126` (24 fit at the largest rev_seq, 25 do not).
5. A writer stamps each record above every timestamp it wrote under that key. Kind: invariant.
   Example: `revoke-pass` 4. Check: the node's side by the test of rule 2; the issuer's by `greatest(now, last + 1)`
   in `revoke_and_next` (`supabase/migrations/20261128225818_issuer_review_fixes.sql:95-98`), not tested alone.
6. A record left unwritten for 2 hours may leave the DHT, so whoever relies on it writes it again within the hour.
   Kind: eventual. Example: `revoke-pass` 7. Check: not checked; the hourly re-put never ran for hours in a test
   ([`pkarr-gateways-capability`](../probes/pkarr-gateways-capability.md), Not checked).

## Today and target

1. Today: two gateway hosts by default, `https://pkarr.pubky.app` and `https://relay.pkarr.org` (`wire/public.go:8`).
2. Target: the same, with a third independent host when one exists (FLOW, Potential contracts 2).

## Contracts

1. The packet: `signature (64) || timestamp (8) || v`, `v` a DNS answer of TXT entries under `_dap.<z-base-32 key>`
   (CONTRACT.md, "Board" 1). Gateway API: `PUT` and `GET <gateway>/<z-base-32 key>`; 409 a newer one is held.
2. Records: device, owner, enrollment, short-invite (CONTRACT.md, "Board" 5); values on
   [`data/device-record.md`](../data/device-record.md) and [`data/owner-record.md`](../data/owner-record.md).

## Reads and writes

1. Reads and writes the gateways only. The readers keep their floor: the CLI in `board-timestamps.json`
   (`cli/board.go:114`), the node its own timestamp in `published.txt` and the owner record in `owner-record.txt`.

## Limits

Calls per scenario, the gateways' rate limits and where they break:
[`load/pkarr-gateways.md`](../load/pkarr-gateways.md).
The owner record's room as a resource: [`load/board.md`](../load/board.md).

## Failure handling

1. A gateway answers 409: the writer reads the newest served and writes once more above it (the node, E8).
2. No gateway answers: readers report each gateway's answer; writers fail loud or retry (node every 60 s).
3. A 3xx: an answer like a refusal, never followed (E26, `wire/redirect.go:14`).

## Call tree: `GetNewest`

```
Client.GetNewest — pkarr/client.go:64     GET from every gateway, in parallel
  Client.each — pkarr/client.go:97        one goroutine per gateway
  Client.do — pkarr/client.go:111         no redirect, bounded body
  Open — pkarr/packet.go:44               signature over the BEP44 signable, sizes
```

## Checks

1. `go test ./pkarr ./shortcode ./internal/issuervectors`: the BEP44 vector, a packet signed by Pkarr's Rust code,
   the short code's vector, the TypeScript formats against Go's.

## Scenarios and probes

1. Serves [`add-device`](../flows/add-device.md) 2, [`run-command`](../flows/run-command.md) 2, 2a, 2b and
   [`revoke-pass`](../flows/revoke-pass.md) 3, 5, 5a.
2. Probes: [`pkarr-gateways-capability`](../probes/pkarr-gateways-capability.md),
   [`pkarr-gateways-data`](../probes/pkarr-gateways-data.md), [`issuer-node-seam`](../probes/issuer-node-seam.md).
