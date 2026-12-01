# Probe: the seam between the issuer and the node, through the board

Status: draft of 2026-11-29. Kind: seam, compiled: nothing ran for this page. Modules: [`issuer`](../modules/issuer.md),
[`node`](../modules/node.md), [`board`](../modules/board.md).

## Question

Do passes and owner records the issuer writes in TypeScript reach a device that was written in Go, and does a
device refuse a pass the issuer revoked, within the fetch interval?

## Contract under test

C2 of [`SYSTEM.md`](../SYSTEM.md) (the owner record) and C1's pass; issuer design §3.6 ("Go is the reference").
Assumption: the issuer stores the new state before it publishes, and the node takes only a newer signed record.

## What ran

1. Kind of run: compiled from docs/probes/evidence-2026-11-28/issuer-run{1,2,3,4}.json and vector tests, 2026-11-29
2. Who ran it, how much was re-checked: the live test and the unit tests; review round 2 reran
   `go test ./internal/issuervectors` and `lib.test.ts` and found them passing (outside the repo,
   `.worktrees/agent-device-access-issuer-review-2.md`, "Checked" 4).
3. Commands: `go test ./internal/issuervectors` (writes and checks `supabase/functions/issuer/testdata/vectors.json`);
   `node --test supabase/functions/issuer/lib.test.ts`; `uv run pytest -m issuer tests/flow --flow-run N`.
4. Cases: every vector of the file; 4 of 4 live runs with one user revoke each (I6) and, in runs 3 and 4, one owner
   revoke of an imported pass (I9).

## Result

1. Formats: the signed blob, the owner entries (7 ids per entry), the DNS record, the BEP44 signable, the gateway
   payload and URL match Go byte for byte (`lib.test.ts`, tests from :52 to :97).
2. Capacity: 24 ids fit one record at the largest rev_seq, 25 do not (`lib.test.ts:126`).
3. Device: a pass the issuer signed ran 10 of 10 `exec` (I2); after a user's revoke the device refused it `token
   revoked` after 234.79, 266.45, 249.83 and 242.03 s (I6, `measured.revoked_pass_refused_after_s`), under the
   test's limit of 360 s; another pass of the same user still ran.
4. Records that carry no `revoked=` entry, and 24 ids, parse in Go's `records.ParseOwner` (review round 2, "Checked"
   4); the node compares only timestamps, never `rev_seq` (`node/revocations.go:60`).

## What it means for the design

1. The device needs no change for the issuer: decision [0012](../decisions/0012-issuer-on-supabase.md).
2. "Within 5 minutes" is the usual case, not a bound: the four runs saw 234.79 to 266.45 s, and the worst case is
   the fetch interval of 300 s plus the gateways' propagation, which no run measured (inference).

## Not checked

1. A device offline over 2 hours while the issuer revokes; the issuer revoking a pass of the real owner key.
2. Two revokes in the same second through the issuer (review round 2, B4: a false 502 by reading).
