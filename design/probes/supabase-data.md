# Probe: are the issuer's rows what the passes on the wire say

Status: draft of 2026-11-29. Kind: data, compiled: nothing ran for this page. Modules: [`issuer`](../modules/issuer.md),
[`cli`](../modules/cli.md). Supabase holds our own rows; the question is whether they agree with what the CLI got
and the device saw, and hold no secret.

## Question

Does every pass, request, approval, revocation and import leave the rows the design names, keyed so that a pass id,
a user id and a request id join, with no seed, token or pass in any row?

## Contract under test

The tables of [issuer design](../../docs/design/supabase-issuer.md) §3.5 and the `audit` row of each SQL function
([`data/issuer-tables.md`](../data/issuer-tables.md)).

## What ran

1. Kind of run: compiled from docs/probes/evidence-2026-11-28/issuer-run{3,4}.json (2026-11-29), criteria I2, I3, I7, I9
2. Who ran it, how much was re-checked: the live test reads the rows back through PostgREST with the project's
   secret key; none re-checked for this page.
3. Command: `uv run pytest -m issuer tests/flow --flow-run N`; the reads are the `rest/v1/...` lines of each
   transcript.
4. Population: the rows of one run each, ids above the largest before it: 19 audit rows in run 4 (I7).

## Result

1. Join keys: the `passes` row of A's pass has A's user id, the rule's sub, the public key of A's store item
   `request-key` and the device's node key (I2).
2. Approvals: the request ends `used`, and exactly one grant row names its id, `via approval` (I3).
3. Audit coverage: the actions of run 4 are approve, device, grant, import, pending, publish, refuse, revoke,
   sign_invite, none missing (I7).
4. Secrets: no seed, token or pass in any audit row of the run, and no field named like a seed in the passes or
   grant rows (I2, I7).
5. Import: `{"applied": false, "revoked_stored": 0, "passes_stored": 1}` and the `imported_passes` row with its exp,
   not revoked until the owner revoked it (I9).
6. Hand-checked sample: none beyond the criteria.

## What it means for the design

1. The audit table is the owner's record of who got what; deleting a user keeps the passes rows (no foreign key).
2. The rows can be compared with the board: the publish row keeps each gateway's read before and after.

## Not checked

1. Rows after a real import of the owner's Mac ledger; two revokes or imports at once on a real Postgres.
2. Row counts over weeks (the audit grows without pruning; no retention rule).
