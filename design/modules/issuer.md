---
module: issuer
serves: [add-device, grant-pass-locally, request-pass, revoke-pass, import-owner-key, hand-colleague-kit]
external: [supabase, pkarr-gateways]
probes: [supabase-capability, supabase-data, pkarr-gateways-capability, pkarr-gateways-data, issuer-node-seam]
---
# issuer

Status: draft of 2026-11-29, code at 5922864. One Supabase project: the Edge Function `issuer`
(`supabase/functions/issuer/`) and its tables and SQL functions (`supabase/migrations/`). It holds the owner key
and signs passes by the owner's rules ([the design](../../docs/design/supabase-issuer.md)). Contract C3 of
[`SYSTEM.md`](../SYSTEM.md); it writes the owner record of C2 itself, in its own TypeScript.

> Signs a pass inside the owner's rule at once, anything else only after his approval, and revokes by the owner's
> rules, writing the same bytes the Go code writes.

## Business rules

1. A user gets a pass at once only inside the owner's rule for her; anything else waits for the owner's approval
   of exactly what he saw. Kind: policy. Example: `request-pass` 4, `request-pass` 4a, `request-pass` 4c.
   Check: `node --test supabase/functions/issuer/handlers.test.ts` (tests at :306, :332, :351, :389); live I2, I3.
2. Only the owner with a second factor approves, signs invites, registers devices, imports, names a user, or
   revokes another's pass. Kind: policy. Example: `request-pass` 4e, `revoke-pass` 1a, `add-device` 1a.
   Check: `handlers.test.ts:730`, `:763`, `:778`; live I8.
3. A pass is recorded with its audit row before it is returned, and an approval gives one pass.
   Kind: invariant. Example: `request-pass` 4, `request-pass` 4c.
   Check: `issuer_grant` in one transaction (`supabase/migrations/20261128215654_issuer.sql:154`); live I3, I7.
4. The issuer publishes no owner record over a newer one it did not write. Kind: policy.
   Example: `revoke-pass` 3a, `revoke-pass` 3b. Check: `handlers.test.ts:624`, `:655`, `:674`.
5. Users may fill the revocation list to 16; the last 8 places are the owner's. Kind: invariant.
   Example: `revoke-pass` 4b. Check: `handlers.test.ts:574`, `supabase/functions/issuer/migrations.test.ts:36`.
6. A listed revocation is never dropped before its pass's expiry plus one day, not even when its user is deleted.
   Kind: invariant. Example: `revoke-pass` 6. Check: not checked by a test; by reading, `passes.user_id` has no
   foreign key (`supabase/migrations/20261128215654_issuer.sql:65-69`).
7. The owner seed never leaves the function: not logged, not returned, not in a table. Kind: policy.
   Example: obvious. Check: live I7 (no seed, token or pass in the run's audit rows); the logs: not checked.

## Today and target

1. Today: deployed to a test project; four live runs passed I1 to I7, runs 3 and 4 also I8 and I9
   ([`supabase-capability`](../probes/supabase-capability.md)). The real owner key is not moved yet.
2. Target: the rules above plus a cap on each user's live passes ([`OPEN.md`](../OPEN.md) item 1) and a read-back
   that refuses a newer foreign record (item 3).

## Contracts

1. In: C3, the HTTP contract of design §3.3 (`/owner-key`, `/pass`, `/requests`, `/approve`, `/revoke`,
   `/sign-invite`, `/devices`, `/import`), routes at `supabase/functions/issuer/handlers.ts:170`.
2. Out: signed passes and invites (C1 formats); owner records through every gateway (C2), byte for byte as Go writes
   them (`supabase/functions/issuer/testdata/vectors.json`).
3. Inside: SQL functions called through PostgREST, each one transaction with its audit row (`supabase/README.md`).

## Reads and writes

1. Tables `devices`, `rules`, `requests`, `passes`, `imported_passes`, `imported_revocations`, `owner_record`,
   `audit`: [`data/issuer-tables.md`](../data/issuer-tables.md). Row level security on, no policies.
2. Secrets `OWNER_SEED`, `ISSUER_ADMINS`, `PKARR_GATEWAYS`; a missing one is a 500 naming it (design §3.4).

## Limits

Invocations and the free plan: [`load/supabase.md`](../load/supabase.md). Its gateway calls on revoke:
[`load/pkarr-gateways.md`](../load/pkarr-gateways.md). The list's room: [`load/board.md`](../load/board.md).

## Failure handling

1. No gateway takes the record, or none serves it back: 502, the state stays stored, the same revoke republishes.
2. Two revokes at once: serialized by the row lock on `owner_record`; each publishes a newer timestamp.
3. Paused or down: existing passes keep working; request, pass, revoke and add fail loud (design §3.7.1).

## Call tree: `POST /revoke`

```
handle — supabase/functions/issuer/handlers.ts:184       one log line per call, no secrets
  dispatch — supabase/functions/issuer/handlers.ts:200   route, method, Auth, admin, aal
    authenticate — supabase/functions/issuer/handlers.ts:248  Auth GET /auth/v1/user, then the JWT's aal
    revokeRoute — supabase/functions/issuer/handlers.ts:477   who may, board, store, publish, read back
      readBoard — supabase/functions/issuer/handlers.ts:587   GET every gateway, verified newest
      revoke_and_next — supabase/migrations/20261128225818_issuer_review_fixes.sql:56  row lock, 16 or 24
      putRecord — supabase/functions/issuer/handlers.ts:579   PUT every gateway
      readBoard — supabase/functions/issuer/handlers.ts:587   the read-back
```

## Checks

1. `node --test supabase/functions/issuer/*.test.ts` (49 of 49 on 2026-11-29 per review round 2, not re-run here);
   `go test ./internal/issuervectors`; `uv run pytest -m issuer tests/flow --flow-run N`.

## Scenarios and probes

1. Serves [`request-pass`](../flows/request-pass.md) 3, 4 and 4a to 4e; [`revoke-pass`](../flows/revoke-pass.md)
   1a to 6b; [`import-owner-key`](../flows/import-owner-key.md) 1, 3, 5, 6; issuer-mode extensions of the others.
2. Probes: [`supabase-capability`](../probes/supabase-capability.md), [`supabase-data`](../probes/supabase-data.md),
   [`pkarr-gateways-capability`](../probes/pkarr-gateways-capability.md),
   [`pkarr-gateways-data`](../probes/pkarr-gateways-data.md), [`issuer-node-seam`](../probes/issuer-node-seam.md).
