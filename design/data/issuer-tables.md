---
data: issuer-tables
sources: [supabase]
used_by: [issuer, cli]
---
# Data: the issuer's tables

Status: draft of 2026-11-29, code at 5922864. Postgres in the Supabase project; row level security on and no
policies, so only the function, with the secret key, reads or writes (issuer design §3.5). Two migrations:
`supabase/migrations/20261128215654_issuer.sql` (1) and `20261128225818_issuer_review_fixes.sql` (2). Listed in
[`SYSTEM.md`](../SYSTEM.md).

## Value 1: `rules`, what a user may get at once

1. Source: the owner, by hand in the dashboard (`supabase/README.md` step 11); one row per Auth user.
2. Columns: `user_id` (primary key, deleted with the user), `sub` (1 to 40 of letters, digits, `-`; unique),
   `devices[]`, `kinds[]`, `max_days` 1 to 30, `note` (migration 1, lines 36 to 43).
3. Where used: `POST /pass` without `sub`: inside the rule the pass is granted at once (`request-pass` 4).
4. Fallback when missing: no rule, every request waits, and `approve` refuses it (`request-pass` 4d).

## Value 2: `requests`, what waits for the owner

1. Source: `POST /pass` outside the rule, through `issuer_request` (migration 1, line 183), under a per-user lock.
2. Columns: the sender key, sorted devices and kinds, days, agent, status `pending`, `approved` or `used`, times
   and who decided. At most one pending per user (a unique partial index).
3. Where used: `GET /requests`, `POST /approve`, then the grant that uses the approval up (`request-pass` 4b, 4c).

## Value 3: `passes` and `imported_passes`, the ledger

1. Source: every grant, in the same transaction as its audit row (`issuer_grant`, migration 1, line 154); the
   Mac's ledger through `POST /import` (`imported_passes`, migration 2, line 38).
2. Columns: `jti`, `user_id` (no foreign key, so a revoked pass outlives its user), `sub`, `sender_key`, `hosts`,
   `kinds`, `exp`, `issued_at`, `revoked_at`, `revoked_by`.
3. Where used: who may revoke what (`revoke-pass` 1a, 1b); the owner record's list
   ([`data/owner-record.md`](owner-record.md)).
4. Known hardcodes: none found; the bounds are checks on the columns.

## Value 4: `owner_record`, `imported_revocations`, `devices`

1. `owner_record`: one row (`id = 1`), `rev_seq` and `timestamp_us` of the last record signed; its row lock
   serializes revokes and imports.
2. `imported_revocations`: the Mac's revoked ids with their expiry, listed until a day after it.
3. `devices`: `name` and the pinned `node_key` (43 characters of b64), written by `POST /devices`.

## Value 5: `audit`

1. Source: every grant, refusal, pending request, approval, revocation, publication, signed invite, device and
   import (migration 1, lines 100 to 109); a publication keeps each gateway's answer before and after the write.
2. Where used: the owner reads it in the dashboard; the live test checks it (I7). No retention rule.

## Not covered here

1. The function's secrets (`OWNER_SEED`, `ISSUER_ADMINS`, `PKARR_GATEWAYS`): not in a table; issuer design §3.4.
