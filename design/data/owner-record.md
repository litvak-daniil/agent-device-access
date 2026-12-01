---
data: owner-record
sources: [pkarr-gateways]
used_by: [node, cli, issuer, board]
---
# Data: the owner record, the list of revoked passes

Status: draft of 2026-11-29, code at 5922864. The board record under the owner key (CONTRACT.md, "Board" 5.2):
`v=dap/3`, `rev_seq=<n>`, and `revoked=<jti>,...` entries of 7 ids each. Listed in [`SYSTEM.md`](../SYSTEM.md).

## Value 1: the revoked ids

1. Source: the writer's state: the Mac's Keychain item `revocations` (`{"rev_seq","timestamp_us","revoked":{jti:
   exp}}`, `cli/store.go:18`) or the issuer's rows (`passes.revoked_at`, `imported_passes`, `imported_revocations`).
2. How obtained by a device: `GET` from every gateway every 300 s; the newest verified record is taken only if newer
   than the one held, and written to `owner-record.txt` before use (`node/revocations.go:60`).
3. Derivation: every revoked pass whose expiry is later than now − 86,400 s (`cli/owner.go:608`;
   `supabase/migrations/20261128225818_issuer_review_fixes.sql:81-88`), sorted; 7 per entry (`records/records.go:90`).
4. Where used: check 3, `token revoked` (`node/node.go:271`); the read-back of the writer.
5. Fallback when missing: a device with no record knows no revocation and takes every unexpired pass; a device
   holds its last record on disk and re-announces it hourly, so the record survives while any device is online.
6. Known hardcodes: 24 ids, 16 for users (`supabase/functions/issuer/lib.ts:22`, the SQL constants); local mode
   computes the fit from the 1000-byte packet instead.

## Value 2: the timestamp

1. Source: the writer's clock, in microseconds; it is the BEP44 `seq` (CONTRACT.md, "Board" 1).
2. Derivation: max(now in µs, the last one written + 1) (`cli/owner.go:483`;
   `greatest(v_now_us, timestamp_us + 1)` in `revoke_and_next`).
3. Where used: the only thing a device compares (`node/revocations.go:60`); each writer's floor (one writer per
   owner key, decision [0015](../decisions/0015-one-writer-of-the-owner-record.md)).
4. Fallback: none; a writer refuses to write below a record it sees on the board.

## Value 3: `rev_seq`

1. Source: the writer's counter, + 1 per revoke; `import` sets the issuer's to the Mac's when the Mac's is newer.
2. Where used: the read-back compares it (`cli/owner.go:503`); no device compares it (review round 2, "Checked" 4).

## Not covered here

1. How full the list may get: [`load/board.md`](../load/board.md).
