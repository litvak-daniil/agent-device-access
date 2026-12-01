---
load: board
callers: [cli, issuer]
scenarios: [revoke-pass, import-owner-key]
---
# Load: the room in the owner record

Status: draft of 2026-11-29, code at 5922864. The owner record is one signed packet of at most 1000 bytes, so the
list of revoked passes is a limited resource shared by every revoke of one owner key. What a full list means for the
business stays on [`modules/issuer.md`](../modules/issuer.md) rules 5 and 6.

## Formula

R revokes a day; a revoked pass with expiry e, revoked at r, stays listed until e + 1 day.

1. Each revoke, `revoke-pass` 4: one place, kept for (e − r) + 1 day (`cli/owner.go:608`; SQL cutoff
   `supabase/migrations/20261128225818_issuer_review_fixes.sql:61`).
2. Each import, `import-owner-key` 4: one place per revoked pass of the Mac that is still within its day.
3. Places in use, by Little's law (derived): L = R × (mean remaining life at revoke + 1 day). For passes of D days
   revoked at once, L ≈ R × (D + 1).
4. A revoke of a pass listed already takes no new place and publishes again.

## Volume

1. R today: 0 revokes of a real pass on the real device (`docs/status.md`, "Security now", does not hold 5).
2. Pass length: 7 days by default for `pass` (`cli/cli.go:322`), 1 day by default for `request` (issuer design §6),
   at most 30 days in a rule (`supabase/migrations/20261128215654_issuer.sql:41`).
3. Growth: every colleague with a rule may revoke her own passes. Horizon: 12 months, assumed.

## Limit

1. 24 ids per record: 7 per TXT entry, and 25 do not fit 1000 bytes at the largest rev_seq (`records/records.go:27`,
   `supabase/functions/issuer/lib.test.ts:126`). Hard: the packet size is BEP44's.
2. Users share 16 of them; the owner's revokes may fill all 24
   (`supabase/migrations/20261128225818_issuer_review_fixes.sql:59-60`).
3. Local mode has no split: the Mac's revoke fails when the list no longer fits (`cli/owner.go:490`).

## Break point

1. Users with passes of 1 day: each place is held up to 2 days, so 16 / 2 = 8 revokes a day by all users together
   fill their share; the next user gets 409 "ask the owner" (review round 2, NOTE 1).
2. Users with passes of 30 days revoked at once: 16 / 31 ≈ 0.5 revokes a day fill it.
3. A stolen user session with a rule of `exec` and 30 days can draw a pass per `request`, with no count: after 25
   passes the owner can revoke 24, the 25th is refused, and at most 8 if users already hold their 16; the rest stay
   root on the device until they expire. The only way out is a new owner key and a new join of every device
   (review round 2, B1; [`OPEN.md`](../OPEN.md) item 1, proposed cap K ≤ 8 live passes per user).
4. On breach: the revoke is refused with nothing stored; devices keep the last list.

## Check

1. `node --test supabase/functions/issuer/handlers.test.ts` test at :574 (16 user revokes fit, the 17th is refused,
   the owner's fit to 24) and `migrations.test.ts:36`: two values of N, the difference asserted.
2. The B1 case (30 passes, 24 revocable) is shown by a probe of review round 2, not by a test in the repository.
3. In production: the `listed` count in each `revoke` audit row (`issuer_review_fixes.sql`, `revoke_and_next`).
