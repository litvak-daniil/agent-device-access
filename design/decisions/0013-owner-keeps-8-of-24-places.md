# 0013. Users may fill the revocation list to 16 of 24; 8 places stay the owner's

Status: accepted on 2026-11-28 after the first review (issuer design §3.8.1, "binding"); open half:
[`OPEN.md`](../OPEN.md) item 1.

## Context

1. One owner record holds at most 24 unexpired revoked passes (`supabase/functions/issuer/lib.test.ts:126`), and a
   revoked pass stays listed until its expiry plus one day.
2. In issuer mode a user may revoke her own passes; the first review found that users could fill the list and leave
   the owner unable to revoke (issuer design §3.8.1, "finding 1").

## Options

1. One list for all, first come first served.
2. A split: a user's revoke is refused with 409 "ask the owner to revoke" when the list would exceed 16; the owner's
   may fill it to 24; `/import` counts against the same 24.
3. Option 2 plus a cap on each user's live passes (the first review's proposal).

## Decision

Option 2 (`supabase/migrations/20261128225818_issuer_review_fixes.sql:59-60`, `:71`, `:89-91`). Nothing listed is
dropped before its expiry plus one day.

## Consequences

1. With passes of one day, users together may revoke about 8 a day before the 409 (review round 2, NOTE 1).
2. A stolen user session can still draw more live passes than the owner can revoke (review round 2, B1;
   [`load/board.md`](../load/board.md), Break point 3).

## Rejected alternatives

1. Option 1: the owner could be locked out of his own revocations by users. Revisit never.
2. Option 3: not taken in §3.8.1. Revisit now: review round 2 proves the gap with a probe and proposes K ≤ 8
   ([`OPEN.md`](../OPEN.md) item 1).

## Confirmation

`handlers.test.ts:574` (16 user revokes fit, the 17th refused, the owner's fit to 24);
`supabase/functions/issuer/migrations.test.ts:36`.
