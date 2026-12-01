---
scenario: import-owner-key
users: [lab-device-owner]
modules: [cli, issuer]
---
# Move the owner key to the issuer

Status: draft of 2026-11-29. A scenario of [`FLOW.md`](../FLOW.md), once per owner key: the owner key that already
signed passes and owner records moves into the issuer with no change on any device. Sources:
[`supabase/README.md`](../../supabase/README.md), "The owner's one-time setup"; issuer design §3.8.2, §3.8.5, §5.2;
`cli/owner.go` `importLedger` (:540), `supabase/functions/issuer/handlers.ts` `importRoute` (:693).

## Actors

1. The owner ([`lab-device-owner`](../users/lab-device-owner.md)), at his Mac and in the hosting dashboard.
2. Supabase (external system, [`SYSTEM.md`](../SYSTEM.md)).

## Steps

1. The owner creates the project on the free plan and applies the tables, the Auth settings and the function
   (setup steps 1 to 6) → `issuer`
2. The owner creates his own user and gives it a TOTP factor at once: `login --password`, `mfa enroll`, `login`
   again, so the stored session is aal2 (setup step 7) → `cli`
3. The owner sets the function's secrets from a pipe: the owner seed read from the Keychain, his user id as the
   admin, the gateways (setup step 8) → `issuer`
4. Before any rule exists, the owner runs `import` on the Mac: it sends the last owner record's state, the revoked
   passes and the ledger of granted passes, never the owner key → `cli`
5. The issuer continues above the Mac's timestamp, lists the Mac's revoked passes and keeps the Mac's passes as
   imported passes that only the owner revokes (`supabase/migrations/20261128225818_issuer_review_fixes.sql:114`)
   → `issuer`
6. The owner registers the devices pinned before the issuer (`POST /devices`) and adds a rule per user → `issuer`
7. With `DEVICE_ACCESS_ISSUER` set, every owner signing goes through the issuer and the local owner key is never
   read; devices change nothing (`cli/issuer.go:51`) → `cli`

## Extensions

2a. Someone who learns the owner's password before his factor exists could enroll a factor of his own and reach
   aal2: hence the factor at once (setup step 7.3) → `issuer`
4a. A pass id that is not 32 lowercase hex, or an expiry more than 31 days ahead: 400, nothing stored → `issuer`
4b. More than 24 revoked passes would be listed after the import: 409, nothing stored → `issuer`
5a. The Mac published an owner record after the import: the issuer refuses every revoke with 409 until `import`
   runs again; devices keep the Mac's record until the next revoke through the issuer → `issuer`
7a. The Mac's local `revoke` after the move refuses a board record it did not publish → `cli`
7b. The Mac's local `pass` after the move still signs with the Keychain key, and the issuer cannot revoke that pass
   until another `import` ([`OPEN.md`](../OPEN.md) item 4) → `cli`
7c. Rollback: unset `DEVICE_ACCESS_ISSUER`; the Keychain copy of the owner key stays until the owner removes it
   (design §5.2) → `cli`

## Frequency and target

1. Once per owner key, and again after any owner record the Mac published later.
2. Target: the first revoke through the issuer lists every pass the Mac revoked and sits above the Mac's last
   timestamp. Calls: [`load/supabase.md`](../load/supabase.md); the list's room: [`load/board.md`](../load/board.md).

## Live test on a stand

1. Given a fresh test project with a Mac state of rev_seq 0, timestamp 1 and one granted pass J, when `import` runs,
   then `imported_passes` holds J, A's revoke of J is 404 and the owner's revoke of J publishes (I9, runs 3 and 4).
2. Given the owner at aal1, when he runs an owner command, then 403; after the factor, it works (I8).
4b. Given 25 listed revocations, when `import` runs, then 409 and nothing stored (`handlers.test.ts:822`, no live run).

## Only production shows

1. The import of the real owner key and its real ledger: not done yet; the live runs used a test owner key.
