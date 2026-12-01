# 0014. The owner's routes need a second factor (aal2)

Status: accepted on 2026-11-28 after the first review (issuer design §3.8.4, "binding").

## Context

1. Whoever reaches an admin session of the issuer can sign any pass, and an `exec` pass is root (issuer design §5.1).
2. Supabase Auth puts the assurance level in the access token's claim `aal`; with a verified TOTP factor a login
   becomes `aal2`, and a refreshed token keeps it ([`supabase/README.md`](../../supabase/README.md) step 7.2).

## Options

1. Admin by user id alone (`ISSUER_ADMINS`).
2. Admin by user id and `aal2` for `/requests`, `/approve`, `/sign-invite`, `/devices`, `/import`, `/pass` with
   `sub`, and `/revoke` of another's pass; a user's own routes stay at `aal1`.

## Decision

Option 2. The function reads `aal` only after Auth took the token, and the token's `sub` must be the user's id
(`supabase/functions/issuer/handlers.ts:248`, `:233`).

## Consequences

1. The owner enrolls a TOTP factor right after his user exists: until a verified factor exists, any session of his
   may enroll one (`supabase/README.md` step 7.3).
2. `device-access mfa enroll` prints the factor's otpauth URI and asks one code; `login` asks the code (`cli/mfa.go`).

## Rejected alternatives

1. Option 1: a stolen password, or a stolen GitHub account with the same email, is the owner key. Revisit never.
2. A second factor for every user: users' own routes give only passes inside the owner's rule. Revisit if users'
   rules grow to many devices (proposed here).

## Confirmation

`handlers.test.ts:730`, `:763`, `:778`; live I8 in runs 3 and 4 (an aal1 owner refused 403, then aal2 works).
