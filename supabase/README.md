# The pass issuer on Supabase

One Supabase project holds the owner key and issues passes by the owner's rules
([`docs/design/supabase-issuer.md`](../docs/design/supabase-issuer.md)). What is here:

1. [`migrations/`](migrations): [`20261128215654_issuer.sql`](migrations/20261128215654_issuer.sql) (the tables, row
   level security on with no policies, and the SQL functions the issuer calls, each one transaction with its audit
   row) and [`20261128225818_issuer_review_fixes.sql`](migrations/20261128225818_issuer_review_fixes.sql) (design §3.8:
   room in the owner record kept for the owner, the Mac's passes in `imported_passes`, import bounds).
2. [`config.toml`](config.toml): Auth (no public sign-up, email and password for users the owner creates, GitHub on
   and Google present but off, TOTP for the second factor, the CLI's login redirect) and the function `issuer` with
   `verify_jwt = true`.
3. [`functions/issuer/`](functions/issuer): the Edge Function. `index.ts` (the entry point, the only file using Deno
   APIs), `handlers.ts` (the HTTP contract of design §3.3), `deps.ts` (Auth and PostgREST over `fetch`), `lib.ts`
   (signed blobs, the owner record, the board packet; no I/O). Tests: `node --test supabase/functions/issuer/*.test.ts`
   (Node 26); `lib.test.ts` compares every vector of `testdata/vectors.json`, which `go test ./internal/issuervectors`
   makes from the Go packages.

## The owner's one-time setup

Run from the repository root with Supabase CLI 3.4 or later (`supabase --version`). Each `push`, `deploy` and `set`
shows what it changes and asks before writing. The order matters in two places: the owner's second factor comes right
after his user exists (step 7), and the Mac's state is imported before any rule exists (step 9).

1. Create the project: <https://supabase.com/dashboard>, New project, free plan. Turn on a second factor for the
   Supabase account: whoever controls the project can sign any pass. In Project Settings, API Keys, check that a
   publishable key and a secret key named `default` exist (the function reads the secret one; the CLI sends the
   publishable one as `DEVICE_ACCESS_ISSUER_KEY`).
2. Link the repository to it: `supabase login`, then `supabase link --project-ref <ref>` (the ref is in the project
   URL, `https://<ref>.supabase.co`).
3. Create the tables: `supabase db push --remote`. Without `--remote` CLI 3.4 pushes to a local database. It applies
   every file of `migrations/` that the project has not run yet, in name order.
4. The GitHub OAuth app, which `device-access login` (GitHub by default) signs in through:
   1. On GitHub: Settings, Developer settings, OAuth Apps, New OAuth App (<https://github.com/settings/applications/new>).
      Application name: any (users see it on GitHub's consent page). Homepage URL: `https://<ref>.supabase.co`.
      Authorization callback URL: `https://<ref>.supabase.co/auth/v1/callback` (Supabase Auth's, not the CLI's: Auth
      sends the browser on to the CLI's `http://127.0.0.1:53682/callback` itself). Register application, then
      Generate a new client secret.
   2. In the shell that runs step 5, export the two values `config.toml` reads, the secret from a prompt so it is in
      no file and no shell history:

      ```sh
      export SUPABASE_AUTH_EXTERNAL_GITHUB_CLIENT_ID='<client id>'
      read -rs SUPABASE_AUTH_EXTERNAL_GITHUB_SECRET && export SUPABASE_AUTH_EXTERNAL_GITHUB_SECRET
      ```

   3. `config.toml` already has `[auth.external.github] enabled = true`; step 5 pushes it. Without an OAuth app (only
      `login --password` users), set it to `enabled = false` before step 5. Google is the same with a Google OAuth
      client (callback URL the same), the variables `SUPABASE_AUTH_EXTERNAL_GOOGLE_CLIENT_ID` and
      `SUPABASE_AUTH_EXTERNAL_GOOGLE_SECRET`, and `[auth.external.google] enabled = true`.
5. Push the Auth settings: `supabase config push`. It pushes only the keys `config.toml` declares (providers, TOTP on,
   the redirect URL, sign-up off). Run it again after any change to `[auth]`, with the step 4 variables exported.
6. Deploy the function: `supabase functions deploy issuer`.
7. Create the owner and give him a second factor at once:
   1. Authentication, Users, Add user, Create new user, with email, password and Auto Confirm User. Copy his id (a
      uuid).
   2. On the owner's Mac, in issuer mode (`DEVICE_ACCESS_ISSUER`, `DEVICE_ACCESS_ISSUER_KEY`,
      [`docs/issuer.md`](../docs/issuer.md)): `device-access login --password --email <owner email>`, then
      `device-access mfa enroll` (scan the
      otpauth URI or type the secret into an authenticator app, then give one code), then `device-access login
      --password --email <owner email>` again: it asks the code, and the stored session is `aal2`. Every owner command
      (`approve`, `add`, `enroll`, `pass`, `import`, `revoke` of another user's pass) needs that session; with an `aal1`
      one the issuer answers 403 "the owner's commands need a second factor: run device-access mfa enroll, then log in
      again". A refreshed access token keeps `aal2` (Auth computes `aal` from the session at every token); when the
      refresh fails, log in again.
   3. Why at once: while a user has no verified factor, Auth lets any session of his enroll one, so whoever learns the
      owner's password before step 7.2 could add his own factor and reach `aal2`. Once a verified factor exists,
      enrolling another needs `aal2` (Supabase Auth, `internal/api/mfa.go`: "AAL2 required to enroll a new factor").
8. Set the function's secrets from a pipe, so no value is printed or stands in a file or a process argument. For a
   test project, a fresh owner key:

   ```sh
   { printf 'OWNER_SEED=%s\n' "$(python3 -c 'import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode())')"; printf 'ISSUER_ADMINS=%s\n' '<owner user id>'; printf 'PKARR_GATEWAYS=%s\n' 'https://pkarr.pubky.app,https://relay.pkarr.org'; } | supabase secrets set --env-file /dev/stdin --yes
   ```

   For the real owner key, the Keychain item instead of the fresh one:
   `"$(security find-generic-password -s device-access -a owner-key -w)"`. `--yes` is needed because the pipe takes
   stdin, so the CLI cannot ask. Check with `supabase secrets list` (names and digests only).
9. Moving an owner key that already signed records (the real Jetson), before any rule exists: on the owner's Mac,
   `device-access import`. It sends the Mac's `revocations` (the last owner record: `rev_seq`, `timestamp_us`, the
   revoked passes) and its `passes` (every pass the Mac granted), never the owner key. The issuer then lists the
   Mac's revoked passes, continues above the Mac's last timestamp, and keeps the Mac's granted passes as imported
   passes that only the owner revokes (`device-access revoke <jti>` at `aal2`).
   1. Why before any rule: a user with a rule can revoke his own pass, and that would be the issuer's first owner
      record. The issuer reads the board before every revoke and refuses with 409 "the board holds an owner record
      newer than the issuer's (timestamp <t>): import the state of the Mac that published it with device-access
      import" while the Mac's last record is newer than the issuer's state, so no record that drops the Mac's
      revocations is published; but no revocation works until the import either.
   2. The import is refused, with nothing stored, when a pass id is not 32 lowercase hex or an exp is not a whole
      number of seconds within 31 days from now (400 names it), or when more than 24 revocations would be listed
      after it (409). A Mac pass that ends more than 31 days from now (`pass --days` above 31) blocks the import until
      it is within 31 days of its end.
   3. After the import, revoke only through the issuer. The Mac's local revoke (issuer mode unset) refuses once the
      board holds a record the Mac did not publish (design §3.8.2); a record the Mac publishes anyway makes the issuer
      refuse every revoke until `device-access import` runs again.
   4. The import publishes nothing: devices keep the Mac's last record until the next revoke through the issuer,
      which publishes above it and lists the Mac's revoked passes too.
   5. A pass granted on the Mac (local mode) after the import is unknown to the issuer: its revoke through the issuer
      is a 404 until `device-access import` runs again.
   6. A fresh owner key (a test project) skips this step: there is nothing to import.
10. Create the users: Authentication, Users, Add user, Create new user, with email, password and Auto Confirm User.
    Copy each user's id. Public sign-up is off, so this is the only way in; a user later signs in with GitHub or
    Google too, if that account's verified email is the same.
11. Add one rule per user: Table Editor, `rules`, Insert row: `user_id` (from step 10), `sub` (1-40 letters, digits or
    `-`, no `_`; the name devices see, `<sub>_<agent>` when the user names an agent), `devices` (e.g.
    `{jetson,pi-2}`), `kinds` (e.g. `{info,exec}`), `max_days` (1-30), `note`. A request inside the rule is granted at
    once; any other waits for `device-access approve`.
12. Register the devices: the owner's `device-access add` registers each new device (POST `/devices`). A device
    pinned before the issuer existed is registered with POST `/devices` `{"name", "key"}`, its node key from the
    owner's `known_devices`. A pass can name only a registered device (an unknown one is a 404).

One owner record lists at most 24 unexpired revoked passes. Users may fill it to 16; the last 8 are the owner's: a
user's revoke beyond 16 is refused with 409 "the revocation list has no room left for users; ask the owner to revoke".
A revoked pass stays listed until a day after it expires, so short passes (`--days 1`) keep the list short.

The audit of every grant, refusal, pending request, approval, revocation, publication (with what each gateway served
before and after), signed invite, device and import is the table `audit` (Table Editor); the function logs one line
per call (Edge Functions, issuer, Logs) with the caller's id and `aal`, without secrets, tokens or passes.

### Updating a project that ran only the first migration

`supabase db push --remote`, then `supabase functions deploy issuer` right after, then `supabase config push` with the
step 4 variables (GitHub on, TOTP). Between the first two commands, revoke and import fail loud (500) and store
nothing: the SQL functions the older function calls are retired. The owner's commands now need step 7.2 (second
factor). If a Mac published the owner record before, run step 9 before the next revoke.

## Secrets and settings the function reads

A missing one answers every call with 500 `issuer misconfigured: <NAME> is not set`.

1. `OWNER_SEED` (set by the owner): b64url without padding of the 32-byte Ed25519 owner seed, the same text as the
   Keychain item `owner-key`. Never logged or returned; whoever reads it can sign passes.
2. `ISSUER_ADMINS` (set by the owner): comma-separated Auth user ids of the owner. With a session at `aal2` (a second
   factor, step 7) they may call `/requests`, `/approve`, `/sign-invite`, `/devices`, `/import`, name a `sub` in
   `/pass`, revoke any pass and fill the owner record to 24; at `aal1` they are users like any other.
3. `PKARR_GATEWAYS` (set by the owner): comma-separated Pkarr gateway URLs. On revoke the issuer reads the owner
   record from every one (a verified record newer than its state is a 409; no answer from any is a 502), writes
   through every one, and reads back: one gateway that takes the record and one that serves it back are enough, unless
   one serves a newer record of another writer (409, the state stays stored; design §3.8.3).
4. `SUPABASE_URL` (given by the runtime): the project's API URL; the function calls Auth and PostgREST there.
5. `SUPABASE_SECRET_KEYS` (given by the runtime): JSON of the project's secret keys; the function uses `default` as
   `apikey` toward PostgREST (role service_role, which alone reaches the tables) and Auth. Secret names that start with
   `SUPABASE_` are reserved, so these two cannot be set by hand.

The OAuth providers read `SUPABASE_AUTH_EXTERNAL_GITHUB_CLIENT_ID`, `SUPABASE_AUTH_EXTERNAL_GITHUB_SECRET` (GitHub
is on) and `SUPABASE_AUTH_EXTERNAL_GOOGLE_CLIENT_ID`, `SUPABASE_AUTH_EXTERNAL_GOOGLE_SECRET` (once Google is
`enabled = true`) from the shell at `supabase config push` (step 4).
