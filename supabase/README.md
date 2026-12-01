# The pass issuer on Supabase

One Supabase project holds the owner key and issues passes by the owner's rules
([`docs/design/supabase-issuer.md`](../docs/design/supabase-issuer.md)); how a group uses it:
[`docs/issuer.md`](../docs/issuer.md). What is here:

1. [`migrations/`](migrations), applied in name order: [`20261128215654_issuer.sql`](migrations/20261128215654_issuer.sql)
   (the tables, row level security on with no policies, and the SQL functions the issuer calls, each one transaction
   with its audit row); [`20261128225818_issuer_review_fixes.sql`](migrations/20261128225818_issuer_review_fixes.sql)
   (design §3.8: room in the owner record kept for the owner, the Mac's passes in `imported_passes`, import bounds);
   [`20261130120000_issuer_live_pass_cap.sql`](migrations/20261130120000_issuer_live_pass_cap.sql) (§3.9: at most 8
   live passes per user); [`20261201120000_issuer_lab_members.sql`](migrations/20261201120000_issuer_lab_members.sql)
   (§3.11: members from the command line, a rule of every device, members who add devices, removing a member or a
   device); [`20261201200000_issuer_rules_only.sql`](migrations/20261201200000_issuer_rules_only.sql) (§3.12: passes
   only by rule, the approvals dropped; the grant checks the rule again; 16 places for revokes and 8 for member remove;
   member remove in two steps; a narrowed rule revokes what it no longer covers; one node key per device, at most 64).
   [`tests/issuer_rules_test.sql`](tests/issuer_rules_test.sql): the SQL functions' scenarios on a real Postgres
   (pgTAP, `supabase test db`; CONTRIBUTING.md).
2. [`config.toml`](config.toml): Auth (no public sign-up; Google on, the default of `device-access login`; GitHub off;
   email and password for users that have one; TOTP for the optional second factor; the CLI's login redirect) and the
   function `issuer` with `verify_jwt = true`.
3. [`functions/issuer/`](functions/issuer): the Edge Function. `index.ts` (the entry point, the only file using Deno
   APIs), `handlers.ts` (the HTTP contract of design §3.3), `deps.ts` (Auth and PostgREST over `fetch`), `lib.ts`
   (signed blobs, the owner record, the board packet; no I/O). Tests: `node --test supabase/functions/issuer/*.test.ts`
   (Node 26); `lib.test.ts` compares every vector of `testdata/vectors.json`, which `go test ./internal/issuervectors`
   makes from the Go packages.

## The owner's one-time setup

Run from the repository root with Supabase CLI 3.4 or later (`supabase --version`). Each `push`, `deploy` and `set`
shows what it changes and asks before writing. The Mac's state is imported before the first member (step 9).

1. Create the project: <https://supabase.com/dashboard>, New project, free plan. Turn on a second factor for the
   Supabase account: whoever controls the project can sign any pass. In Project Settings, API Keys, check that a
   publishable key and a secret key named `default` exist (the function reads the secret one; the sign-in link carries the
   publishable one).
2. Link the repository to it: `supabase login`, then `supabase link --project-ref <ref>` (the ref is in the project
   URL, `https://<ref>.supabase.co`).
3. Create the tables: `supabase db push --remote`. Without `--remote` CLI 3.4 pushes to a local database. It applies
   every file of `migrations/` that the project has not run yet, in name order.
4. The OAuth client `device-access login` signs in through. It sends the browser back to Supabase Auth's own
   callback, `https://<ref>.supabase.co/auth/v1/callback` (the project URL plus `/auth/v1/callback`; the dashboard
   shows the same under Authentication, Sign In / Providers, Google, "Callback URL"); Auth then sends it on to the
   CLI's `http://127.0.0.1:53682/callback` itself.
   1. Google (the default): in the Google Cloud console (<https://console.cloud.google.com>), a project of your own,
      APIs & Services: OAuth consent screen, user type External, the scopes `openid`, `email` and `profile`; while its
      publishing status is Testing, only the Google accounts listed under Test users can sign in, so list the
      members' addresses there or publish the app. Then Credentials, Create credentials, OAuth client ID, application
      type Web application, Authorized redirect URIs: the callback above. Copy the client ID and the client secret.
   2. In the shell that runs step 5, export the values `config.toml` reads, the secret from a prompt so it is in no
      file and no shell history:

      ```sh
      export SUPABASE_AUTH_EXTERNAL_GOOGLE_CLIENT_ID='<client id>'
      read -rs SUPABASE_AUTH_EXTERNAL_GOOGLE_SECRET && export SUPABASE_AUTH_EXTERNAL_GOOGLE_SECRET
      ```

   3. GitHub is optional and off in `config.toml` (`login --provider github`): Settings, Developer settings, OAuth
      Apps, New OAuth App (<https://github.com/settings/applications/new>); Homepage URL `https://<ref>.supabase.co`,
      Authorization callback URL the callback above; Register application, then Generate a new client secret. Set
      `[auth.external.github] enabled = true` and export `SUPABASE_AUTH_EXTERNAL_GITHUB_CLIENT_ID` and
      `SUPABASE_AUTH_EXTERNAL_GITHUB_SECRET` the same way.

5. Push the Auth settings: `supabase config push`. It pushes only the keys `config.toml` declares (the providers, TOTP
   on, the redirect URL, sign-up off). Run it again after any change to `[auth]`, with the step 4 variables exported.
6. Deploy the function: `supabase functions deploy issuer`.
7. Create the owner: Authentication, Users, Add user, Create new user, with his email, a password and Auto Confirm User.
   Copy his id (a uuid) for step 8's `ISSUER_ADMINS`. He signs in with Google under that email, or with
   `login --password`. A second factor is optional ([`docs/issuer.md`](../docs/issuer.md), "Owner, once per group" 3):
   once he enrolls one, the issuer takes his commands only from a session that used it. If he enrolls one, do it before
   anyone else could learn his password: while a user has no verified factor, Auth lets any session of his enroll one,
   which would lock him out of his own commands until the factor is deleted in the dashboard (Authentication, Users);
   once a verified factor exists, enrolling another needs `aal2` (Supabase Auth, `internal/api/mfa.go`: "AAL2 required
   to enroll a new factor").
8. Set the function's secrets from a pipe, so no value is printed or stands in a file or a process argument. For a
   test project, a fresh owner key:

   ```sh
   { printf 'OWNER_SEED=%s\n' "$(python3 -c 'import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode())')"; printf 'ISSUER_ADMINS=%s\n' '<owner user id>'; printf 'PKARR_GATEWAYS=%s\n' 'https://pkarr.pubky.app,https://relay.pkarr.org'; } | supabase secrets set --env-file /dev/stdin --yes
   ```

   For the real owner key, the Keychain item instead of the fresh one:
   `"$(security find-generic-password -s device-access -a owner-key -w)"`. `--yes` is needed because the pipe takes
   stdin, so the CLI cannot ask. Check with `supabase secrets list` (names and digests only).
9. Moving an owner key that already signed records (the real Jetson), before the first member: on the owner's Mac,
   logged in (`device-access login <sign-in link>`, the link being `https://<ref>.supabase.co#<publishable key>`),
   `device-access import`. It sends the Mac's `revocations` (the last owner record: `rev_seq`, `timestamp_us`, the
   revoked passes) and its `passes` (every pass the Mac granted), never the owner key. The issuer then lists the
   Mac's revoked passes, continues above the Mac's last timestamp, and keeps the Mac's granted passes as imported
   passes that only the owner revokes.
   1. Why before the first member: a member can revoke his own pass, and that would be the issuer's first owner record.
      The issuer reads the board before every revoke and refuses with 409 "the board holds an owner record newer than
      the issuer's (timestamp <t>): import the state of the Mac that published it with device-access import" while the
      Mac's last record is newer than the issuer's state, so no record that drops the Mac's revocations is published;
      but no revocation works until the import either.
   2. The import is refused, with nothing stored, when a pass id is not 32 lowercase hex or an exp is not a whole
      number of seconds within 31 days from now (400 names it), or when more than 24 revocations would be listed
      after it (409). A Mac pass that ends more than 31 days from now (`pass --days` above 31) blocks the import until
      it is within 31 days of its end.
   3. After the import, revoke only through the issuer. The Mac's local revoke (no issuer configured) refuses once the
      board holds a record the Mac did not publish (design §3.8.2); a record the Mac publishes anyway makes the issuer
      refuse every revoke until `device-access import` runs again.
   4. The import publishes nothing: devices keep the Mac's last record until the next revoke through the issuer,
      which publishes above it and lists the Mac's revoked passes too.
   5. A pass granted on the Mac (local mode) after the import is unknown to the issuer: its revoke through the issuer
      is a 404 until `device-access import` runs again.
   6. A fresh owner key (a test project) skips this step: there is nothing to import.
10. The members: `device-access member add <email>` per person, and `device-access link` for the line to give them
    ([`docs/issuer.md`](../docs/issuer.md), "Owner, once per person"). Public sign-up is off, so this is the only way
    in. A device pinned before the issuer existed is registered with POST `/devices` `{"name", "key"}`, its node key
    from the owner's `known_devices`; `device-access add` registers each new one. A pass names only a registered
    device.

One owner record lists at most 24 unexpired revoked passes. Every revoke that adds a pass (a user's own, `logout`, the
owner's revoke of one pass, a narrowed `member add`) and the import stop at 16, with 409 "the owner record has no room
for this revoke: ..."; the last 8 are for `member remove` only, so one member remove always has room for a member's 8
live passes (design §3.12.3). A revoked pass stays listed until a day after it expires, so short passes
(`--days 1`) keep the list short.

The audit of every grant, refusal, revocation, publication (with what each gateway served before and after), signed
invite, device added or removed, member added or removed, and import is the table `audit` (Table Editor); the
function logs one line per call (Edge Functions, issuer, Logs) with the caller's id and `aal`, without secrets, tokens,
passes or emails. Nothing deletes `audit` or `passes` rows by itself: how long to keep them is the owner's
([`docs/issuer.md`](../docs/issuer.md), "What the issuer keeps about a member" 6).

### Updating a project of v0.8.0 to passes by rule only

In this order, right after each other (the migration's header says why):

1. Check that no two devices share a node key, or the migration stops on its unique index and applies nothing:
   `select node_key, count(*) from public.devices group by 1 having count(*) > 1` in the SQL editor returns no row.
2. `supabase db push --remote` applies `20261201200000_issuer_rules_only.sql`: it drops the approval functions, keeps
   the table `requests` as it is with a comment that it is unused (its rows are history; a later release drops it),
   adds `via` and `email` to `passes` (filled from the audit's grant rows and from Auth), a unique index on
   `devices.node_key`, and replaces the grant, revoke, import, member and device functions.
3. `supabase functions deploy issuer`. Between steps 2 and 3 the function of v0.8.0 grants no pass (500: the grant it
   calls is gone), answers `/requests`, `/approve` and member remove with 500, and takes a device refusal for done (add
   no device in that minute); revoke, import and member add work. Nothing is granted wrongly.
4. No secret and no Auth setting changes. Members may keep their CLI of v0.8.0 (a request outside the rule then exits 1
   with the issuer's 403 instead of a request id); the new CLI also checks a pass before every order.

Rollback: the function of v0.8.0 needs its old SQL functions back first, in a new migration (`issuer_request`,
`issuer_approve`, `issuer_pending` from `20261128215654_issuer.sql`, `issuer_grant` with `p_request_id` from
`20261130120000_issuer_live_pass_cap.sql`, `issuer_member_remove(uuid, uuid)` from
`20261201120000_issuer_lab_members.sql`; the table `requests` is still there); then `supabase functions deploy issuer`
from v0.8.0. Redeploying the old function alone leaves it failing as in step 3. A pass granted in between keeps
working either way.

### Updating a project of v0.4.0 to the member flow

In this order; between the steps everything that worked keeps working:

1. `supabase db push --remote` applies `20261201120000_issuer_lab_members.sql`: a column `may_add_devices` (default
   false) and the devices `{*}` on `rules`, a column `added_by` on `devices`, three audit actions and six functions;
   no row changes. The function of v0.4.0 runs on it unchanged (the migration's header says why).
2. `supabase functions deploy issuer`. Before step 1 the new function fails every call that reads a rule (500): the
   column `may_add_devices` is missing.
3. The Google client of step 4, then `supabase config push` with its two variables exported. Until then `login`
   needs `--password`.
4. No secret changes. The owner's commands no longer need the second factor unless he has a verified one.

Rollback: `supabase functions deploy issuer` from the previous release; the schema of step 1 serves it. Undoing the
schema itself is in the migration's header.

### Updating a project that ran only the first migration

`supabase db push --remote`, then `supabase functions deploy issuer` right after, then `supabase config push` with the
step 4 variables. Between the first two commands, revoke and import fail loud (500) and store nothing: the SQL
functions the older function calls are retired. If a Mac published the owner record before, run step 9 before the
next revoke.

## Secrets and settings the function reads

A missing one answers every call with 500 `issuer misconfigured: <NAME> is not set`.

1. `OWNER_SEED` (set by the owner): b64url without padding of the 32-byte Ed25519 owner seed, the same text as the
   Keychain item `owner-key`. Never logged or returned; whoever reads it can sign passes.
2. `ISSUER_ADMINS` (set by the owner): comma-separated Auth user ids of the owner. They may call `/import`,
   `/members`, `/member-add`, `/member-remove`, `/sign-invite`, `/devices` and `/device-remove` for any device, name a
   `sub` in `/pass` and revoke any pass. A bad entry is a 500 that names its place, not its text. An admin with a verified
   second factor does so only from a session that used it (`aal2`); at `aal1` he is then a user like any other.
3. `PKARR_GATEWAYS` (set by the owner): comma-separated Pkarr gateway URLs. On revoke the issuer reads the owner
   record from every one (a verified record newer than its state is a 409; no answer from any is a 502), writes
   through every one, and reads back: one gateway that takes the record and one that serves it back are enough, unless
   one serves a newer record of another writer (409, the state stays stored; design §3.8.3).
4. `SUPABASE_URL` (given by the runtime): the project's API URL; the function calls Auth and PostgREST there.
5. `SUPABASE_SECRET_KEYS` (given by the runtime): JSON of the project's secret keys; the function uses `default` as
   `apikey` toward PostgREST (role service_role, which alone reaches the tables) and Auth (its admin API for
   `member add`). Secret names that start with `SUPABASE_` are reserved, so these two cannot be set by hand.

Google reads `SUPABASE_AUTH_EXTERNAL_GOOGLE_CLIENT_ID` and `SUPABASE_AUTH_EXTERNAL_GOOGLE_SECRET` from the shell at
`supabase config push` (step 4); GitHub, when turned on, `SUPABASE_AUTH_EXTERNAL_GITHUB_CLIENT_ID` and
`SUPABASE_AUTH_EXTERNAL_GITHUB_SECRET`.
