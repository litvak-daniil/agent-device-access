# The pass issuer on Supabase

One Supabase project holds the owner key and issues passes by the owner's rules. How a group uses it:
[`docs/issuer.md`](../docs/issuer.md); the design:
[`docs/design/supabase-issuer.md`](../docs/design/supabase-issuer.md).

1. [`migrations/`](migrations): the tables (row level security on, no policies) and the SQL functions the issuer
   calls, applied in name order; each file's header says what it changes.
   [`tests/issuer_rules_test.sql`](tests/issuer_rules_test.sql): their scenarios in pgTAP (`supabase test db`,
   [`CONTRIBUTING.md`](../CONTRIBUTING.md)).
2. [`config.toml`](config.toml): Auth (no public sign-up; Google on, GitHub off; email and password; TOTP; the CLI's
   login redirect) and the function `issuer` with `verify_jwt = true`.
3. [`functions/issuer/`](functions/issuer): the Edge Function. `index.ts` (the entry point, the only Deno code),
   `handlers.ts` (the HTTP routes), `deps.ts` (Auth and PostgREST over `fetch`), `lib.ts` (the signed formats, no I/O).
   Tests: `node --test supabase/functions/issuer/*.test.ts` (Node 26).

## The owner's one-time setup

From the repository root, with Supabase CLI 3.4 or later. Each `push`, `deploy` and `set` shows what it changes and
asks first.

1. Create the project at <https://supabase.com/dashboard> (the free plan is enough) and turn on a second factor for
   the Supabase account: whoever controls the project can sign any pass. Under Project Settings, API Keys, check that
   a publishable key and a secret key named `default` exist.
2. `supabase login`, then `supabase link --project-ref <ref>` (the ref is in `https://<ref>.supabase.co`).
3. `supabase db push --remote` creates the tables (without `--remote` the CLI pushes to a local database).
4. The OAuth client for `device-access login`. Its redirect URI is `https://<ref>.supabase.co/auth/v1/callback`.
   1. Google: in the Google Cloud console (<https://console.cloud.google.com>), APIs & Services, OAuth consent screen:
      user type External, scopes `openid`, `email`, `profile`. While the app is in Testing, only the accounts under
      Test users can sign in: list the members there or publish the app. Then Credentials, OAuth client ID, type Web
      application, with the redirect URI above.
   2. In the shell of step 5, export what `config.toml` reads, the secret from a prompt:

      ```sh
      export SUPABASE_AUTH_EXTERNAL_GOOGLE_CLIENT_ID='<client id>'
      read -rs SUPABASE_AUTH_EXTERNAL_GOOGLE_SECRET && export SUPABASE_AUTH_EXTERNAL_GOOGLE_SECRET
      ```

   3. GitHub is optional: a GitHub OAuth App with the callback above, `[auth.external.github] enabled = true` in
      `config.toml`, and `SUPABASE_AUTH_EXTERNAL_GITHUB_CLIENT_ID` and `SUPABASE_AUTH_EXTERNAL_GITHUB_SECRET` exported.
5. `supabase config push` pushes the Auth settings. Run it again after any change to `[auth]`, with step 4's
   variables exported.
6. `supabase functions deploy issuer`.
7. Create the owner: Authentication, Users, Add user, with his email, a password and Auto Confirm User; copy his id for
   step 8. A second factor is optional ([`docs/issuer.md`](../docs/issuer.md), "Owner, once per group" 3); if he
   wants one, enroll it before anyone else could learn his password.
8. Set the function's secrets from a pipe, so no value is printed or kept in a file. For a test project, a fresh
   owner key:

   ```sh
   { printf 'OWNER_SEED=%s\n' "$(python3 -c 'import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode())')"; printf 'ISSUER_ADMINS=%s\n' '<owner user id>'; printf 'PKARR_GATEWAYS=%s\n' 'https://pkarr.pubky.app,https://relay.pkarr.org'; } | supabase secrets set --env-file /dev/stdin --yes
   ```

   For the owner key of a Mac, the Keychain item instead of the fresh one:
   `"$(security find-generic-password -s device-access -a owner-key -w)"`. `supabase secrets list` shows names and
   digests only.
9. An owner key that already signed records: before the first member, on the owner's computer, `device-access login
   <sign-in link>` (the link is `https://<ref>.supabase.co#<publishable key>`), then `device-access import`. It sends
   the last owner record and the ledger of granted passes, never the owner key, and publishes nothing.
   1. Until then the issuer refuses every revoke (409) while the board holds a newer owner record than its own.
   2. The import is refused, with nothing stored, for a pass that ends more than 31 days from now or more than 24
      revocations listed.
   3. After it, revoke only through the issuer. A pass granted locally afterwards is unknown to the issuer until
      `device-access import` runs again.
   4. A fresh owner key skips this step.
10. The members: `device-access member add <email>` and `device-access link` ([`docs/issuer.md`](../docs/issuer.md),
    "Owner, once per person"). A device pinned before the issuer existed is registered with `POST /devices`
    `{"name", "key"}`, its node key from the owner's `known_devices`; `add` registers each new one.

Revocations and their room in the owner record: [`docs/issuer.md`](../docs/issuer.md), "Revoke". Every grant,
refusal, revocation, publication, invite, device and member change, and import is a row of the table `audit`; the
function logs one line per call with the caller's id and `aal`, without secrets, tokens, passes or emails. How long to
keep rows: [`docs/issuer.md`](../docs/issuer.md), "What the issuer keeps about a member" 6.

### Updating a project of v0.8.0 to passes by rule only

In this order, right after each other:

1. In the SQL editor, `select node_key, count(*) from public.devices group by 1 having count(*) > 1` must return no
   row, or the migration stops on its unique index and applies nothing.
2. `supabase db push --remote` applies `20261201200000_issuer_rules_only.sql`.
3. `supabase functions deploy issuer`. Between steps 2 and 3 the old function grants no pass and answers member
   remove with 500; add no device then. Nothing is granted wrongly.

No secret and no Auth setting changes. A member's CLI of v0.8.0 keeps working; a request outside the rule then exits 1.

Rollback: a new migration that restores the old SQL functions (`issuer_request`, `issuer_approve`, `issuer_pending`
from `20261128215654_issuer.sql`, `issuer_grant` with `p_request_id` from `20261130120000_issuer_live_pass_cap.sql`,
`issuer_member_remove(uuid, uuid)` from `20261201120000_issuer_lab_members.sql`), then `supabase functions deploy
issuer` from v0.8.0. The old function alone keeps failing as in step 3.

### Updating a project of v0.9.0

1. `supabase db push --remote` applies `20261202120000_issuer_retired_keys.sql`.
2. `supabase functions deploy issuer`.

No secret changes. The v0.9.0 function runs on the new schema, between the steps and after a rollback to it; there
members still revoke their own passes. A CLI of v0.9.0 keeps working; its `logout` gets 403 from the new function,
deletes its passes all the same and exits 1.

## Secrets and settings the function reads

A missing one answers every call with 500 `issuer misconfigured: <NAME> is not set`.

1. `OWNER_SEED`: b64url without padding of the 32-byte Ed25519 owner seed, the same text as the Keychain item
   `owner-key`. Never logged or returned; whoever reads it can sign passes.
2. `ISSUER_ADMINS`: comma-separated Auth user ids of the owner. They may call the owner's routes, name any `sub` in
   `/pass` and revoke any pass; with a verified second factor, only from a session that used it.
3. `PKARR_GATEWAYS`: comma-separated Pkarr gateway URLs, read before and after every revoke and written by it.
4. `SUPABASE_URL` (given by the runtime): the project's API URL.
5. `SUPABASE_SECRET_KEYS` (given by the runtime): the project's secret keys as JSON; the function uses `default`
   toward PostgREST and Auth's admin API. Names starting with `SUPABASE_` are reserved, so these two cannot be set by
   hand.
