# The hub on Supabase

One Supabase project is the hub of [`CONTRACT.md`](../CONTRACT.md): Auth logs in the owner, the members and the devices,
Postgres keeps the members, the devices and the orders with their answers, the Edge Function `hub` signs each order with
the owner key, and Realtime rings the device's doorbell.

1. [`migrations/`](migrations): applied in name order. `20261203000000_hub.sql` makes the `hub_*` tables with their row
   level security, the RPCs `node_take`, `node_answer` and `order_ring`, the function's SQL helpers (service role
   only), the Realtime publication of `hub_orders` and the daily `pg_cron` job that deletes orders older than 7 days.
   `20261203120000_hub_review_fixes.sql`: one order per `node_take`, members found by their row, stale invites
   voided, a 5 s ring throttle, audit kept 90 days. `20261203140000_hub_limits.sql`: 60 orders per caller per minute,
   the count of invites a removal voids, and no Realtime delete of `hub_orders`. The earlier files are v3's; they stay
   as they ran.
2. [`functions/hub/`](functions/hub): `index.ts` (the entry point, the only Deno code), `handlers.ts` (the routes),
   `deps.ts` (Auth and PostgREST over `fetch`), `lib.ts` (the signed order and invite, no I/O).
3. [`config.toml`](config.toml): Auth (no public sign-up; Google; email and password; TOTP; the CLI's login redirect)
   and the function `hub` with `verify_jwt = false`.
4. Tests: `node --test supabase/functions/hub/*.test.ts` (Node 26; `testdata/vectors.json` holds an order and an
   invite signed by a test seed), [`tests/hub_test.sql`](tests/hub_test.sql) (pgTAP, `supabase test db`) and
   [`tests/hub_live.py`](tests/hub_live.py) (every route, RPC and the doorbell against a running local stack; its
   docstring says how to run it).

## The owner's one-time setup

From the repository root, with Supabase CLI 3.4 or later. Each `push`, `deploy` and `set` shows what it changes and
asks first.

1. Create the project at <https://supabase.com/dashboard> and turn on a second factor for the Supabase account: whoever
   controls the project can sign any order. Under Project Settings, API Keys, check that a publishable key and a secret
   key named `default` exist.
2. `supabase login`, then `supabase link --project-ref <ref>` (the ref is in `https://<ref>.supabase.co`).
3. `supabase db push --remote` creates the tables, the RPCs, the publication and the retention job.
4. Auth providers. Email and password are on in `config.toml`. For Google, create an OAuth client in the Google Cloud
   console (APIs & Services, Credentials, type Web application) with the redirect URI
   `https://<ref>.supabase.co/auth/v1/callback`, then export what `config.toml` reads, the secret from a prompt:
   `export SUPABASE_AUTH_EXTERNAL_GOOGLE_CLIENT_ID='<client id>'; read -rs SUPABASE_AUTH_EXTERNAL_GOOGLE_SECRET && export SUPABASE_AUTH_EXTERNAL_GOOGLE_SECRET`.
5. `supabase config push` sends the Auth settings (again after any change to `[auth]`, with step 4's variables set).
6. `supabase functions deploy hub`.
7. The owner: Authentication, Users, Add user, with his email, a password and Auto Confirm User; copy his user id. A
   TOTP factor is optional (`device-access mfa enroll`); once he has one, every call of his needs a session that used
   it.
8. The function's secrets, from a pipe so no value is printed or kept in a file, with a fresh owner key:
   `{ printf 'OWNER_SEED=%s\n' "$(python3 -c 'import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode())')"; printf 'HUB_OWNERS=%s\n' '<owner user id>'; } | supabase secrets set --env-file /dev/stdin --yes`
   1. `OWNER_SEED`: b64url without padding of the 32-byte Ed25519 seed of the owner key. Never logged or returned;
      whoever reads it can sign orders every device runs. On a project that still runs v3's function `issuer`, keep
      it (set only `HUB_OWNERS`): the issuer reads the same secret. Replace it only after
      `supabase functions delete issuer`, then join every device again.
   2. `HUB_OWNERS`: the owner's Auth user ids, comma-separated.
   3. The platform gives `SUPABASE_URL` and `SUPABASE_SECRET_KEYS`, of which the function uses `default` toward Auth
      and PostgREST.

   `supabase secrets list` shows names and digests only. A missing or malformed secret answers every call with 500
   `hub misconfigured: <what>`.

Every order granted or refused, take, answer, ring, device added, joined or removed and member added or removed is a row
of `hub_audit`, which the retention job keeps 90 days. The function logs one line per call with the caller's id and
`aal`, without tokens, passwords, blobs or emails.
