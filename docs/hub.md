# The hub: setting it up and running it

The hub is one Supabase project of the owner's, with no other server: [what it is](how-it-works.md#who-is-who).

## Set it up, once

From a clone of the repository, with the Supabase CLI 3.4 or later. Each `push`, `deploy` and `set` shows what it
changes and asks first.

1. Create the project at <https://supabase.com/dashboard>. Turn on a second factor for your Supabase account:
   whoever controls the project can run any command on every device. Under Project Settings, API Keys, check that a
   publishable key and a secret key named `default` exist; the function uses `default`.
2. `supabase login`, then `supabase link --project-ref <ref>` (the ref is in `https://<ref>.supabase.co`).
3. `supabase db push --remote` applies the migrations in `supabase/migrations`.
4. Google login: create an OAuth client in the Google Cloud console (APIs & Services, Credentials, type Web
   application) with the redirect URI `https://<ref>.supabase.co/auth/v1/callback`, then export the two variables
   `config.toml` reads, the secret from a prompt:

       export SUPABASE_AUTH_EXTERNAL_GOOGLE_CLIENT_ID='<client id>'; read -rs SUPABASE_AUTH_EXTERNAL_GOOGLE_SECRET && export SUPABASE_AUTH_EXTERNAL_GOOGLE_SECRET

5. `supabase config push` sends the Auth settings of `supabase/config.toml`: no public sign-up (the owner creates
   every login), email and password, Google, TOTP, and the CLI's login redirect `http://127.0.0.1:53682/callback`. Run
   it again, with step 4's variables set, after any change to `[auth]`.
6. `supabase functions deploy hub`. `config.toml` deploys it with `verify_jwt = false`: the function checks every
   caller with Auth itself, and a device's `POST /join` comes with no login at all.
7. Your own login: in the dashboard, Authentication, Users, Add user, with your email, a password and Auto Confirm
   User. Copy its user id.
8. The function's two secrets, from a pipe so that no value is printed or kept in a file, with a fresh owner key:

       { printf 'OWNER_SEED=%s\n' "$(python3 -c 'import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode())')"; printf 'HUB_OWNERS=%s\n' '<owner user id>'; } | supabase secrets set --env-file /dev/stdin --yes

   1. `OWNER_SEED`: the owner key, never logged or returned. Losing it means every device must join again. On a
      project that still runs v3's function `issuer`, keep it: the issuer reads the same secret. Replace it only
      after `supabase functions delete issuer`, then join every device again. What it is and who can read it:
      [CONTRACT.md](https://github.com/litvak-daniil/agent-device-access/blob/main/CONTRACT.md#parties-and-keys),
      [SECURITY.md](https://github.com/litvak-daniil/agent-device-access/blob/main/SECURITY.md#who-holds-what).
   2. `HUB_OWNERS`: the owners' user ids, comma-separated.
   3. The platform adds `SUPABASE_URL` and `SUPABASE_SECRET_KEYS`. `supabase secrets list` shows names and digests
      only. A missing or malformed secret answers every call with 500 `hub misconfigured: <what>`.
9. The hub link is the project's URL, `#` and its publishable key from Project Settings, API Keys:
   `https://<ref>.supabase.co#sb_publishable_...`. Both parts are public; never put a secret key there.
10. On your computer, with `device-access` ([which file](release.md#which-file)):
    `device-access login --password '<hub link>'`, then `device-access status` should say
    `<your email>: the owner (aal1)`. Next:
    [the Quick start](https://github.com/litvak-daniil/agent-device-access#quick-start-the-owner).

## The second factor

`device-access mfa enroll` adds a TOTP factor to your login. Once it is verified, the hub answers every call from a
session that did not use it with 403 `your login has a second factor, so the hub takes only a session that used it:
log in again with your TOTP code`, shows such a session none of your orders and answers, and `login` asks for the
code. Keep the secret `mfa enroll` prints where you keep passwords. A member who enrolls a factor gets the same rule.
An agent logs in with `DEVICE_ACCESS_PASSWORD` and gives no code, so its login must have no factor. What it protects
against:
[SECURITY.md](https://github.com/litvak-daniil/agent-device-access/blob/main/SECURITY.md#what-a-stolen-login-or-a-bad-device-can-do).

## Members

`device-access member add <email> --devices <a,b or '*'> [--kinds info]` writes a member's rule
([reference](reference.md#the-owner)). A rule that allows `exec` is root on each device it names; `--kinds info` gives
read-only facts.

1. A person logs in with Google under that email (Supabase links a Google login to the user of the same email), or with
   the password `member add` printed: `device-access login --password '<hub link>'`.
2. An AI agent gets the two lines `member add` printed (`DEVICE_ACCESS_EMAIL`, `DEVICE_ACCESS_PASSWORD`) and the hub
   link as `DEVICE_ACCESS_HUB`, as secrets of its environment. One member per agent lets you remove each alone. Auth
   sends password resets and magic links to an agent's email, so give it an address of a mailbox you control.
3. `device-access member remove <email>` deletes the rule, the login and the member's orders at once: the next order is
   refused even from a session that is still open. `member list` shows every rule.
4. A member whose login's email changed is still found by the email you added them with; `member list` shows the
   new one.

## Devices

1. `device-access add <name>` prints the line to paste on the device; `device-access devices` then lists it. Each
   device is a login of the hub, `device-<name>-<8 hex>@devices.invalid`, made when it joins. A new `add` of a name
   voids the unused line of an earlier one.
2. A device needs to reach `https://<ref>.supabase.co` on TCP 443: Auth, the database's REST API and the Realtime
   websocket. Nothing else, and nothing in.
3. `device-access remove <name>` deletes its login, its orders and the unused lines of its name; then run
   `sudo device-access uninstall` on it.

## Audit and retention

What the hub keeps, and for how long:
[SECURITY.md](https://github.com/litvak-daniil/agent-device-access/blob/main/SECURITY.md#what-the-hub-keeps).

1. `hub_audit`, in the SQL editor: `select at, actor, action, detail from public.hub_audit order by at desc limit 50;`
2. The job `hub-orders-retention` (`pg_cron`, `17 3 * * *`) deletes the orders, with their answers, after 2 days and
   the audit rows after 90.
3. The function's log, one line per call: in the dashboard, Edge Functions, `hub`, Logs.

## On the Free plan

Supabase's [pricing page](https://supabase.com/pricing), read on 2026-12-03, quoted, and what each means here:

1. "Free projects are paused after 1 week of inactivity." While the project is paused no order reaches a device;
   restore it in the dashboard. Whether the devices' own connections count as activity has not been measured.
2. Realtime "Concurrent Peak Connections": "200 included". Each device holds one connection, and each command holds
   one while it waits.
3. Edge Function invocations: "500,000 included". One per order, `add`, `status` and member command.
4. Realtime messages: "2 Million included". An order makes a few: new, taken and answered, to the device and to the
   member.
5. "500 MB database size". An answer holds up to 30 KiB of output, kept 2 days. At their full daily shares 4 logins
   that order fit, 414–434 MB in the worst case; 5 do not
   ([SECURITY.md](https://github.com/litvak-daniil/agent-device-access/blob/main/SECURITY.md#what-the-hub-keeps), 5).
6. "50,000 monthly active users". Every device is a user.

## Updating the hub

A release that changes the hub says so in
[CHANGELOG.md](https://github.com/litvak-daniil/agent-device-access/blob/main/CHANGELOG.md), with the order of its
steps: `supabase db push --remote` for a new migration, `supabase functions deploy hub` for the function. Follow the
order the entry gives; for the day's share (`20261203180000_hub_day_budget.sql`) the function goes first.

A CLI that says `the hub's sessions last less than the 5 min the CLI refreshes them before their end` needs the
project's JWT expiry raised above 300 s.
