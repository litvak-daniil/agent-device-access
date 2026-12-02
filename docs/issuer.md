# A group with an issuer: members sign in, passes come by rule

Without an issuer the owner makes each user's key with `pass` ([README](../README.md), "Set it up" 2), so the bundle
is a secret to hand over. With an issuer, one Supabase project ([`supabase/README.md`](../supabase/README.md)), the
owner adds people instead: a member signs in with Google, the key is made on the member's machine, and the issuer
grants passes by the member's rule. Devices do not change. The design:
[`design/supabase-issuer.md`](design/supabase-issuer.md); the code: [`ARCHITECTURE.md`](../ARCHITECTURE.md), "Get a
pass from the issuer".

## Member

1. `device-access login <sign-in link>` (the owner gives the link) opens Google in the browser and keeps the session
   in this machine's store, and the link in the config dir's `sign-in-link`, so later commands need no variable.
   `--provider github` signs in with GitHub where the owner turned it on; `--password --email <email>` reads the
   password as one line of stdin (a terminal echoes it: pipe it in). The account's verified email must be the one
   the owner added.
2. `device-access exec <device> -- <command>` (and `info`): with no pass yet, the command asks the issuer what your
   rule covers (`GET /me`) and gets a pass for every device it covers, its kinds, for one day. Before every later
   order it checks the pass with the issuer ("Renewal"). A device your rule does not cover stops the command with the
   `member add` to ask the owner for. A bundle (`DEVICE_ACCESS_BUNDLE`, or one kept with `use`) is never replaced.
3. `device-access add <device>`, for a member who may add devices (`member add`'s default), works as the owner's `add`
   ([README](../README.md), "Set it up" 1), for new names only. Your rule covers the devices you added, with its kinds
   and days. `device-access remove <device>` takes a device the member added off the issuer's list; its node key
   comes back only through the owner or the member who added it.
4. `device-access status`: the issuer, your rule, your pass, when it renews itself, and whether each device is online.
   `device-access devices`: the devices your rule covers.
5. `device-access request <device>,.. [--kinds info] [--days 1] [--agent NAME]` gets a pass by your rule now and
   makes it the default user: for an agent name of its own (`--agent claude` makes its own key and pass,
   `<name>_claude` on the devices, used with `exec --sender <name>_claude` and revoked apart from yours), or narrower
   than the rule (`--kinds info`). A request outside your rule exits 1 with the `member add` that would widen it.
6. `device-access logout` releases every live pass this machine got from the issuer, then deletes them, this
   machine's keys and the session here. A user holds at most 8 live passes over all machines; a released one no longer
   counts. Nothing is published: a pass stays valid until it expires, useless without its key; the owner revokes the
   pass of a leaked key. The next pass is for a new key. The sign-in link stays; delete it to go back to the local mode.

`DEVICE_ACCESS_ISSUER` and `DEVICE_ACCESS_ISSUER_KEY`, when set, win over the kept link
([`reference.md`](reference.md), "Configuration, all explicit").

## Owner, once per person

1. `device-access member add <email> [--devices all|a,b] [--kinds info,exec] [--days 7] [--no-add]` creates the
   project's user when there is none and writes the rule; by default every device, present and future, `info,exec`,
   passes of up to 7 days (`--days` 1 to 30), and the member may add devices. The name devices see is the email's local
   part (`anna`, `anna-2`). Run again, it writes the whole rule anew, every flag left out taking its default; a
   narrower rule revokes the member's live passes it no longer covers and names them.
2. `device-access member list` shows the members and their rules. `device-access member remove <email>` deletes the
   rule and takes the devices the member added off the list, then revokes every live pass of the member. When it
   cannot publish, or has no room for every released pass, it exits 1 saying which passes stay valid until when: run
   it again. Passes you signed yourself
   with `pass` for the member's name are listed with their revoke command, not revoked. To delete the user too, run
   `member remove` first, then delete them under Authentication, Users in the dashboard.
3. **A pass that grants `exec` is root on the device.** `--kinds info` gives a member read-only facts.

## Owner, once per group

1. Set up the project as [`supabase/README.md`](../supabase/README.md) says. If the owner key comes from a computer
   that granted passes before, run `device-access import` there once, before the first member.
2. On the owner's computer: `device-access login <sign-in link>`, then `device-access link` prints the link for the
   members. `add`, `remove`, `pass` and `revoke` work as without an issuer, signed by the issuer; `init` refuses. `add`
   says which issuer and owner key the device will trust before it prints the line. The issuer registers at most 64
   devices, one node key per name.
3. Optional, the second factor: `device-access mfa enroll` (TOTP). From then on the issuer takes the owner's commands
   only from a session that used it, and `login` asks for the code. Without one, any session of the owner works;
   what that risks: [`SECURITY.md`](../SECURITY.md), "The issuer".

## Revoke

`device-access revoke <jti>`: the owner any pass, a user their own. The issuer refuses when the board holds a newer
owner record than its own, else publishes and reads it back; a device refuses the pass within 5 minutes.

One owner record lists at most 24 unexpired revoked passes, each until a day after it expires. Every revoke and
`import` stop at 16; the last 8 places are for `member remove`, so it can always revoke a member's 8 live passes,
unless an earlier member remove's passes are still listed. `remove <device>` revokes nothing: a pass that names the
device works on it until it expires.

## Renewal

A pass from the issuer is checked before every `info` and `exec` (`GET /me`, at most 20 s) and replaced, on the same
key, by a fresh pass by your rule:

1. when the issuer no longer lists it as live (it was revoked);
2. when it does not name the device (one added since);
3. when it names another node key than the issuer holds (the device was removed and added again);
4. when less than half of its life is left, or none.

The fresh pass is what the old one was asked for, cut to what your rule covers now. The old one stays valid until it
runs out. When the issuer cannot be reached, a valid pass carries the order with one stderr line; when it refuses a
renewal, the pass is used as it is and no command retries within the hour. Commands that run at once renew once,
under the lock `renewal.lock` in the config dir. A bundle never renews.

What a pass was asked for is kept in the store item `renewal:<name>` (the file `renewal_<name>` in the file store;
b64 of JSON: `jti`, `sender_key`, `devices`, `kinds`, `days`, `agent`, `granted`, `failed_at`, `failure`; no secret).
Every pass the issuer granted to this machine is listed in `issuer-passes` (b64 of JSON `{jti: {"exp", "sub"}}`)
until it expires, so that `logout` releases a replaced pass too.

## Why Google sign-in reaches the user the owner added

Public sign-up is off (`supabase/config.toml`, `enable_signup = false`). `member add` creates the user with the email
confirmed, and the member's first Google sign-in links to it. Supabase,
<https://supabase.com/docs/guides/auth/identities>, "How Auth links identities": "When a new user signs in with OAuth,
Auth looks for an existing user with the same email address." "If it finds one, it links the new identity to that
user." With sign-up off, the source (supabase/auth at 0725a1d, `internal/api/external.go`,
`createAccountFromExternalIdentity`) links in the `models.LinkAccount` case and checks `if config.DisableSignup {`
only in the `models.CreateAccount` case; `internal/models/linking.go` `DetermineAccountLinking` takes only verified
emails. Any other account gets "Signups not allowed for this instance".

## What the issuer keeps about a member

The issuer is the owner's own Supabase project; nothing goes to the authors of this repository.

1. Supabase Auth: the email and, after a Google sign-in, the address, name and picture link Google returns.
2. The tables: the member's rule (`rules`), every pass signed for them (`passes`: id, public key, devices, kinds,
   expiry, issue, release and revoke times, how it was granted, the email at the grant) and one `audit` row per step.
3. Never: the member's private key, the commands and their output (encrypted between the member and the device).
4. Only the owner (the dashboard) and the function `issuer` read the rows: row level security without policies.
5. `member remove` deletes the rule; the Auth user, the passes and the audit rows stay until the owner deletes them.
6. Nothing deletes old rows by itself. Delete old `audit` rows in the dashboard, for example `delete from public.audit
   where at < now() - interval '1 year'`. Keep a `passes` row until a day after its `exp`: the owner record lists a
   revoked pass from it.

## When the project is paused or down

Passes already issued keep working; new passes, renewals and revocations wait until it is up (a free project pauses
after a week without calls). Keep passes short.
