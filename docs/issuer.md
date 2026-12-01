# A group with an issuer: members sign in, passes come by rule

Without an issuer the owner makes each user's key ([README](../README.md#owner), "Owner" 3), so the bundle is a
secret to hand over. With an issuer, one Supabase project (free plan, nothing to run,
[`supabase/README.md`](../supabase/README.md)), the owner adds people instead: a member signs in with Google, the key
is made on the member's machine and only its public key leaves it, and the issuer grants passes by the member's rule
([`design/supabase-issuer.md`](design/supabase-issuer.md)). Devices do not change: they check the same pass. The code
of each step: [`ARCHITECTURE.md`](../ARCHITECTURE.md), "Get a pass from the issuer".

## Member

1. `device-access login <sign-in link>` (the owner gives the link): opens Google in the browser and keeps the session in
   this machine's store. The link, `<project URL>#<publishable key>` (both public), is kept in
   `$XDG_CONFIG_HOME/device-access/sign-in-link` (default `~/.config/device-access/sign-in-link`, on Windows
   `%AppData%\device-access\sign-in-link`), so later commands need no variable; `login` without the link logs in again.
   `--provider github` signs in with GitHub where the owner turned it on; `--password --email <email>` with an email
   and password, the password read as one line of stdin (on a terminal it shows as you type: pipe it in). The Google
   or GitHub account's verified email must be the one the owner added.
2. `device-access exec <device> -- <command>` (and `info <device>`): when you have no pass yet, the command first asks
   the issuer what your rule covers (`GET /me`) and, when it covers the device, gets a pass for every device it covers
   now (`*` when it covers every device), its kinds, for one day, kept with what renews it; stderr says
   `device-access: got a pass of <name> by your rule through the issuer: devices ..., kinds ..., valid until ...; it
   renews itself`. Before every later order the command checks that pass with the issuer and replaces it by a pass by
   your rule when it was revoked, does not name the device, or names an old node key of it ("Renewal" below). When the
   rule does not cover the device, or there is no rule, the command stops and names the `member add` to ask the owner
   for: a pass comes only from your rule, nothing waits on the owner. A bundle (`DEVICE_ACCESS_BUNDLE`, or one kept
   with `use`) is used as it is and never replaced. A device whose board record is older than 70 minutes is said on
   stderr (`looks offline`) before the order goes and the wait starts.
3. `device-access add <device>`, for a member who may add devices (`member add`'s default): the same as the owner's
   `add` (README, "Owner" 1): it prints the line to paste on the device and waits until the device joined, then the
   issuer registers it. A member adds new names only; a name the issuer holds keeps its node key (only the owner
   re-pins a device). `device-access remove <device>` takes a device the member added off the issuer's list.
4. `device-access status`: the issuer and where it came from (`DEVICE_ACCESS_ISSUER` or the kept link), your rule, your
   pass, from when it renews itself, and whether each device is online. `device-access devices`: the devices the
   issuer holds that your rule covers, online or offline.
5. `device-access request <device>,.. [--kinds info] [--days 1] [--agent NAME]` gets a pass by your rule now (the
   defaults are `--kinds info --days 1`, at most 30 days; `'*'` names every device your rule covers that is registered
   now), and makes it the default user. Its use beside `exec`: an agent name of its own (`--agent claude` keeps a key
   and a pass of their own, `<name>_claude` on the devices, which `exec --sender <name>_claude` uses and which can be
   revoked apart from yours), or a pass narrower than the rule (`--kinds info` for an agent that only reads). A user
   has one key and one kept pass per agent name: a second `request` without `--agent` replaces the kept pass of the
   same name. A request outside your rule is refused, exit 1, with the issuer's 403 naming what is outside and the
   `member add <your email> --devices .. --kinds .. --days ..` that would widen the rule: send it to the owner. Until
   2026-12-01 such a request waited for the owner's `approve`; the approvals are gone (design §3.12).
6. `device-access logout` revokes every live pass this machine got from the issuer, then deletes those passes and the
   session from this machine; at Supabase Auth the session stays valid until its tokens expire. A user holds at most 8
   live passes, and every machine (every config dir) you log in on holds its own: one per agent name, two while the
   pass a renewal replaced is still valid. The ninth is refused with the time the first of them expires; `logout` on
   the machines you no longer use frees their places at once. When the issuer does not revoke a pass (it is down, or
   the 16 places of the owner record that revokes may fill are full), logout still deletes it here, names its jti
   and until when it stays valid, and exits 1: `device-access revoke <jti>` from any machine logged in as you revokes
   it later. In a store an earlier device-access kept, logout finds the default user's pass (and every pass a renewal
   replaced since), not a pass that version got under another name: it says so, and such a pass runs out at its exp.
   The request keys stay, and a bundle kept with `use` is neither revoked nor deleted. The sign-in link stays;
   delete `~/.config/device-access/sign-in-link` to forget the group (back to the local mode).

`DEVICE_ACCESS_ISSUER` and `DEVICE_ACCESS_ISSUER_KEY`, when set, name the issuer instead of the kept link
([`reference.md`](reference.md), "Configuration, all explicit"); `login <sign-in link>` then refuses a link of another
project.

## Owner, once per person

1. `device-access member add <email> [--devices all|a,b] [--kinds info,exec] [--days 7] [--no-add]`: creates the
   project's user for that email when there is none (confirmed, without a password) and writes the rule: by default
   every device, present and future, `info,exec`, passes of up to 7 days (`--days` 1 to 30), and the member may add
   devices (`--no-add`: may not). The name devices see (`sub`) is the email's local part made to fit `[a-z0-9-]`,
   unique among members (`anna`, `anna-2`); running `member add` again for the same email writes the whole rule anew
   (every flag you leave out takes its default) and keeps that name. A rule narrower than before revokes, in one owner
   record, the member's live passes it no longer covers (a device it does not name, a kind, more days than `--days`);
   the output names them, and the member's next `info` or `exec` gets a pass by the new rule. A wider rule revokes
   nothing. A pass is the member's only way in: there is no approval of a request outside the rule, so widen the rule
   or sign a pass yourself (`device-access pass`).
2. `device-access member list`: the members and their rules. `device-access member remove <email>`: first deletes the
   rule (from then on the issuer grants the member nothing) and takes the devices the member added off the list (no
   new pass names them, a pass granted before still works on them until it expires, each runs until `uninstall`);
   then it revokes every live pass of the member in one owner record. That revocation has room kept for it ("Revoke"
   below); when the board cannot be read, a newer owner record is there, or no room is left, member remove exits 1
   saying the rule is deleted and which passes stay valid until when: run it again (also after a 502, when the record
   was stored but not published: run again, it publishes). The passes you signed yourself with `pass` for the
   member's name (`anna`, `anna_ci`) are listed with `device-access revoke <jti>` for each, not revoked: they are
   yours and may serve something else. The user stays, without a rule. To delete the user too, run `member remove`
   first, then delete them under Authentication, Users in the dashboard; member remove also finds a member whose user
   was deleted first, by the email kept on their passes.
3. **A pass that grants `exec` is root on the device.** `--kinds info` gives a member read-only facts only.

## Owner, once per group

1. Set up the project as [`supabase/README.md`](../supabase/README.md) says: the tables, Google sign-in, the
   function `issuer`, its three secrets. If the owner key came from a Mac that granted passes before, run
   `device-access import` there once, before the first member: it sends the Mac's revocations and its ledger of granted
   passes (never the owner key).
2. On the owner's computer: `device-access login <sign-in link>` (the link is
   `https://<ref>.supabase.co#<publishable key>`), then `device-access link` prints it for the members. `add`,
   `remove`, `pass` and `revoke` work as without an issuer, signed by the issuer; `init` refuses, the owner key is not
   on this computer. A kept sign-in link sends every owner command to that group's issuer: `add` says which issuer
   and which owner key the device will trust before it prints the line, and `revoke` of a pass the issuer does not
   know names the issuer it asked. The issuer registers at most 64 devices (the most one pass names), one node key
   per name; `add` of a 65th is refused before the line is printed.
3. Optional, the second factor: `device-access mfa enroll` prints an otpauth URI and its secret for an authenticator
   app and asks one code; the session it stores on this machine is then `aal2`. From then on the issuer answers the
   owner's commands only from a session that used the factor: on another machine, or after a new `login`, `login`
   asks for the code. Without a factor the owner's commands work from any session of the owner; what that risks:
   [`SECURITY.md`](../SECURITY.md), "The issuer".

## Revoke

`device-access revoke <jti>` (the owner any pass, a user their own). The issuer reads the board first and refuses when
a newer owner record is there (one writer per owner key), publishes, reads the record back, and a device refuses the
pass within 5 min (`tests/flow/test_issuer.py` measured 234.79 s). It prints `revoked <jti>; the issuer published
owner record rev_seq <n>`, and for the owner one line per gateway (a user's answer carries no gateway's text).

One owner record lists at most 24 unexpired revoked passes; a revoked pass stays listed until a day after it expires.
Every revoke that adds a pass (a user's own, `logout`, the owner's revoke of one pass) and `import` stop at 16 listed,
with a 409 that says a place frees a day after a listed pass expires, and so does the revocation of a narrowed `member
add`; the last 8 places are only for `member remove`. A member holds at most 8 live passes by the rule, so one member
remove always revokes all
of theirs, also when the 16 are full. The limit: while an earlier member remove's passes are still listed (up to their
expiry plus a day), a second member remove may find no room; it deletes the rule and the devices all the same and says
until when the passes stay valid. Short passes keep the list short. `remove <device>` revokes nothing: a pass that
names the device keeps working on it until it expires, and the device runs until `sudo device-access uninstall` on it.

## Renewal

A pass that `request` or `exec` got from the issuer renews itself, always by your rule as it is at that moment. What
the pass was asked for is kept next to it in the store item `renewal:<name>` (the file store keeps it as the file
`renewal_<name>` in `$XDG_CONFIG_HOME/device-access/secrets/`; b64 of JSON: `jti`, `sender_key`, `devices`, `kinds`,
`days`, `agent`, `granted`, the time the pass came, and `failed_at`, `failure` about its renewal; no secret), which
applies to whatever pass of that sender key `sender:<name>` holds. Every pass the issuer grants to this machine is also
listed in the store item `issuer-passes` (b64 of JSON `{jti: {"exp", "sub"}}`, no secret) until it expires, so that
`logout` revokes a pass a renewal replaced too, which `sender:<name>` no longer holds.

Before every `info` and `exec`, the command asks the issuer (`GET /me`, at most 20 s) which of your passes are live
and which node key it holds for the device. A fresh pass by your rule replaces the one at hand, on the same key, before
the order goes:

1. when the issuer no longer lists it as live: it was revoked (the owner narrowed your rule or removed you, you ran
   `logout` elsewhere, or someone revoked it);
2. when it does not name the device (one added since);
3. when it names another node key for the device than the issuer holds: the device was removed and added again;
4. when less than half of its life is left (12 hours into a one-day pass), or none.

The fresh pass is what the old one was asked for, cut to what your rule covers now: its devices the rule still covers
(every device it covers when the old pass did not name this one), the kinds it still allows, at most its `max_days`;
so a narrowed rule gives a narrower pass, and a rule that covers none of it stops the command with the `member add` to
ask for. stderr says `device-access: got a pass of <name> by your rule through the issuer (<why>): devices ..., kinds
..., valid until ...`. The old pass is not revoked by this and stays valid until it runs out, so an agent holds up to
two live passes of the 8 a user may hold. A pass the owner revoked works on a device until the device learns of it (up
to 5 min).

When the issuer cannot be reached (down, paused, the session gone), a pass that is still valid carries the order as it
is, and one stderr line says it was not checked; a pass that has run out stops the command, naming why. When the issuer
answers but refuses to renew a pass that is still good (the cap of 8 live passes), the pass is used as it is, one
stderr line says what failed, and no command asks for a new pass within the hour; a pass that cannot carry the order
stops the command with the issuer's refusal.

`status` says from when the pass renews itself and the last failure. Commands run at once renew once: each takes the
lock `renewal.lock` in the config dir (as `request`, `use`, `logout` and the first pass do to store a pass) and looks
again; one that waits more than 5 s goes on with its valid pass, and a command whose pass cannot carry the order and
cannot take the lock says to run it again. A bundle (`use`, `DEVICE_ACCESS_BUNDLE`) never renews itself: its key is
not the one `request` made. An item an earlier device-access wrote for a pass from the owner's approval renews by the
rule like any other.

## Why Google sign-in reaches the user the owner added

Public sign-up is off (`supabase/config.toml`, `enable_signup = false`), so nobody can make a user of the project by
signing in. `member add` creates the user through Auth's admin API with the email confirmed; the member's first Google
sign-in then links the Google identity to that user. Supabase's documentation,
<https://supabase.com/docs/guides/auth/identities>, "How Auth links identities": "When a new user signs in with OAuth,
Auth looks for an existing user with the same email address." "If it finds one, it links the new identity to that
user." The page does not say what disabled sign-ups do; the source does (supabase/auth at 0725a1d,
`internal/api/external.go`, `createAccountFromExternalIdentity`): the `models.LinkAccount` case links the identity, and
only the `models.CreateAccount` case checks `if config.DisableSignup {` and answers "Signups not allowed for this
instance". `internal/models/linking.go` `DetermineAccountLinking` looks only at the provider's emails that are verified
(`if email.Verified || config.Mailer.Autoconfirm {`). So a Google account whose verified email is the one added links;
any other gets "Signups not allowed for this instance".

## What the issuer keeps about a member

The issuer is the owner's own Supabase project; nothing goes to the authors of this repository or to anyone else.

1. Supabase Auth keeps the member's email and, after a Google sign-in, what Google returns for the scopes `email` and
   `profile`: the address, the name and the link to the picture. It never sees the Google password.
2. The tables keep the member's rule (`rules`: name, devices, kinds, longest pass, whether they add devices), every
   pass signed for them (`passes`: its id, the public key of the key made on the member's machine, devices, kinds,
   expiry, when it was issued and revoked, how it was granted, and the member's email at the grant, so that `member
   remove` finds the passes of a user deleted in the dashboard) and one row per step (`audit`: who, when, what was
   granted, refused, revoked or added; a refusal row keeps the refusal's text). Until 2026-12-01 the table `requests`
   kept their requests outside the rule; it is kept as it was, unused, and a later release drops it.
3. Not kept, because it never reaches the issuer: the member's private key, and the commands run on devices with
   their output (they travel encrypted between the member's machine and the device).
4. Only the owner reads these rows (the project's dashboard) and the function `issuer`; the tables have row level
   security without policies, so no member's session reads another member's rows.
5. `device-access member remove <email>` deletes the rule and revokes the live passes. The Auth user, the passes
   already issued (with the email) and the audit rows stay as the record of what was granted; the owner deletes the
   user under Authentication, Users in the dashboard after `member remove`, which also removes the rule.
6. Nothing deletes old rows by itself: `passes` and `audit` grow by one row per grant and per step, every refusal
   included (a request outside the rule, a wrong token at a route). The owner decides how long to keep them and deletes
   older rows in the dashboard (Table Editor, or the SQL editor: `delete from public.audit where at < now() - interval
   '1 year'`). Keep `passes` rows until a day after their `exp` at least: a revoked pass is listed in the owner record
   from that row, and a deleted one would leave the list.

## When the project is paused or down

When the project is paused (free plan, a week without calls) or down, passes already issued keep working; new passes,
renewals and revocations wait until it is up. Keep passes short.
