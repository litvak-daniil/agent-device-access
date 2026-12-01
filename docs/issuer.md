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
2. `device-access exec <device> -- <command>` (and `info <device>`): when you have no pass yet, or your pass from the
   issuer does not name the device, the command first asks the issuer what your rule covers (`GET /me`) and, when it
   covers the device, gets a pass for every device it covers now (`*` when it covers every device), its kinds, for one
   day, kept with what renews it; stderr says `device-access: got a pass of <name> by your rule through the issuer:
   devices ..., kinds ..., valid until ...; it renews itself`. When the rule does not cover the device, or there is no
   rule, the command stops and names what to run; nothing is asked, so nothing waits on the owner's list. A bundle
   (`DEVICE_ACCESS_BUNDLE`, or one kept with `use`) is used as it is and never replaced. A device whose board record is
   older than 70 minutes is said on stderr (`looks offline`) before the order goes and the wait starts.
3. `device-access add <device>`, for a member who may add devices (`member add`'s default): the same as the owner's
   `add` (README, "Owner" 1): it prints the line to paste on the device and waits until the device joined, then the
   issuer registers it. A member adds new names only; a name the issuer holds keeps its node key (only the owner
   re-pins a device). `device-access remove <device>` takes a device the member added off the issuer's list.
4. `device-access status`: the issuer and where it came from (`DEVICE_ACCESS_ISSUER` or the kept link), your rule, your
   pass, from when it renews itself, and whether each device is online. `device-access devices`: the devices the
   issuer holds that your rule covers, online or offline.
5. `device-access request <device>,.. [--kinds info] [--days 1] [--agent NAME]` asks for a pass outside the rule (the
   defaults are `--kinds info --days 1`; `'*'` names every device registered now). Inside the rule the pass comes back
   at once; otherwise the request id is printed on stdout and the command exits 1 (not done yet, as `add` exits when
   the device has not joined): give the id to the owner, who runs `device-access approve <id>`, then run the same
   `request` again. A user has one key and one kept pass per agent name: a second `request` without `--agent` replaces
   the kept pass of the same name; `--agent claude` keeps a pass of its own, `<name>_claude`.
6. `device-access logout` revokes every live pass this machine got from the issuer, then deletes those passes and the
   session from this machine; at Supabase Auth the session stays valid until its tokens expire. A user holds at most 8
   live passes, and every machine (every config dir) you log in on holds its own: one per agent name, two while the
   pass a renewal replaced is still valid. The ninth is refused with the time the first of them expires; `logout` on
   the machines you no longer use frees their places at once. When the issuer does not revoke a pass (it is down, or
   the 16 places the owner record keeps for users' revocations are full), logout still deletes it here, names its jti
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
   every device, present and future, `info,exec`, passes of up to 7 days, and the member may add devices
   (`--no-add`: may not). The name devices see (`sub`) is the email's local part made to fit `[a-z0-9-]`, unique among
   members (`anna`, `anna-2`); running `member add` again for the same email changes the rule and keeps that name.
2. `device-access member list`: the members and their rules. `device-access member remove <email>`: deletes the rule
   and revokes every live pass of that member in one owner record; the user stays, without a rule.
3. `device-access approve` lists the requests outside a rule; `device-access approve <id>` approves one.
4. **A pass that grants `exec` is root on the device.** `--kinds info` gives a member read-only facts only.

## Owner, once per group

1. Set up the project as [`supabase/README.md`](../supabase/README.md) says: the tables, Google sign-in, the
   function `issuer`, its three secrets. If the owner key came from a Mac that granted passes before, run
   `device-access import` there once, before the first member: it sends the Mac's revocations and its ledger of granted
   passes (never the owner key).
2. On the owner's computer: `device-access login <sign-in link>` (the link is
   `https://<ref>.supabase.co#<publishable key>`), then `device-access link` prints it for the members. `add`,
   `remove`, `pass` and `revoke` work as without an issuer, signed by the issuer; `init` refuses, the owner key is not
   on this computer.
3. Optional, the second factor: `device-access mfa enroll` prints an otpauth URI and its secret for an authenticator
   app and asks one code; the session it stores on this machine is then `aal2`. From then on the issuer answers the
   owner's commands only from a session that used the factor: on another machine, or after a new `login`, `login`
   asks for the code. Without a factor the owner's commands work from any session of the owner; what that risks:
   [`SECURITY.md`](../SECURITY.md), "The issuer".

## Revoke

`device-access revoke <jti>` (the owner any pass, a user their own). The issuer reads the board first and refuses when
a newer owner record is there (one writer per owner key), publishes, reads the record back, and a device refuses the
pass within 5 min (`tests/flow/test_issuer.py` measured 234.79 s). It prints one line per gateway and `revoked <jti>;
the issuer published owner record rev_seq <n>`. One owner record lists at most 24 unexpired revoked passes; users'
revocations stop at 16, so 8 stay for the owner. `remove <device>` revokes nothing: a pass that names the device keeps
working on it until it expires, and the device runs until `sudo device-access uninstall` on it.

## Renewal

A pass that `request` or `exec` got by the owner's rule renews itself. The request that got it is kept next to the
pass in the store item `renewal:<name>` (the file store keeps it as the file `renewal_<name>` in
`$XDG_CONFIG_HOME/device-access/secrets/`; b64 of JSON: `jti`, `sender_key`, `devices`, `kinds`, `days`, `agent`,
`granted`, the time the pass came, `via`, how the issuer said it granted it, and `failed_at`, `failure`, `off` about its
renewal; no secret), which applies to whatever pass of that sender key `sender:<name>` holds. When `info` or `exec`
finds less than half of the pass's life left (12 hours into a one-day pass) or none, it first sends the same request
again, on the same key, through the stored session, keeps the new pass, sends the order with it and says so on stderr:
`device-access: renewed the pass of <name> through the issuer; the new pass <jti> is valid until <time>`. A pass for
`*` renews as the devices registered then. The old pass is not revoked and stays valid until it runs out, so an agent
holds up to two live passes of the 8 a user may hold. Every pass the issuer grants to this machine is also listed in
the store item `issuer-passes` (b64 of JSON `{jti: {"exp", "sub"}}`, no secret) until it expires, so that `logout`
revokes the old pass too, which `sender:<name>` no longer holds.

When the renewal fails (the issuer is down or paused, the session is gone, the cap is reached), a pass that is still
valid is used as it is, one stderr line says what failed, and no command asks the issuer for that pass again within the
hour; a pass that has run out stops the command with the failure and the commands that fix it, `login` and the same
`request`.

A pass the issuer granted from the owner's approval (its answer says `"via": "approval"`, a grant by rule `"rule"`)
never renews itself: the issuer would not grant the same request again by rule, and sent again it would wait as a new
request on the owner's list. It is used as it is, `info` and `exec` say nothing about it while it is valid, `status`
says why it does not renew, and once it has run out the command stops and names the same `request` to run again (the
owner approves it again), or ask the owner for a rule that covers it. A renewal that comes back waiting for the owner's
approval (the rule no longer covers it) turns renewal off for that pass, because the issuer keeps one pending request
per user and a new one replaces the old: every `info` and `exec` then says to ask the owner to approve it and to run
the same `request`, which turns renewal on again when the issuer grants it by rule. An issuer deployed before `via`
does not say how it granted a pass: the command line then renews every pass as one granted by rule.

`status` says from when the pass renews itself, or why it does not. Commands run at once renew once: each takes the
lock `renewal.lock` in the config dir (as `request` and the pass by rule do to store a pass) and looks again; one that
waits more than 5 s goes on with its valid pass. A bundle (`use`, `DEVICE_ACCESS_BUNDLE`) never renews itself: its key
is not the one `request` made.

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
   expiry, when it was issued and revoked), their requests outside the rule (`requests`) and one row per step
   (`audit`: who, when, what was granted, refused, approved, revoked or added).
3. Not kept, because it never reaches the issuer: the member's private key, and the commands run on devices with
   their output (they travel encrypted between the member's machine and the device).
4. Only the owner reads these rows (the project's dashboard) and the function `issuer`; the tables have row level
   security without policies, so no member's session reads another member's rows.
5. `device-access member remove <email>` deletes the rule and revokes the live passes. The Auth user, the passes
   already issued and the audit rows stay as the record of what was granted; the owner deletes the user under
   Authentication, Users in the dashboard, which also removes the rule and the requests.

## When the project is paused or down

When the project is paused (free plan, a week without calls) or down, passes already issued keep working; new passes,
renewals and revocations wait until it is up. Keep passes short.
