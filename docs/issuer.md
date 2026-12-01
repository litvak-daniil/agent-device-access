# Passes from an issuer: the user makes the key, no secret changes hands

In the [README](../README.md)'s Quick start the owner makes each user's key, so the bundle is a secret to hand over.
With an issuer, each user makes their own key on their own machine and only its public key leaves it; the owner key
lives in one Supabase project (free plan, nothing to run), which grants passes by the owner's rules
([`design/supabase-issuer.md`](design/supabase-issuer.md)). Devices do not change: they check the same pass. The code
of each step: [`ARCHITECTURE.md`](../ARCHITECTURE.md), "Get a pass from the issuer".

1. Owner, once: set up the project as [`supabase/README.md`](../supabase/README.md) says (tables, Auth, the function
   `issuer`, its three secrets), create each user in the dashboard and give them a rule (devices, kinds, max days).
   The owner's commands need a second factor: log in, run `bin/device-access mfa enroll` (it prints an otpauth URI
   for an authenticator app and asks one code), then log in again; `login` then asks for the code. If the owner key
   came from a Mac that granted passes before, run `bin/device-access import` there once, before any rule: it sends
   the Mac's revocations and its ledger of granted passes (never the owner key), so that the issuer can revoke those
   passes and publishes above the Mac's last owner record.
2. Everyone: point the command line at the project (both values are public):

       export DEVICE_ACCESS_ISSUER=https://<ref>.supabase.co DEVICE_ACCESS_ISSUER_KEY=<publishable key>

3. User: log in once (GitHub or Google in the browser, or `login --password` with the email and password the owner
   created), then ask for a pass; its key is made here on first use and kept in the store, and the pass becomes the
   default user, as `use` does:

       bin/device-access login
       bin/device-access request jetson-1,pi-2 --kinds info,exec --days 3 [--agent claude]
       bin/device-access exec jetson-1 -- uname -a

   Inside the rule the pass comes back at once. Otherwise `request` prints a request id and waits for the owner.
4. Owner: `bin/device-access approve` lists the waiting requests, `bin/device-access approve <id>` approves one; the
   user runs the same `request` again and gets the pass. `add`, `pass` and `revoke` work as in the Quick start, signed
   by the issuer; `init` refuses, the owner key is not on the Mac.
5. Revoke: `bin/device-access revoke <jti>` (the owner any pass, a user their own). The issuer reads the board
   first and refuses when a newer owner record is there (one writer per owner key), publishes, reads the record
   back, and a device refuses the pass within 5 min (`tests/flow/test_issuer.py` measured 234.79 s). One owner record
   lists at most 24 unexpired revoked passes; users' revocations stop at 16, so 8 stay for the owner.

## Renewal

A pass that `request` got by the owner's rule renews itself. `request` keeps what it asked for next to the pass, in the
store item `renewal:<name>` (b64 of JSON: `jti`, `sender_key`, `devices`, `kinds`, `days`, `agent`, `granted`, the time
the pass came, `via`, how the issuer said it granted it, and `failed_at`, `failure`, `off` about its renewal; no
secret), which applies to whatever pass of that sender key `sender:<name>` holds. When `info` or `exec` finds less than
half of the pass's life left (12 hours into a one-day pass) or none, it first sends the same request again, on the same
key, through the stored session, keeps the new pass, sends the order with it and says so on stderr:
`device-access: renewed the pass of <name> through the issuer; the new pass <jti> is valid until <time>`. The old pass
is not revoked and stays valid until it runs out, so an agent holds up to two live passes of the 8 a user may hold.

When the renewal fails (the issuer is down or paused, the session is gone, the cap is reached), a pass that is still
valid is used as it is, one stderr line says what failed, and no command asks the issuer for that pass again within the
hour; a pass that has run out stops the command with the failure and the commands that fix it, `login` and the same
`request`.

A pass the issuer granted from the owner's approval (its answer says `"via": "approval"`, a grant by rule
`"rule"`) never renews itself: the issuer would not grant the same request again by rule, and sent again it would wait
as a new request on the owner's list. It is used as it is, `info` and `exec` say nothing about it while it is valid,
`status` says why it does not renew, and once it has run out the command stops and names the same `request` to run
again (the owner approves it again), or ask the owner for a rule that covers it. A renewal that comes back waiting for
the owner's approval (the rule no longer covers it) turns renewal off for that pass, because the issuer keeps one
pending request per user and a new one replaces the old: every `info` and `exec` then says to ask the owner to approve
it and to run the same `request`, which turns renewal on again when the issuer grants it by rule. An issuer deployed
before `via` does not say how it granted a pass: the command line then renews every pass as one granted by rule, and a
pass from an approval ends at its first renewal, which waits for the owner's approval as above.

`status` says from when the pass renews itself, or why it does not. Commands run at once renew once: each takes the
lock `renewal.lock` in the config dir (as `request` does to store a pass) and looks again; one that waits more than 5 s
goes on with its valid pass. A bundle (`use`, `DEVICE_ACCESS_BUNDLE`) never renews itself: its key is not the one
`request` made.

## When the project is paused or down

When the project is paused (free plan, a week without calls) or down, passes already issued keep working; new passes
and revocations wait until it is up. Keep passes short.
