# Design: the pass issuer on Supabase

The issuer is optional. Wire contract v3 is unchanged by it: a device sees the same pass, order, answer and owner
record. The code cites the numbered sections and items below (`§3.12.3` is item 3 of §3.12).

## 1. Context and scope

Without an issuer the owner's computer holds the owner key and `pass` makes the user's key too, so a user's bundle is
a secret to hand over. The issuer, one Supabase project (Auth, Postgres, one Edge Function), holds the owner key
instead; a user makes their own key, logs in and gets passes by the owner's rules.

## 2. Goals and non-goals

Goals:
1. A user's private key is made on the user's machine and never leaves it; the pass the issuer returns is not a secret.
2. The owner key never leaves the issuer; the owner's computer does not need it.
3. A rule per user (devices, kinds, max days); a request inside the rule is granted at once, any other refused.
4. Revocation by the owner (any pass) or by the user (own passes) publishes the owner record from the issuer.
5. Every grant, refusal and revocation is in an audit table.
6. Nothing to run: the free Supabase plan; the issuer is needed only to issue and revoke, never on the order path.
7. An existing owner key moves in without any change on its devices: its owner-record state is imported.

Non-goals:
1. Hardware-bound user keys (Secure Enclave is P-256 only); keys live in the user's store.
2. A web UI: the owner manages members from the CLI (`member add`, §3.11) and reads the audit in the dashboard.
3. Delegation chains (a root key over an issuer key): that needs a contract change.
4. Keeping a free project awake: while it is paused there are no new passes or revocations.

## 3. The design

### 3.1 Flow

The owner sets up the project once (`supabase/README.md`) and adds members (§3.11). A member logs in and gets passes
by the rule on the member's own key (§3.11.7, §3.12). Orders are unchanged. A revoke marks the pass and publishes the
next owner record from the issuer (§3.3.5, §3.8). In issuer mode `add` gets the owner key and the signed invite from
the issuer and registers the node key, `pass` makes the sender key locally and has the issuer sign the pass, and
`init` refuses.

### 3.2 Issuer mode, all explicit

1. `DEVICE_ACCESS_ISSUER` = the project URL (`https://<ref>.supabase.co`). Set: every owner signing goes through the
   issuer and the local owner key is never read. Unset: the sign-in link `login` kept (§3.11.1), else the local mode.
2. `DEVICE_ACCESS_ISSUER_KEY` = the project's publishable key (public; sent as `apikey`). Required in issuer mode.
3. `DEVICE_ACCESS_ISSUER_TOKEN` = an access token to use instead of the stored session (tests, CI). Optional.
4. The session from `login` is the store item `issuer-session` (access token, refresh token, expiry, user id,
   email); an expired access token is refreshed once before a call.
5. Login redirect: `http://127.0.0.1:53682/callback` (a fixed port, in the project's redirect allow list).

### 3.3 HTTP contract (CLI ↔ function)

Base `${DEVICE_ACCESS_ISSUER}/functions/v1/issuer`. Headers: `apikey`, `Authorization: Bearer <access token>`,
`Content-Type: application/json`. Errors: non-2xx with `{"error": "<one sentence>"}`; the CLI prints it and exits 1.

1. `GET /owner-key` (any user) → `{"owner_key": "<b64>"}`.
2. `POST /pass` `{"sender_key", "devices": [..], "kinds": [..], "days": n, "agent"?: name, "sub"?: name}`. `sub` only
   from an admin (the owner's `pass`; no rule applied). A user's `sub` is the rule's `sub`, or `<rule.sub>_<agent>`.
   200 `{"pass", "jti", "exp", "sub", "via"}`, `via` being `rule` or `owner`, as the grant's audit row keeps it; 400 bad
   input; 403 no rule, or outside the rule (§3.12.1); 404 unknown device; 409 the cap of §3.9, or the rule changed
   while the pass was signed.
3. `GET /requests`: removed (404 "no route").
4. `POST /approve`: removed (404 "no route").
5. `POST /revoke` `{"jti"}`: an admin any pass, a user their own; an already revoked jti publishes the current record
   again. 200 `{"rev_seq", "timestamp_us", "results": [{"gateway", "status", "detail"}], "read_back"}` when at least
   one gateway took it, else 502 with the same body (the state is stored; revoke again republishes). `results` and
   `read_back` go to an admin only (§3.12.7).
6. `POST /sign-invite` `{"invite": {..wire.Invite..}}` → `{"blob"}`; checked: `v` 3, `typ` invite, `owner_key` = the
   issuer's key, the name pattern, `exp` within 7 days.
7. `POST /devices` `{"name", "key"}` → `{"ok": true}` (upsert); 409 when another name holds the key or 64 devices are
   registered (§3.12.6).
8. `POST /import` (admin) `{"rev_seq", "timestamp_us", "revoked": {"<jti>": exp}, "passes": {"<jti>": exp}}` (§3.8.5).
9. `GET /me` (any user), `GET /members`, `POST /member-add`, `POST /member-remove` (admin), `POST /device-remove`
   (admin or a member who may add devices); `/sign-invite` and `/devices` also take a member who may add devices;
   `/pass` takes `"devices": ["*"]` (§3.11).

### 3.4 Function secrets (required; a missing one is a 500 "issuer misconfigured: <NAME> is not set")

1. `OWNER_SEED`: b64url of the 32-byte owner seed (the same text as the Keychain item `owner-key`). Never logged or
   returned.
2. `ISSUER_ADMINS`: comma-separated Supabase Auth user ids that are the owner.
3. `PKARR_GATEWAYS`: comma-separated gateway URLs for the owner record.

### 3.5 Data (Postgres; RLS on and no policies: only the function, with the secret key, reads or writes)

1. `devices(name pk, node_key unique, added_by, updated_at)`.
2. `rules(user_id pk → auth.users, sub unique ^[A-Za-z0-9-]{1,40}$, devices[] (names, or `{*}`), kinds[], max_days
   1..30, note, may_add_devices)`.
3. `requests`: unused, kept with its rows until a later release drops it.
4. `passes(jti pk, user_id, sub, sender_key, hosts jsonb, kinds[], exp, issued_at, revoked_at, revoked_by, via,
   email)`, `via` being `owner` or `rule` and `email` the holder's at the grant, lowercase.
5. `owner_record(id = 1, rev_seq, timestamp_us)`.
6. `audit(id, at, user_id, action, detail jsonb)`.
7. `revoke_and_next(jti, by)`: one transaction: mark the pass revoked (if not yet), `rev_seq + 1`,
   `timestamp_us = greatest(now in µs, previous + 1)`; return them and the revoked jtis whose `exp` is later than one
   day ago. Executable by the service role only.

### 3.6 Formats the function reproduces (Go is the reference)

The signed blob, the owner entries (7 jtis per `revoked=`), the DNS record under `_dap.<z32>`, the BEP44 signable,
and the gateway PUT payload and URL: byte vectors in `supabase/functions/issuer/testdata/vectors.json`, made and
checked by `go test ./internal/issuervectors`; the TypeScript tests compare against the same file.

### 3.7 Failure handling

1. Issuer paused or down: existing passes keep working; `request`, `pass`, `revoke`, `add` fail loud with the
   issuer's error. Revocation depends on the issuer: keep passes short.
2. No gateway takes the owner record: the state is stored, 502; `revoke <jti>` again republishes.
3. A crash between marking and publishing: as 2; the next revoke publishes the newest state.
4. Two revokes at once: serialized by `revoke_and_next` (a row lock on `owner_record`); each publishes a newer
   timestamp, and a node keeps the newest.

### 3.8 The owner record, the second factor, import and login

1. Owner-record capacity: one owner record lists at most 24 unexpired revoked jtis, and nothing listed is dropped
   before its expiry plus one day. Every revoke and `/import` stop at 16; the last 8 are member remove's (§3.12.3).
2. One writer of the owner record. Before it publishes, every writer reads the newest owner record from every gateway
   and checks its signature. A verified record newer than the writer's last state: it publishes nothing and fails
   loud, the issuer with a 409 that says to run `device-access import`, the local `revoke` saying to revoke through
   the issuer. No gateway answers the read (a verified record or a 404): nothing is stored or published (502).
3. Read-back. After the PUT the issuer reads the owner record back from every gateway and answers `read_back:
   [{"gateway", "timestamp_us" | null}]`; the newest verified record served decides (CONTRACT.md "Senders" 5). Newer
   than the new state: the issuer's own later revoke when its stored state has reached it (200), else another
   writer's (409 as in 2). Nothing served at the new timestamp: 502 (the state is stored; revoke again republishes).
4. The owner's routes and the second factor. `/members`, `/member-add`, `/member-remove`, `/sign-invite`, `/devices`,
   `/device-remove`, `/import`, `/pass` with `sub`, and `/revoke` of another's pass require the claim `aal` = `aal2`
   once the owner has a verified factor (§3.11.6); otherwise a 403 naming `device-access mfa enroll`. A user's own
   routes take `aal1`. The CLI: `mfa enroll` (TOTP), and `login` asks for a code when the user has a verified factor.
5. Import. `POST /import` takes the local ledger: `revoked` (the last owner record's revoked passes) and `passes` (the
   granted passes, kept as imported passes that only an admin revokes). Every jti is 32 lowercase hex, every exp an
   integer in (0, now + 31 days]; more than 24 listed revocations after the import is a 409 and nothing is stored.
   `device-access import` reads the local `passes` and `revocations`, never the owner key.
6. Login. `login --password` signs in a user the owner created with email and password (from a prompt without echo,
   or one line on stdin), then the second factor as in 4. OAuth needs the owner's OAuth app (supabase/README.md). The
   callback server answers only requests that carry a `code`; an `error` on the callback is printed with control
   characters removed and the login keeps waiting (Ctrl-C ends it).

### 3.9 A cap on each user's live passes

A user holds at most 8 live passes (unrevoked, unreleased, unexpired) not granted via `owner`: `issuer_grant` counts
them under a per-user advisory lock, and `POST /pass` answers 409 with the time the first of them expires and that
`logout` on another machine frees places; nothing is recorded. 8 is the number of places member remove has (§3.12.3).
`logout` releases its passes (`POST /release`): out of the cap and of GET /me's `live`, nothing published.

### 3.10 Renewal of a pass from the issuer, in the CLI

When the CLI gets a pass from the issuer, it keeps what the pass was asked for beside it, in the store item
`renewal:<name>` (`cli/renewal.go`). Before `info` and `exec` send an order with that pass, the CLI checks it
(§3.12.5) and, once less than half of its life is left (from when the CLI got it to its `exp`) or it has run out,
sends `POST /pass` on the same sender key: what the pass was asked for, cut to the rule of the moment. The old pass is
not revoked and counts toward the cap of §3.9 until its `exp`. A failure leaves a valid pass in use and is not retried
for an hour; a pass that cannot carry the order stops the command. `info`, `exec`, `request`, `use` and `logout` take
a flock on `<config dir>/renewal.lock` and look again under it. The item applies to the pass of its `sender_key`, so a
bundle kept with `use` (another key) never renews.

### 3.11 The member flow

The owner hands the tool to a group: a member signs in with Google and uses the group's devices, adding new ones,
with no dashboard, no variable and no request before the first `exec`.

1. **Sign-in link.** `<project URL>#<publishable key>`, both public. `login <sign-in link>` keeps it in
   `<config dir>/sign-in-link`; `openIssuer` reads `DEVICE_ACCESS_ISSUER` first, then the kept link, else the local
   mode. `link` prints the link of the issuer in use; `logout` keeps the link.
2. **Sign-in.** `login` opens Google by default (`--provider github`, `--password`). Sign-up stays off: Auth links a
   Google identity to the existing user of its verified email (docs/issuer.md).
3. **Members.** The `rules` table is the list of members. `POST /member-add` `{"email", "devices", "kinds",
   "max_days", "may_add_devices"}` (owner) finds the Auth user of the email (`issuer_user_id`) or creates one with
   Auth's admin API (`email_confirm: true`), then `issuer_member_add` writes the rule. A new rule's `sub` is the
   email's local part in `[a-z0-9-]`, at most 34 characters, made unique with `-2`, `-3`, ...; an existing rule keeps
   its `sub`. 200 `{"email", "user_id", "user_created", "rule": "added"|"updated", "sub", "devices", "kinds",
   "max_days", "may_add_devices", "revoked"}`. A named device must be registered (404). `GET /members` →
   `{"members": [{"email", "sub", "devices", "kinds", "max_days", "may_add_devices"}]}`. `POST /member-remove`
   `{"email"}`: §3.12.4.
4. **Every device.** A rule's devices `{*}` cover every device of the owner, present and future. A request for
   `["*"]` names the registered devices the rule covers, sorted by name; none is 404, more than 64 (`MAX_DEVICES`) is
   400 "name the devices you need".
5. **Members add devices.** `/sign-invite`, `/devices` and `/device-remove` take the owner or a member whose rule says
   `may_add_devices` (`requireAdder`). A member signs invites for new names only (409 for a registered one) and
   registers a new device only (`issuer_add_device`, `added_by` = the member); only the owner re-pins a device. `POST
   /device-remove` `{"name"}` → `{"removed"}`: the owner any device, a member one he added (403 otherwise); nothing
   is revoked. Every call has its audit row.
6. **The second factor is optional and enforced once enrolled.** `GET /auth/v1/user` answers the caller's factors;
   a `verified` one makes the owner's routes (and a member's adding of devices) need `aal2`, with the refusal of
   §3.8.4; without one, `aal1` is accepted.
7. **The pass comes by itself.** `GET /me` → `{"email", "admin", "rule": null | {"sub", "devices", "kinds",
   "max_days", "may_add_devices"}, "registered": [{"name", "node_key"}], "all_devices"?: [..], "live": [jti]}`:
   `registered` the registered devices the rule covers, `all_devices` every one (admin only), `live` the caller's
   passes neither revoked nor expired. When `info` or `exec` names a device and a logged-in user has no pass, the CLI
   reads `/me`; a rule that covers the device gives `POST /pass` for `*` or the covered devices, the rule's kinds, one
   day, kept with its renewal item. A rule that does not cover it, or none, stops the command with the `member add` to
   ask for. A bundle is never replaced.
8. **Compatibility.** A function deployed before the member flow answers `GET /me` with 404, which the pass by rule
   and `status` name.

### 3.12 Passes only by rule, and room for member remove

Migration `20261201200000_issuer_rules_only.sql`; the SQL scenarios are `supabase/tests/issuer_rules_test.sql`.

1. **No approvals.** A pass comes from the member's current rule (`POST /pass` without `sub`) or from the owner's
   `pass` (with `sub`). A request outside the rule, or without one, is a 403 naming what is outside and the
   `device-access member add <your email> ...` that would widen the rule; the email stays a placeholder, so the
   function's log line names none. A device the rule does not name gets the same answer whether it is registered or
   not. `request` gives a pass by the rule for an agent name (`<sub>_<agent>`) or narrower than the rule.
2. **The grant reads the rule again.** `issuer_grant(p_user_id, p_email, p_jti, p_sub, p_sender_key, p_hosts,
   p_kinds, p_days, p_exp, p_via)`, via `rule`, under the user's advisory lock (which member add, member remove and
   `issuer_revoke_member` take too): no rule is `no_rule`, a pass the rule does not cover `outside_rule`, both a 409
   "your rule changed while the pass was being signed: run the command again"; the cap of §3.9 counts the passes not
   via `owner`.
3. **Room in the owner record.** One record lists at most 24. Every revoke that adds a jti (a user's own, a v0.9.0
   `logout`, the owner's revoke of one pass, a narrowed rule's) and `/import` stop at 16 listed (409, nothing stored).
   Only member remove fills the last 8 (`issuer_revoke_member` with `p_remove`), so it always lists every unreleased
   live pass of a member (§3.9), unless an earlier member remove's passes are still listed. Released passes take what
   room is left, the latest to expire first; the rest are named with their exp (`not_revoked`), and the CLI exits 1.
   A member remove that finds no room deletes the rule and the devices all the same and answers 409 with each pass
   that stays valid and its exp. A revoke of a jti listed already adds nothing: it stores and publishes the next
   record whatever the count. Rejected: three levels (users 8, the owner 16, member remove 24), which halves the
   places users' revokes use; revisit when users' revokes fill the 16 the owner's single revokes need.
4. **Member remove in two steps.** `issuer_member_remove(p_by, p_user_id, p_email)`, under the user's grant lock,
   deletes the rule and the devices the member added, with no publication and no room needed, and answers `live`,
   `listed`, `owner_passes` and `found`. Then the function checks the board (§3.8.2), `issuer_revoke_member` revokes
   the live passes and stores the next record, and the function publishes it (§3.8.3). 200 `{"email",
   "rule_deleted", "devices_removed", "owner_passes", "revoked": [jti], "rev_seq"?, "timestamp_us"?, "results"?,
   "read_back"?}`; a refusal after step 1 is a 502 or 409 with the same body and `error` (and `not_revoked` when
   there was no room). Run again, member remove publishes whenever the member has revoked passes still listed. The
   member is every user id of his email, including those on passes that carry it, so a member whose Auth user was
   deleted is still found. The owner's own passes for the member's name are named, not revoked.
5. **A narrowed rule, and the CLI's check before an order.** `issuer_member_add` answers `uncovered`, the member's
   live passes not via `owner` that the new rule does not cover (a device, a kind, or more whole days than
   `max_days`); member add revokes them within the 16 every other revoke has, and when they do not fit writes the
   rule all the same and answers 409. Before every `info` and `exec` with a pass from the issuer, the CLI reads
   `GET /me` (20 s at most) and replaces a pass not in `live`, one that does not name the device, or one whose node
   key differs from `registered`, by a pass by the rule (`byRule`); when the issuer does not answer, a valid pass
   carries the order.
6. **Devices.** `devices.node_key` is unique: a key another name holds is refused (409 naming that name to the owner);
   a new name when 64 are registered is refused (409) at `/sign-invite` and at `/devices`, under one advisory lock
   for every device write; an owner's re-pin with another key makes the device his (`added_by` null).
7. **Answers.** A user's revoke answer carries no gateway's text (`results`, `read_back` and per-gateway reads go to
   an admin only); a bad `ISSUER_ADMINS` entry is named by its place, never its text; a body whose `Content-Length` is
   over 192 KiB is a 413 before it is read.

## 4. Alternatives considered

1. OpenBao or Vault: a server to run, which the issuer exists to avoid.
2. Supabase Vault for the seed: `vault.decrypted_secrets` decrypts for any SQL session, including connectors.
3. A generic "sign these bytes" route: a signing oracle for whoever holds an admin session, and the rules could not
   see what a pass says. Only invites are signed from a CLI-built payload, after the checks of §3.3.6.
4. Cloudflare Workers: Ed25519 is there, but login and the database would be built by hand.

## 5. Cross-cutting

1. Security: whoever controls the Supabase project can sign any pass (put a second factor on that account). The
   function checks every caller with Auth, rules are checked on the server, and users never see each other's rows.
2. Rollout: a test project with a test owner key first, then the real key and its state (§3.8.5). Rollback: unset
   `DEVICE_ACCESS_ISSUER` and delete the sign-in link; the local owner key is still there unless the owner removed it.
3. Observability: the `audit` table; the function logs one line per call without secrets.
4. Consumers: only this repository's CLI; devices are unchanged.

## 6. Defaults chosen here (changeable)

`request --days 1 --kinds info`; rule `max_days` and every pass at most 30 days, the owner's local `pass` too;
agent names 1-23 letters, digits or `-`, and a rule's `sub` 1-40 without `_`, so `<sub>_<agent>` splits
one way; the login port 53682; `login` defaults to Google. Public sign-up is off: the owner creates each user
(`member add`), and Google or GitHub sign-in works for a created user whose verified email matches. `member add`
defaults: every device, `info,exec`, 7 days, may add devices.
