# Design: the pass issuer on Supabase

Status: accepted by the owner in chat on 2026-11-28 (asked to move pass issuing to Supabase). Wire contract v3 is unchanged: a
device sees the same pass, order, answer and owner record as before.

## 1. Context and scope

Today the owner's Mac holds the owner key (Keychain) and `pass` makes the user's key too, so a user's bundle is a
secret that travels in a zip (`cli/owner.go` `pass`, README "a secret like an API key"). This change moves the owner
key into a hosted issuer (one Supabase project: Auth, Postgres, one Edge Function) and lets a user make their own key,
log in and request a pass that the issuer grants by the owner's rules.

## 2. Goals and non-goals

Goals:
1. A user's private key is made on the user's machine and never leaves it; the pass the issuer returns is not a secret.
2. The owner key never leaves the issuer; the owner's Mac does not need it.
3. Rules per user (devices, kinds, max days); a request inside the rule is granted at once. (Until §3.12 any other
   request waited for the owner's approval; since §3.12 it is refused, naming the rule that would cover it.)
4. Revocation by the owner (any pass) or by the user (own passes) publishes the owner record from the issuer.
5. Every grant, refusal and revocation is in an audit table.
6. Nothing to run: free Supabase plan; the issuer is needed only to issue and revoke, never on the order path.
7. The real Jetson moves without any change on the device: the existing owner key and owner-record state are
   imported into the issuer.

Non-goals (could be goals, deliberately out):
1. Hardware-bound user keys (Secure Enclave is P-256 only; TPM later). Keys live in the user's store as today.
2. A web UI: the owner edits rules from the CLI (`member add`, §3.11) and reads the audit in the Supabase dashboard.
3. Delegation chains (root key over an issuer key): needs a contract change.
4. Keeping the project awake on the free plan: a paused project means no new passes or revocations until it is woken.

## 3. The design

### 3.1 Flow before and after

Before: owner `pass` → owner's Mac makes the user's key and pass → bundle (secret) to the user → user `use` → orders.

After:
1. Once, the owner: create the project, `supabase db push --remote` (tables; without `--remote` CLI 3.4 pushes to a local database), `supabase config push` (auth: providers,
   redirect URL), `supabase functions deploy issuer`, set the function secrets (§3.4) with `supabase secrets set
   --env-file` from a pipe, add a rule row per user in the dashboard.
2. A user: `device-access login` (browser, GitHub or Google, OAuth PKCE), then `device-access request jetson,pi-2
   --kinds info,exec --days 3 [--agent claude]`. The CLI makes the user's key on first use, sends only its public
   key, receives the pass and keeps key + pass in its store as the default user, exactly as `use` does.
3. Inside the rule: the pass comes back at once. Otherwise the issuer refuses it (403) and names the `member add` that
   would widen the rule (§3.12; until then the request waited for `device-access approve <id>`).
4. Orders: unchanged (`info`, `exec`).
5. Revoke: `device-access revoke <jti>` (owner: any pass; user: own pass) → the issuer marks it, signs the next owner
   record and puts it through every gateway; devices fetch it within OWNER_RECORD_EVERY_S (300 s).
6. Owner device commands in issuer mode: `add` gets the owner key from the issuer and the invite signed by the
   issuer; `add`/`enroll` register the pinned device key in the issuer; `pass` (cloud agents) makes the sender key
   locally and asks the issuer to sign the pass as the owner; `init` refuses (the owner key is in the issuer).

### 3.2 Issuer mode, all explicit

1. `DEVICE_ACCESS_ISSUER` = the project URL (`https://<ref>.supabase.co`). Set: every owner signing goes through the
   issuer and the local owner key is never read. Unset: the sign-in link `login` kept (§3.11.1), else the local mode.
2. `DEVICE_ACCESS_ISSUER_KEY` = the project's publishable key (public; sent as `apikey`). Required in issuer mode.
3. `DEVICE_ACCESS_ISSUER_TOKEN` = an access token to use instead of the stored session (tests, CI). Optional.
4. The session from `login` is stored in the user's store, account `issuer-session` (access token, refresh token,
   expiry, user id, email); an expired access token is refreshed once before a call.
5. Login redirect: `http://127.0.0.1:53682/callback` (fixed port, in the project's redirect allow list).

### 3.3 HTTP contract (CLI ↔ function)

Base `${DEVICE_ACCESS_ISSUER}/functions/v1/issuer`. Headers: `apikey`, `Authorization: Bearer <access token>`,
`Content-Type: application/json`. Errors: non-2xx with `{"error": "<one sentence>"}`; the CLI prints it, exits 1.

1. `GET /owner-key` (any user) → `{"owner_key": "<b64>"}`.
2. `POST /pass` → body `{"sender_key", "devices": [..], "kinds": [..], "days": n, "agent"?: name, "sub"?: name}`.
   `sub` only from an admin (the owner's `pass`; rules are not applied). A user's `sub` is the rule's `sub`, or
   `<rule.sub>_<agent>`. 200 `{"pass", "jti", "exp", "sub", "via"}`, `via` being how the pass was granted, the word
   the grant's audit row keeps (`issuer_grant`, `detail.via`): `rule` or `owner` (`approval` before §3.12); 400 bad
   input; 403 no rule, or a request outside the rule, with the `member add` that would widen it (§3.12.1); 404 unknown
   device; 409 the cap of §3.9, or the rule changed while the pass was signed.
3. `GET /requests` and 4. `POST /approve`: removed by §3.12 (404 "no route").
5. `POST /revoke` `{"jti"}` → admin: any pass; user: own pass; an already revoked jti publishes the current record
   again. 200 `{"rev_seq", "timestamp_us", "results": [{"gateway", "status", "detail"}], "read_back"}` when at least
   one gateway took it, else 502 with the same body (the state is stored; revoke again republishes). `results` and
   `read_back` go to an admin only (§3.12.7); a user's answer is `{"rev_seq", "timestamp_us"}` and the `error`.
6. `POST /sign-invite` (admin) `{"invite": {..wire.Invite..}}` → `{"blob"}`; checked: `v` 3, `typ` invite,
   `owner_key` = the issuer's key, name pattern, `exp` within 7 days.
7. `POST /devices` (admin) `{"name", "key"}` → `{"ok": true}` (upsert); 409 when another name holds the key or 64
   devices are registered (§3.12.6).
8. `POST /import` (admin, once, for an existing owner key) `{"rev_seq", "timestamp_us", "revoked": {"<jti>": exp}}`
   → sets the owner record state when it is newer and stores the revoked jtis.
9. Added by §3.11: `GET /me` (any user), `GET /members`, `POST /member-add`, `POST /member-remove` (admin),
   `POST /device-remove` (admin or a member who may add devices); `/sign-invite` and `/devices` also take a member who
   may add devices; `/pass` takes `"devices": ["*"]`.

### 3.4 Function secrets (required; a missing one is a 500 "issuer misconfigured: <NAME> is not set")

1. `OWNER_SEED`: b64url of the 32-byte owner seed (the same text as Keychain `owner-key`). Never logged or returned.
2. `ISSUER_ADMINS`: comma-separated Supabase Auth user ids that are the owner.
3. `PKARR_GATEWAYS`: comma-separated gateway URLs for the owner record.

### 3.5 Data (Postgres; RLS on and no policies: only the function, with the service key, reads or writes)

1. `devices(name pk, node_key, updated_at)`.
2. `rules(user_id pk → auth.users, sub unique ^[A-Za-z0-9-]{1,40}$, devices[] (names, or `{*}` since §3.11), kinds[],
   max_days 1..30, note, may_add_devices (§3.11))`; `devices` also has `added_by` (§3.11).
3. `requests`: unused since §3.12 (it held the requests outside a rule that waited for an approval); kept with its rows
   as history, dropped in a later release once the owner agrees.
4. `passes(jti pk, user_id, sub, sender_key, hosts jsonb, kinds[], exp, issued_at, revoked_at, revoked_by)`; since
   §3.12 also `via` (`owner`, `rule`, `approval` before §3.12) and `email` (the holder's, lowercase, at the grant).
5. `owner_record(id = 1, rev_seq, timestamp_us)`.
6. `audit(id, at, user_id, action, detail jsonb)`.
7. `revoke_and_next(jti, by)`: one transaction: mark the pass revoked (if not yet), `rev_seq + 1`,
   `timestamp_us = greatest(now in µs, previous + 1)`, return them and the revoked jtis whose `exp` is later than one
   day ago (as `cli/owner.go` `current`). Executable by the service role only.

### 3.6 Formats the function reproduces (Go is the reference)

Signed blob, owner entries (7 jtis per `revoked=`), DNS record under `_dap.<z32>`, BEP44 signable, gateway PUT payload
and URL: byte vectors in `supabase/functions/issuer/testdata/vectors.json`, made and checked by
`go test ./internal/issuervectors`; the TypeScript tests compare against the same file.

### 3.7 Failure handling

1. Issuer paused or down: existing passes keep working; `request`, `pass`, `revoke`, `add` fail loud with the
   issuer's error. Revocation therefore depends on the issuer: keep passes short (default `--days 1`).
2. No gateway takes the owner record: the state is stored, 502; `revoke <jti>` again republishes.
3. A crash between marking and publishing: same as 2; the next revoke publishes the newest state.
4. Two revokes at once: serialized by `revoke_and_next` (row lock on `owner_record`); each publishes a newer
   timestamp; a node keeps the newest.

### 3.8 Changes after the first review (binding)

The first review's findings and what binds the issuer since, each point below with the finding it closes.

1. Owner-record capacity (finding 1). One owner record lists at most 24 unexpired revoked jtis. Nothing that is listed
   is ever dropped before its expiry plus one day. Until §3.12: 8 of them were kept for the owner (a non-admin's
   revoke stopped at 16, an admin's at 24, `/import` at 24). Since §3.12.3: every revoke and `/import` stops at 16, and
   the last 8 are member remove's.
2. One writer of the owner record (finding 2). Before it publishes, every writer reads the newest owner record from
   every gateway and checks its signature with the owner key. If a verified record is newer than the writer's own
   last state, the writer publishes nothing and fails loud: the issuer with 409 "the board holds an owner record newer
   than the issuer's (timestamp <t>): import the state of the Mac that published it with device-access import"; the
   Mac's local `revoke` with "the board holds an owner record this Mac did not publish (timestamp <t>): revoke
   through the issuer". When no gateway answers that read (a verified record or a 404), the writer stores and
   publishes nothing: the issuer with 502, the Mac with "before the write no gateway answered the read of the owner
   record (...); nothing was stored or published". The setup imports the Mac's state before any rule exists
   (supabase/README.md order).
3. Read-back (finding 6). After the PUT, the issuer reads the newest owner record back from every gateway; the answer
   carries `read_back: [{"gateway", "timestamp_us" | null}]`. The newest verified record served decides (CONTRACT.md
   Senders 5); a gateway that answered the PUT 409 counts through the record it serves. Newer than the new state: the
   issuer reads its stored state again; when that reached the newest, the record is its own later revoke (built under
   the row lock after this state was stored, so it lists this jti) and the answer is 200; else another writer's, 409
   with the text of 2, the state stays stored and nothing more is published. Nothing newer: 502 "no gateway took the
   owner record" or "published but not read back" when no gateway serves the new timestamp (the state is stored;
   revoke again republishes).
4. The owner's routes need a second factor (finding 3; since §3.11 only once the owner has a verified one). `/members`, `/member-add`, `/member-remove`, `/sign-invite`, `/devices`, `/device-remove`, `/import`,
   `/pass` with `sub`, and `/revoke` of a pass that is not the caller's require the access token's claim `aal` =
   `aal2`; otherwise 403 "the owner's commands need a second factor: run device-access mfa enroll, then log in
   again". A user's own routes stay at `aal1`. The CLI: `mfa enroll` (TOTP: prints the otpauth URI and secret for an
   authenticator app, asks one code, verifies it), and `login` asks for a code when the user has a verified TOTP
   factor and the session is `aal1`, so the stored session is `aal2`.
5. Import of the Mac's ledger (findings 4 and 7). `POST /import` body `{"rev_seq", "timestamp_us", "revoked": {jti: exp},
   "passes": {jti: exp}}`: `passes` are the Mac's granted passes, kept as imported passes that only an admin can
   revoke. Every jti is 32 lowercase hex, every exp an integer in (0, now + 31 days]; more than 24 listed revocations
   after the import → 409 and nothing stored. The CLI: `device-access import` (owner, issuer mode) sends the Mac's
   local `passes` and `revocations` state; it reads those two accounts, never the local owner key.
6. Login without OAuth and login safety (findings 5 and 8). `login --password` signs in a user the owner created with
   email and password (the password from a prompt without echo, or one line on stdin), then the second factor as in 4.
   OAuth (`login`, GitHub or Google) needs the owner's OAuth app (supabase/README.md). The callback server answers
   only requests that carry a `code`; an `error` on the callback is printed with control characters removed and the
   login keeps waiting (Ctrl-C ends it), so a web page or a local process cannot end the login or write to the
   terminal. The live test covers `login --password`, the second factor and a refresh (I8: the stored `aal2` session
   is made to look expired, and the next owner call refreshes it through a loopback relay that writes the CLI's calls
   to the transcript). PKCE is covered only against the fake Auth of `cli/issuer_test.go`.

### 3.9 A cap on each user's live passes (binding; review round 2, finding B1, decided 2026-11-30)

A user holds at most 8 live passes (unrevoked, unexpired) not granted via `owner`: `issuer_grant` counts them under a
per-user advisory lock and answers `too_many_passes`, and `POST /pass` answers 409 "you hold 8 live passes, the most
one user may hold: the first of them expires at <time> UTC and frees a place; device-access logout on a machine you no
longer use revokes the passes it holds and frees their places now" (the time read from `passes` after the refusal;
since 2026-12-01 `logout` revokes the passes its machine got, as the user's own revokes); nothing is recorded. 8 is
the number of places in the owner record that only member remove fills (§3.12.3), so one member remove always lists
every live pass of the member. The owner's own passes (`pass <sub>`, via `owner`) are not counted, also when the owner
has a rule of his own: since §3.12 the count reads `passes.via`, and until then it counted every pass of the user id.
Migration `20261130120000_issuer_live_pass_cap.sql` (the count by `via`: `20261201200000_issuer_rules_only.sql`).

### 3.10 Renewal of a pass from the issuer, in the CLI (decided 2026-12-01, changed by §3.12)

The database, the wire and the devices are unchanged. When the CLI gets a pass from the issuer (200), it keeps what
the pass was asked for beside it in the store item `renewal:<name>` (`cli/renewal.go`). Before `info` and `exec` send
an order with that pass, the CLI checks it (§3.12.5) and, once less than half of its life is left (from the time the
CLI got it to its `exp`: a pass has no issued-at) or it has run out, sends `POST /pass` on the same sender key with
the stored session: what the pass was asked for, cut to the rule of the moment, so a narrowed rule gives a narrower
pass. The old pass is not revoked and counts toward the cap of §3.9 until its `exp`. A failure leaves a valid pass in
use and is not retried for an hour; a pass that cannot carry the order stops the command, naming the failure. `info`
and `exec` take an flock on `<config dir>/renewal.lock` around look, renew and store, and look again under it;
`request`, `use` and `logout` take it too. The item applies to the pass of its `sender_key`, so a pair left
half-written by a crash still follows the item, and a bundle kept with `use` (another key) never renews. Until §3.12 a
pass granted from an approval had its renewal off (the item kept `via` and `off`); such an item is read now as one of a
pass by rule. A CLI of v0.3.0 reads `sender:<name>` as before and never reads the new item.

### 3.11 The member flow (decided 2026-12-01)

Goal: the owner hands the tool to a group: a member signs in with Google and uses the group's devices, adding new ones,
with no dashboard, no variable and no request before the first `exec`. Wire, devices and node are unchanged.

1. **Sign-in link.** `<project URL>#<publishable key>`, both public. `login <sign-in link>` keeps it in `<config dir>/sign-in-link`;
   `openIssuer` reads `DEVICE_ACCESS_ISSUER` first (it wins), then the kept link, else the local mode. `link` prints
   the link of the issuer in use; `status` says where it came from; `logout` keeps the link.
2. **Sign-in.** `login` opens Google by default (`--provider github`, `--password` stay). Sign-up stays off: Auth links
   a Google identity to the existing user of its verified email and checks `DisableSignup` only when it would create a
   user (supabase/auth `internal/api/external.go`, quoted in docs/issuer.md).
3. **Members.** The `rules` table is the list of members. `POST /member-add` `{"email", "devices", "kinds",
   "max_days", "may_add_devices"}` (owner) finds the Auth user of the email (`issuer_user_id`, security definer on
   `auth.users`) or creates one with Auth's admin API (`POST /auth/v1/admin/users {email, email_confirm: true}`, the
   secret key as apikey), then `issuer_member_add` writes the rule: a new rule's `sub` is the email's local part in
   `[a-z0-9-]`, at most 34 characters, made unique with `-2`, `-3`, ...; an existing rule keeps its `sub`. 200 `{"email",
   "user_id", "user_created", "rule": "added"|"updated", "sub", "devices", "kinds", "max_days", "may_add_devices"}`.
   A named device must be registered (404). `GET /members` → `{"members": [{"email", "sub", "devices", "kinds",
   "max_days", "may_add_devices"}]}`. `POST /member-remove` `{"email"}` → since §3.12.4 in two steps: the rule and the
   member's devices go first, then his live passes are revoked in one owner record that the function publishes as a
   revoke does (one-writer check first, read-back after): 200 `{"email", "rule_deleted", "devices_removed",
   "owner_passes", "revoked": [jti], "rev_seq"?, "timestamp_us"?, "results"?, "read_back"?}`, 502 or 409 with the same
   body and `error` (and `not_revoked` when there was no room). No live pass and none listed: nothing is published.
   (Until §3.12 one transaction did both, all or nothing.) `member add` of an existing member answers `revoked` too
   (§3.12.5).
4. **Every device.** A rule's devices `{*}` covers every device of the owner, present and future. A request for
   `["*"]` names the devices registered at that moment that the rule covers, sorted by name; none is 404, more than 64
   (the most one pass names, `MAX_DEVICES`) is 400 "name the devices you need" (since §3.12.6 the issuer registers at
   most 64).
5. **Members add devices.** `/sign-invite`, `/devices` and `/device-remove` take the owner or a member whose rule says
   `may_add_devices` (`requireAdder`). A member signs invites for new names only (409 for a registered one) and
   registers a new device only (`issuer_add_device`, `added_by` = the member; another key under a held name is 409):
   only the owner re-pins a device. `POST /device-remove` `{"name"}` → `{"removed"}`: the owner any device, a member
   one he added (403 otherwise); nothing is revoked. Every call has its audit row with the caller's id.
6. **The second factor is optional and enforced once enrolled.** `GET /auth/v1/user` answers the caller's factors;
   one with status `verified` makes the owner's routes (and a member's adding of devices) need `aal` = `aal2`, the
   §3.8.4 refusal and its text; without one, `aal1` is accepted. A user's own routes take `aal1` as before.
7. **The pass comes by itself.** `GET /me` → `{"email", "admin", "rule": null | {"sub", "devices", "kinds",
   "max_days", "may_add_devices"}, "registered": [{"name", "node_key"}], "all_devices"?: [..], "live": [jti]}`,
   `registered` being the registered devices the rule covers now (the owner's too since §3.12.8; `all_devices`, every
   one, for an admin only), `live` the caller's passes neither revoked nor expired (§3.12.5). When `info` or `exec`
   names a device and a logged-in user has no pass, the CLI reads `/me`; a rule that covers the device gives `POST
   /pass` for `*` (a rule of every device) or the covered registered devices, the rule's kinds, one day (every
   `max_days` is at least 1), kept with its renewal item under the renewal lock, as `request` keeps a pass. A rule
   that does not cover it, or no rule, stops the command with the `member add` to ask the owner for. A bundle is never
   replaced.
8. **Compatibility.** Migration `20261201120000_issuer_lab_members.sql` first, then the function: the v0.4.0 function
   reads the new schema unchanged (it names its columns; a rule `{*}` grants it nothing). The v0.4.0 CLI decodes
   answers with `json.Unmarshal`, which ignores the fields it does not know, and sends bodies the new function takes
   unchanged. The new CLI against the v0.4.0 function: everything it had works; `GET /me` is a 404, which the pass by
   rule and `status` name, and `request` on a 202 now exits 1 (the request id still on stdout).

### 3.12 Passes only by rule, and room for member remove (decided 2026-12-01)

A review of the issuer's business rules found an approval that never expired and outlived a member remove and a
narrowed rule, a member remove that was all or nothing and blocked by the owner record's capacity, and passes left
wider than a narrowed rule. Binding since migration `20261201200000_issuer_rules_only.sql`; the SQL scenarios are
`supabase/tests/issuer_rules_test.sql` (`supabase test db`).

1. **No approvals.** A pass comes from the member's current rule (`POST /pass` without `sub`) or from the owner's own
   `pass` (with `sub`). A request outside the rule is a 403 "<what>: outside your rule; a pass comes only from your
   rule, so ask the owner to widen it: device-access member add <your email> --devices .. --kinds .. --days ..
   [--no-add]", the whole rule widened (member add writes every field it is given or its default); without a rule a
   403 naming `member add`. The email is written as a placeholder: a refusal's text reaches the function's log line,
   which names no email. A device the rule does not name gets the same answer whether it is registered or not, so a
   member learns nothing of other devices. `issuer_request`, `issuer_approve`, `issuer_pending`, the routes
   `/requests` and `/approve` and the CLI's `approve` are gone; the table `requests` stays, unused, its rows as history
   (a DROP TABLE waits for the owner's own yes; a later release drops it). `request` stays: a pass
   by the rule now, for an agent name (a key of its own, `<sub>_<agent>` on the devices, revoked apart) or narrower
   than the rule (`--kinds info`); `info` and `exec` alone never give either.
2. **The grant reads the rule again.** `issuer_grant(p_user_id, p_email, p_jti, p_sub, p_sender_key, p_hosts,
   p_kinds, p_days, p_exp, p_via)`, via `rule`, under the user's advisory lock (which member add, member remove and
   `issuer_revoke_member` take too): no rule is `no_rule`, a `sub` or a pass the rule does not cover is
   `outside_rule`, both a 409 "your rule changed while the pass was being signed: run the command again"; the cap of
   §3.9 counts the passes not via `owner`. The pass keeps `via` and the holder's email.
3. **Room in the owner record.** One record lists at most 24. Every revoke that adds a jti (a user's own, `logout`,
   the owner's revoke of one pass, a narrowed rule's) and `/import` stop at 16 listed (409 "the owner record has no
   room for this revoke: <n> revoked passes would be listed, over the 16 a revoke may list (one record holds 24; the
   other 8 are kept for device-access member remove); a place frees a day after a listed pass expires; nothing was
   stored"). The last 8 places are filled only by member remove (`issuer_revoke_member` with `p_remove`). One user holds at most 8
   live passes not via `owner` (§3.9), so one member remove always lists every live pass of the member, as long as no
   earlier member remove's passes are still listed (each leaves a day after its exp, at most `max_days` plus a day).
   A member remove that finds no room deletes the rule and the member's devices all the same and answers 409 with
   each pass that stays valid and its exp. A revoke of a jti listed already adds nothing: it stores and publishes the
   next record whatever the count, so a 502 is always mended by the same revoke. The owner no longer has 8 places of
   his own for single revokes; rejected: three levels (users 8, the owner 16, member remove 24), which halves the
   places `logout` uses. Revisit when users' revokes are seen filling the 16 the owner's single revokes need.
4. **Member remove in two steps.** `issuer_member_remove(p_by, p_user_id, p_email)` under the user's grant lock
   deletes the rule (from then on no pass is granted) and the devices the member added, with no publication and no
   room needed, and answers `live` (his live passes not via `owner`), `listed` (his revoked passes still listed),
   `owner_passes` and `found`. Then the function checks the board (§3.8.2), `issuer_revoke_member` revokes the live
   passes and stores the next record, and the function publishes it (§3.8.3). A refusal after step 1 (no gateway
   answered, a newer record, no room) carries what step 1 did (`rule_deleted`, `devices_removed`, `owner_passes`,
   `not_revoked`). Run again, member remove publishes the next record whenever the member has revoked passes still
   listed, so one that stored and did not publish (502) publishes. The member is every user id of his email: the Auth
   user, and the user ids on passes that carry the email, so a member whose Auth user was deleted in the dashboard is
   still found (delete in the dashboard after member remove, docs/issuer.md). The owner's live passes for the member's
   name (`<sub>`, `<sub>_<agent>`, via `owner`) are named with their revoke command and not revoked: they are the
   owner's, may serve another purpose (a CI named after a person), and are not under the cap the 8 places count on.
5. **A narrowed rule, and the CLI's check before an order.** `issuer_member_add` answers `uncovered`, the member's
   live passes not via `owner` that the rule as written does not cover (a device it does not name, a kind, or more
   whole days than `max_days`, the days rounded from `exp - issued_at`); when there are some, member add revokes them
   in one record as member remove does, but within the 16 every other revoke has: a narrowed rule never takes member
   remove's places. When they do not fit, the rule is written all the same and the 409 names each pass that stays
   valid until its exp. The CLI, before every `info` and `exec` with a pass from the issuer, reads
   `GET /me` within 20 s: a pass not in `live` (revoked), one that does not name the device, and one whose node key
   for the device is not the one `registered` holds (the device was removed and added again) are replaced by a pass
   by the rule before the order; one past half its life is renewed (§3.10). A fresh pass is what the old one was asked
   for cut to the rule of the moment (`byRule`: devices the rule covers among those asked, `*` for a rule of every
   device, the kinds it allows, at most `max_days`). When the issuer does not answer, a valid pass carries the order
   and one stderr line says it was not checked. A pass the owner narrowed works until the device learns of its
   revocation (up to 5 min), as any revoked pass.
6. **Devices.** `devices.node_key` is unique: a key another name holds is refused for the owner (409 naming that name)
   and for a member; a new name when 64 are registered is refused (409), at `/sign-invite` before the device joins
   and at `/devices`, under one advisory lock for every device write; an owner's re-pin with another key makes the
   device his (`added_by` null). Member remove takes the devices the member added off the list: no new pass names
   them, a pass granted before still works on them until its exp, and each runs until `uninstall`.
7. **Answers.** A user's revoke answer carries no gateway's text (`results`, `read_back` and the per-gateway reads in
   an error go to an admin only); a bad `ISSUER_ADMINS` entry is named by its place, never its text (the 500 reaches
   callers without a token); a body whose `Content-Length` is over 192 KiB is a 413 before it is read.
8. **`/me` for the owner.** `registered` follows the rule for everyone (an owner whose rule names some devices got
   every device there and so never a pass by rule); `all_devices` is every device, for an admin only, which `devices`
   lists for the owner.
9. **The CLI beside it.** `pass --days` is 1 to 30 in both modes, checked before anything is signed, and the local exp
   is computed in seconds (a `time.Duration` of 106752 days overflowed to an exp in 1989; a pass over 31 days blocked
   `import`); `member add --days` and `request --days` alike. A local `revoke` of a pass that expired over a day ago is
   refused as an unknown one (it was stored and published listing nothing). `use` takes the renewal lock, so a renewal
   never writes over a bundle kept meanwhile; a lock held for the whole patience says to run the command again. `add`
   through an issuer says which issuer and owner key the device will trust before it prints the line (a kept sign-in
   link sends every owner command to its group); `revoke` of a jti the issuer does not know names the issuer asked.
   One function, `getPass`, gets and keeps every pass from the issuer (`request`, the first pass, a fresh one).
10. **Compatibility.** Migration first, then the function, right after (the migration's header: the function of
    v0.8.0 grants nothing in between, and its rollback needs the old schema back first). The CLI of v0.8.0 against
    the new function: `request` outside the rule exits 1 with the 403 instead of a request id, `approve` is a 404, a
    renewal outside a narrowed rule fails as any refused renewal. The new CLI against the function of v0.8.0: `GET /me`
    without `live` skips that check; the rest works as against the new one.

## 4. Alternatives considered

1. OpenBao or Vault: needs a server to run; rejected by the owner: no server to run is the point.
2. Supabase Vault for the seed: `vault.decrypted_secrets` decrypts for any SQL session, including connectors.
3. A generic "sign these bytes" route for the CLI to build every format in Go: a signing oracle for whoever holds an
   admin session, and the rules could not see what a pass says. Only invites are signed from a CLI-built payload,
   after the checks in §3.3.6.
4. Cloudflare Workers: Ed25519 documented, but login and database would be built by hand.

## 5. Cross-cutting

1. Security: who controls the Supabase project can sign any pass (second factor on that account). The function
   checks every caller with Auth; rules are checked on the server; users never see each other's rows.
2. Rollout: test project with a test owner key and the Lima VM first; then import the real key and state
   (`supabase secrets set` from a pipe, `/import`), with no change on the Jetson. Rollback: unset
   `DEVICE_ACCESS_ISSUER`; the Keychain copy of the owner key is removed only by the owner.
3. Observability: the `audit` table; the function logs one line per call without secrets.
4. Consumers: only this repository's CLI; devices are unchanged.

## 6. Defaults chosen here (changeable)

`request --days 1 --kinds info`; rule `max_days` and every pass at most 30 days, the owner's local `pass` too (§3.12.9);
agent names 1-23 letters, digits or `-` and a rule's
`sub` 1-40 without `_`, so `<sub>_<agent>` is a wire name that splits one way; the login port 53682; `login`
defaults to Google (GitHub before §3.11). Public sign-up is off: the owner creates each user (`member add`), and Google
or GitHub sign-in works for a created user whose verified email matches (Supabase Auth has no switch for "email sign-up
off, OAuth sign-up on"). `member add` defaults: every device, `info,exec`, 7 days, may add devices.
