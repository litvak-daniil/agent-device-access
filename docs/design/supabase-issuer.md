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
3. Rules per user (devices, kinds, max days); a request inside the rule is granted at once, any other request waits
   for the owner's approval.
4. Revocation by the owner (any pass) or by the user (own passes) publishes the owner record from the issuer.
5. Every grant, refusal, approval and revocation is in an audit table.
6. Nothing to run: free Supabase plan; the issuer is needed only to issue and revoke, never on the order path.
7. The real Jetson moves without any change on the device: the existing owner key and owner-record state are
   imported into the issuer.

Non-goals (could be goals, deliberately out):
1. Hardware-bound user keys (Secure Enclave is P-256 only; TPM later). Keys live in the user's store as today.
2. A web UI: the owner edits rules and reads the audit in the Supabase dashboard; approval is a CLI command.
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
3. Inside the rule: the pass comes back at once. Otherwise: the request is stored as pending and the CLI says so; the
   owner runs `device-access approve` (lists pending) and `device-access approve <id>`; the user runs the same
   `request` again and gets the pass.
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
   the grant's audit row keeps (`issuer_grant`, `detail.via`): `rule`, `approval` or `owner` (added 2026-12-01, §3.10;
   a CLI that does not know the field ignores it); 202 `{"request_id", "status": "pending"}`; 400 bad input; 404
   unknown device.
3. `GET /requests` (admin) → `{"requests": [{"id", "email", "devices", "kinds", "days", "agent", "created_at"}]}`.
4. `POST /approve` (admin) `{"request_id"}` → `{"status": "approved"}`. The next `/pass` of that user with the same
   sender key, the same devices and kinds and at most those days uses the approval up.
5. `POST /revoke` `{"jti"}` → admin: any pass; user: own pass; an already revoked jti publishes the current record
   again. 200 `{"rev_seq", "timestamp_us", "results": [{"gateway", "status", "detail"}]}` when at least one gateway
   took it, else 502 with the same body (the state is stored; revoke again republishes).
6. `POST /sign-invite` (admin) `{"invite": {..wire.Invite..}}` → `{"blob"}`; checked: `v` 3, `typ` invite,
   `owner_key` = the issuer's key, name pattern, `exp` within 7 days.
7. `POST /devices` (admin) `{"name", "key"}` → `{"ok": true}` (upsert).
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
3. `requests(id, user_id, sender_key, devices[], kinds[], days, agent, status pending|approved|used, created_at,
   decided_at, decided_by)`; at most one pending request per user.
4. `passes(jti pk, user_id, sub, sender_key, hosts jsonb, kinds[], exp, issued_at, revoked_at, revoked_by)`.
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

### 3.8 Changes after the first review (binding; report `.worktrees/agent-device-access-issuer-review.md`, outside the repo)

1. Owner-record capacity (finding 1). One owner record lists at most 24 unexpired revoked jtis. 8 of them are kept for
   the owner: a revoke by a non-admin is refused with 409 "the revocation list has no room left for users; ask the
   owner to revoke" when the list would exceed 16; an admin revoke may fill it to 24. `/import` counts against the same
   24. Nothing that is listed is ever dropped before its expiry plus one day.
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
4. The owner's routes need a second factor (finding 3; since §3.11 only once the owner has a verified one). `/requests`, `/approve`, `/sign-invite`, `/devices`, `/import`,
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

A user holds at most 8 live passes (unrevoked, unexpired) through a rule or an approval: `issuer_grant` counts them
under a per-user advisory lock and answers `too_many_passes`, and `POST /pass` answers 409 "you hold 8 live passes,
the most one user may hold: the first of them expires at <time> UTC and frees a place; device-access logout on a
machine you no longer use revokes the passes it holds and frees their places now" (the time read from `passes` after
the refusal; since 2026-12-01 `logout` revokes the passes its machine got, as the user's own revokes); nothing is
recorded and an approval met at the cap is not used up. 8 is the owner's reserve in the owner record (24 listed, 16 for
users), so the owner can always revoke every pass of one user whose session was stolen. The owner's own passes
(`pass <sub>`, via `owner`) are not counted. Migration `20261130120000_issuer_live_pass_cap.sql`; the function is
deployed before it (the old function would take the new outcome for a grant).

### 3.10 Renewal of a requested pass, in the CLI (decided 2026-12-01)

The database, the wire and the devices are unchanged; the function's 200 to `POST /pass` says `via` (§3.3.2). When
`request` gets a pass (200), the CLI keeps the request and that `via` beside it in the store item `renewal:<name>`
(`cli/renewal.go`). Before `info` and `exec` send an order with that pass, once less than half of its life is left
(from the time the CLI got it to its `exp`: a pass has no issued-at) or it has run out, the CLI sends the same
`POST /pass` again on the same sender key with the stored session, and keeps the new pass; the old one is not revoked
and counts toward the cap of §3.9 until its `exp`. A failure leaves a valid pass in use and is not retried for an hour;
with a run-out pass the command fails, naming the failure, `login` and `request`. Only a pass granted by `rule`
renews: one granted from an `approval` (or with a `via` the CLI does not know) has its renewal off from the moment it
is stored, because the same request would be a new pending row, and `issuer_request` keeps one pending request per
user and replaces any other. Such a pass is used as it is; `status` says why it does not renew, `info` and `exec` say
nothing while it is valid (for an unknown `via` they say it on every command), and a run-out one fails naming the same
`request`. A 202 at a renewal turns renewal off for the same reason. An answer without `via` (a function deployed
before it) renews as one by rule, so with such a function a pass from an approval ends at its first renewal with that
202. The function and the CLI deploy in either order: a CLI of v0.3.0 decodes the 200 with `json.Unmarshal` into a
struct, which ignores a field it does not know. `info` and `exec` take an flock on `<config dir>/renewal.lock` around
look, renew and store, and look again under it; `request` takes it before it asks. The item applies to the pass of
its `sender_key`, so a pair left half-written by a crash still follows the item (it renews, unless the item is one of
a pass from an approval), and a bundle kept with `use` (another key) never renews. A CLI of v0.3.0 reads `sender:<name>` as before and never reads the new item; a pass its `request` stores later
under the same name has the same key and renews with the item's request.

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
   "max_days", "may_add_devices"}]}`. `POST /member-remove` `{"email"}` → `issuer_member_remove` deletes the rule and
   revokes every live pass of the user in one transaction (under the owner record's row lock and the user's grant
   lock, the owner's limit of 24 listed), and the function publishes that record as a revoke does (one-writer check
   first, read-back after): 200 `{"email", "rule_deleted", "revoked": [jti], "rev_seq"?, "timestamp_us"?, "results"?,
   "read_back"?}`, 502 with the same body when stored but not published. No live pass: nothing is published.
4. **Every device.** A rule's devices `{*}` covers every device of the owner, present and future. A request for
   `["*"]` names the devices registered at that moment, sorted by name; none is 404, more than 64 (the most one pass
   names, `MAX_DEVICES`) is 400 "name the devices you need". The stored pending request names them, so an approval
   never covers a device the owner did not see.
5. **Members add devices.** `/sign-invite`, `/devices` and `/device-remove` take the owner or a member whose rule says
   `may_add_devices` (`requireAdder`). A member signs invites for new names only (409 for a registered one) and
   registers a new device only (`issuer_add_device`, `added_by` = the member; another key under a held name is 409):
   only the owner re-pins a device. `POST /device-remove` `{"name"}` → `{"removed"}`: the owner any device, a member
   one he added (403 otherwise); nothing is revoked. Every call has its audit row with the caller's id.
6. **The second factor is optional and enforced once enrolled.** `GET /auth/v1/user` answers the caller's factors;
   one with status `verified` makes the owner's routes (and a member's adding of devices) need `aal` = `aal2`, the
   §3.8.4 refusal and its text; without one, `aal1` is accepted. A user's own routes take `aal1` as before.
7. **The pass comes by itself.** `GET /me` → `{"email", "admin", "rule": null | {"sub", "devices", "kinds",
   "max_days", "may_add_devices"}, "registered": [{"name", "node_key"}]}`, `registered` being the devices the rule
   covers now (every one for an admin). When `info` or `exec` names a device and a logged-in user has no pass, or a
   pass from the issuer (with its renewal item) that does not name it, the CLI reads `/me`; a rule that covers the
   device gives `POST /pass` for `*` (a rule of every device) or the covered registered devices, the rule's kinds, one
   day (every `max_days` is at least 1), kept with its renewal item under the renewal lock, as `request` keeps a pass.
   A rule that does not cover it, or no rule, stops the command with what to run; nothing is requested, so nothing
   waits. A bundle is never replaced.
8. **Compatibility.** Migration `20261201120000_issuer_lab_members.sql` first, then the function: the v0.4.0 function
   reads the new schema unchanged (it names its columns; a rule `{*}` grants it nothing). The v0.4.0 CLI decodes
   answers with `json.Unmarshal`, which ignores the fields it does not know, and sends bodies the new function takes
   unchanged. The new CLI against the v0.4.0 function: everything it had works; `GET /me` is a 404, which the pass by
   rule and `status` name, and `request` on a 202 now exits 1 (the request id still on stdout).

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

`request --days 1 --kinds info`; rule `max_days` at most 30; one pending request per user (a different request replaces it,
so an approval never covers parameters the owner did not see); agent names 1-23 letters, digits or `-` and a rule's
`sub` 1-40 without `_`, so `<sub>_<agent>` is a wire name that splits one way; the login port 53682; `login`
defaults to Google (GitHub before §3.11). Public sign-up is off: the owner creates each user (`member add`), and Google
or GitHub sign-in works for a created user whose verified email matches (Supabase Auth has no switch for "email sign-up
off, OAuth sign-up on"). `member add` defaults: every device, `info,exec`, 7 days, may add devices.
