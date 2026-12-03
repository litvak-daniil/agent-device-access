# agent-device-access contract v4: one Supabase project, the hub

Status: v4, since release v0.13.0; v3 is in git history. Everything here is bytes on the wire, rows in
the hub and files on disk.

The **hub** is one Supabase project. Auth logs in the owner, the members (people and agents) and the devices.
Postgres holds the rules, the devices and the orders with their answers. One Edge Function, `hub`, checks a member's
rule, signs each order with the owner key and manages devices and members. Realtime rings the doorbell: it tells a
device that an order waits and tells the member that the order was taken and answered. Nobody polls on a timer.

A device needs outbound TCP 443 to the project's host only. Trust: a device runs only an order the owner key signed;
a member takes only an answer the device's node key signed. Supabase is trusted for logins and to carry rows; a row
it did not get from the function is refused by the device.

## Parties and keys

1. **Owner**: an Auth user whose id is in the function secret `HUB_OWNERS` (comma-separated user ids). The **owner
   key** is an Ed25519 seed in the function secret `OWNER_SEED` (b64 of 32 bytes) and nowhere else.
2. **Member**: an Auth user with a row in `hub_members`: a person (Google, GitHub, or email and password) or an agent
   (email and password, given to it in two environment variables). A member holds no key. The member's **name** (1–64
   of `A-Z a-z 0-9 _ -`, never `owner` in any case) is the `sub` of the member's orders; the owner's orders carry
   `sub` `owner`.
3. **Device**: an Auth user the function creates at join, email `device-<name>-<8 random hex>@devices.invalid`, a
   random password of 32 bytes (b64). It keeps that login and its **node key** (an Ed25519 seed it makes itself) in
   its state directory. It signs every answer.
4. A device trusts exactly one owner key, the one its invite carried.
5. **The second factor**: a login with a verified TOTP factor, the owner's or a member's, needs a session that used it
   (`aal2`, a claim of the access token). The function refuses any other session of that login with 403 on every
   route, and the policies of `hub_orders` and `hub_answers` show it no row; `order_ring` still answers it the status
   of an order of that login whose id it gives. A login without a verified factor needs no `aal2`; a device's login
   has no factor.

## Encoding

1. `b64(x)`: base64url without padding. Public keys travel as `b64` of the raw 32 bytes.
2. A **signed blob** is the ASCII string `P + "." + b64(signature)`, where `P = b64(payload)`, `payload` is UTF-8
   JSON, and the Ed25519 signature is over the ASCII bytes of `P`. A verifier checks the signature over the `P` it
   received and only then decodes `payload`.
3. Times are Unix seconds (a number, fractions allowed). An order id is 32 lowercase hex characters. Device and member
   names are 1–64 of `A-Z a-z 0-9 _ -`.
4. The field `v` is `4` in every signed payload; a reader refuses another value.

## Payloads

1. **Order**, signed by the owner key, made by the function:
   `{"v":4,"typ":"order","order_id":"<id>","sub":"<member>[/<agent>]","host":"<device>","host_key":"<b64 node key>","kind":"<kind>","args":{...},"issued_at":<t>,"exp":<t>}`.
   `host` and `host_key` come from the device's `hub_devices` row when the function signs; `issued_at` is the hub's
   clock; `exp` is `issued_at + 300`. `/agent` is present when the CLI named an agent (`--agent`).
2. **Answer**, signed by the node key:
   `{"v":4,"typ":"answer","order_id":"<id>","host":"<device>","decision":"accepted"|"refused"|"interrupted","reason":"<code or empty>","sender":"<sub or null>","output":"<text>","exit_code":<int or null>}`.
   `sender` is the order's `sub`, `null` when the order's signature did not check (Node checks 0–1). `exit_code` is the
   exit status of an accepted `exec`, `null` in every other answer.
3. **Invite**, signed by the owner key, made by the function for the owner's `add`:
   `{"v":4,"typ":"invite","name":"<device>","owner_key":"<b64 pub>","hub":"https://<ref>.supabase.co","hub_key":"<publishable key>","token":"<b64 of 32 bytes>","kinds":["<kind>",...],"exp":<t>}`.
   `token` is the one-time join secret; the hub keeps only its sha256. The signature by the `owner_key` the invite
   carries catches an invite copied incompletely or edited; who made it comes from the owner pasting the line himself.
   `join` checks the signature, the name, that `hub` is an `https://` URL without a path, query, comma or whitespace
   (`http://127.0.0.1:<port>` and `http://localhost:<port>` are accepted for a local stack), the kinds, and `exp` against
   the device's clock with 300 s of slack.

## Kinds of command

1. `echo`, args `{"text": "<s>"}`: output is the text.
2. `sleep`, args `{"seconds": <n>}`, 0–3600: waits n seconds; output `slept <n>s`.
3. `info`, args `{}` (ignored), read-only: output is JSON text with exactly `hostname`, `os`, `arch`, `kernel`,
   `uptime_s`, `load1`, `mem_total_mb`, `mem_available_mb`, `root_free_mb` (what `df` shows as Avail), `node_version`.
   A fact that cannot be read is `null`. On a Windows device `arch` is the machine as Windows names it (`AMD64`,
   `ARM64`), `kernel` the version `<major>.<minor>.<build>`, `root_free_mb` the space on the system drive, and `load1`
   is `null`.
4. `exec`, args `{"cmd": "<non-empty string>", "timeout_s": <int 1..600>}`; `timeout_s` may be absent (then 60).
   1. `/bin/sh -c <cmd>` as the node's user, in `/`, in its own process group, stdin `/dev/null`. On a Windows device
      `cmd.exe /S /C "<cmd>"`, in the system drive's root, in a job object of its own, stdin `NUL`. **The installed
      node runs as root: a rule that grants `exec` on a device is root on that device.**
   2. Output is stdout and stderr combined; longer than 30720 bytes keeps the last 30720 under a first line
      `[device-access: output cut to its last 30720 of <N> bytes]`, so the signed answer fits `node_answer`'s 256 KiB;
      non-UTF-8 bytes become U+FFFD.
   3. `accepted` with `exit_code` = the shell's status, or 128 + the signal number.
   4. At `timeout_s` the whole group is killed (on Windows the job): `interrupted`, reason `timed out`, the output so
      far, `exit_code` null. A stop of the node (SIGTERM, Ctrl-C, a Windows service stop) does the same with reason
      `node stopped while running`.
   5. A background process loses its output pipe 1 s after the shell exits unless its output is redirected.
   6. `/bin/sh` cannot start: `refused`, reason `cannot start /bin/sh` (`cannot start cmd.exe` on Windows), the error
      as output.
   7. One order runs at a time on a device: `node_take` hands out one, and the node takes again after each answer.

## The hub's tables

All in the schema `public`, prefixed `hub_` so that they live next to v3's tables until those are dropped. Row level
security is on for every table and `anon` has no right on any of them. A Realtime channel joined without a session still
gets a frame with an empty record for each insert, update and delete of `hub_orders`: it learns when orders move,
nothing of them. Realtime checks no policy on a delete, so anyone logged in to the project may get the `order_id`, not
the content, of a deleted `hub_orders` row.

1. `hub_members`: `user_id` (uuid, primary key, references `auth.users` on delete cascade), `email` (the one the
   member was added with), `name` (unique), `devices` (text[], device names, or `{*}` for every device), `kinds`
   (text[]), `added_at`. Written by the function only. No right for `authenticated`.
2. `hub_devices`: `name` (primary key), `user_id` (uuid, unique, references `auth.users` on delete cascade), `node_key`,
   `kinds` (text[], what the device allows), `added_by`, `joined_at`, `last_seen`, `node_version`. Written by the
   function (join, remove) and by `node_take` (`last_seen`, `node_version`). No right for `authenticated`.
3. `hub_invites`: `token_sha256` (hex, primary key), `name`, `kinds`, `created_by`, `exp`, `used_at`. Function only.
4. `hub_orders`: `order_id` (text, 32 hex, primary key), `device` (uuid, the device's user id, references `auth.users`
   on delete cascade), `device_name`, `asked_by` (uuid, references `auth.users` on delete cascade), `sub`, `kind`,
   `signed` (the order blob), `status` (`new`, `taken`, `answered`, `expired`), `created_at`, `exp`, `taken_at`,
   `answered_at`, `rung_at`. Inserted by the function only, through `hub_order_add`. The service role may only
   `select`: a row changes only in an SQL function or in a delete that cascades from `auth.users`. `authenticated` may
   `select`; the policy shows a row to its device (`device = auth.uid()`) and to its member (`asked_by = auth.uid()`),
   and the restrictive policy `hub_orders_second_factor` only to a session that meets the second factor (Parties and
   keys 5). In the publication `supabase_realtime`.
5. `hub_answers`: `order_id` (primary key, references `hub_orders` on delete cascade), `signed` (the answer blob),
   `created_at`. Inserted only by `node_answer`; the service role may only `select`. `authenticated` may `select` the
   answer of an order the policy of `hub_orders` shows it, and the restrictive policy `hub_answers_second_factor` only
   to a session that meets the second factor. Not in the publication.
6. `hub_audit`: `id`, `at`, `actor` (uuid), `action`, `detail` (jsonb, never a secret, a command's text or an
   output). One row per order granted or refused, take that took or expired an order, answer, device added, joined or
   removed, member added or removed; a ring writes none, so an order makes at most three rows (the action `ring` stays
   for the rows written before `20261203180000_hub_day_budget.sql`). Function and RPCs only. A refusal's reason repeats
   at most the first 100 characters of a value the caller sent, then `...`. The trigger `hub_audit_refusal_bound`
   writes at most 60 refusal rows per actor in the last minute and 250 in the last 24 hours, and drops the rest; the
   caller is refused the same either way. A refusal without a session writes no row.
7. Retention: the `pg_cron` job `hub-orders-retention` deletes, once a day, the orders (and so their answers) created
   more than 2 days ago and the audit rows older than 90 days.

## The RPCs (PostgREST, `POST /rest/v1/rpc/<name>`, the caller's session)

Each is `security definer` with `search_path = ''`, executable by `authenticated` only, and checks `auth.uid()` first.

1. `node_take(p_version text) returns jsonb`: for the device whose `user_id` is the caller (else it raises
   `not a device`), in one transaction: its `new` orders whose `exp` has passed become `expired`; the oldest of its
   other `new` orders (by `created_at`, then `order_id`) becomes `taken` with `taken_at`, at most one per call;
   `last_seen` and `node_version` are set. Returns
   `{"now": <hub clock_timestamp() as Unix seconds>, "orders": [{"order_id", "signed"}]}`, a list of 0 or 1. Two
   concurrent takes never return the same order.
2. `node_answer(p_order_id text, p_signed text) returns void`: only for an order of the caller's device in status
   `taken` (else it raises `not a taken order of this device`), `p_signed` at most 256 KiB (else
   `the answer is empty or over 256 KiB`), and at most 1024 bytes once the answer is no longer due, 930 s after
   `taken_at` (else `the answer came after its due time and is over 1024 bytes`): inserts the answer and sets
   `answered`, `answered_at`. An answer is due for 930 s after the take: the device takes an order before its `exp`,
   at most 300 s after the order was made, and the CLI waits for a taken order's answer until `exp` + `timeout_s`
   (at most 600) + 30 s. The node's answers that can come later, `interrupted` after a restart and a `sleep`'s
   `slept <n>s`, take under 600 bytes with the longest names; `<n>` is the number as sent, and one of up to 349
   characters fits. PostgREST answers each of these raises with 400.
3. `order_ring(p_order_id text) returns text`: only for an order the caller asked (else it raises `not your order`):
   when it is `new`, unexpired and not rung in the last 5 s, it sets `rung_at = now()`, which rings the device's
   doorbell again; otherwise it changes nothing. It writes no audit row. Returns the order's status.
4. `session_meets_second_factor() returns boolean`: true when the caller's session is `aal2` or his login has no
   verified factor (Parties and keys 5); the policies `hub_orders_second_factor` and `hub_answers_second_factor` call
   it. It changes nothing.

## The function `hub` (`/functions/v1/hub/<route>`)

Called with `apikey: <publishable key>` and, except for `/join`, `Authorization: Bearer <the caller's access token>`;
`verify_jwt` is off and the function checks the caller with Auth (`GET /auth/v1/user`). JSON in, JSON out; an error is
`{"error": "<one sentence>"}` with 400 (bad request), 401 (no or bad session), 403 (a rule refuses, or a session
that did not use the login's second factor, Parties and keys 5), 404 (no such route, device or member), 405 (a route
called with another method), 409 (a name taken), 429 (too many orders in the last minute, or the caller's share of the
last 24 hours reached), 500 (`hub misconfigured: <what>` when a secret is missing or malformed, else
`hub internal error; the function log has the cause`). A `POST` without a `Content-Length` of at most 65536 bytes is
refused with 400 before its body is read.

1. `POST /order` (member or owner) `{"device","kind","args","agent"?}` → `{"order_id","exp","host_key","last_seen"}`.
   The caller's rule must name the device (or `*`) and the kind; the device must allow the kind; the owner may use
   every device. A member's rule is checked first, so a device it does not name gets the same 403 whether it exists
   or not. `args` is at most 16384 bytes of JSON. Within one transaction it reads the rule and the device, inserts the
   signed order (status `new`) and an audit row, so that a member removed a moment ago is refused at once. Each
   caller, the owner too, has a share of the last 24 hours (by `created_at`): at most 500 orders, and at most 12 MiB
   (12582912 bytes) of signed orders with their answers, this order's blob included. An order without an answer counts
   262144 bytes, `node_answer`'s largest, in place of it while its answer is due: `new` before its `exp`, or `taken`
   less than 930 s ago (`node_answer`); this order counts it too. A later answer, at most 1024 bytes, counts by its
   size. A caller past either gets 429 whose message names that share; else one who has 60 orders created in the last
   minute gets 429. Nothing is stored for any of them.
2. `GET /me` (anyone logged in) → `{"user_id","email","name","owner","aal","kinds","devices":[{"name","node_key","kinds","last_seen","node_version"}]}`:
   the devices the caller's rule covers (the owner: all).
3. `POST /devices/add` (owner) `{"name","kinds","hub","hub_key"}` → `{"invite","exp"}`. `hub` must be the project's own
   URL. Refused with 409 while a device of that name exists. The invite lives 1 hour; a new invite for the name
   voids the earlier unused ones.
4. `POST /devices/remove` (owner) `{"name"}` → `{"removed": "<name>"}`: voids the unused invites of the name, then
   deletes the device's Auth user, which deletes its row and its orders and ends its sessions. A device that has not
   joined is removed by voiding its invite; 404 only when the name has neither a device nor an unused invite.
5. `POST /join` (no session; the token is the credential) `{"token","node_key"}` → `{"name","email","password"}`:
   the token must be known, unused and unexpired; it is marked used, the device's Auth user is created (email
   confirmed) and its `hub_devices` row inserted, all before the reply.
6. `POST /members/add` (owner) `{"email","name","devices","kinds","password"?}` → `{"user_id","email","name","password"?}`:
   the member is the one whose login has that email now, else the one added with it (any case); he gets the new
   rule, no new login, and his orders still `new` that it does not cover (the device or the kind) are deleted in the
   same transaction; his `taken` orders stay. Otherwise it creates the Auth user (email confirmed) when the email has
   none, with `password` or a random one returned once, and adds the row. 409 when a member was added with the email
   and another login has it now; 400 for the name `owner` in any case; 403 for an owner's user, who is no member.
7. `POST /members/remove` (owner) `{"email"}` → `{"removed": "<email>"}`: finds the member as `/members/add` does and
   deletes his row and Auth user, which deletes the member's orders.
8. `GET /members` (owner) → `[{"email","name","devices","kinds","added_at","added_email"?}]`, by name: `email` is the
   one the member's login has now; `added_email`, the one he was added with, only when it differs.

## Realtime: the doorbell

Phoenix protocol v1 over `wss://<ref>.supabase.co/realtime/v1/websocket?apikey=<publishable key>&vsn=1.0.0`. One
channel per program, joined with the caller's access token and one `postgres_changes` binding on `hub_orders`:

1. A device: `{"event":"*","schema":"public","table":"hub_orders","filter":"device=eq.<its user id>"}`.
2. A member's CLI, while one command waits: `{"event":"UPDATE","schema":"public","table":"hub_orders","filter":"asked_by=eq.<its user id>"}`.

A frame is only a doorbell: the reader acts on what it then reads over PostgREST, never on the frame's row, because
Realtime promises no delivery and replays nothing. Heartbeat on the topic `phoenix` every 25 s; no reply within 25 s
closes the socket. Before the access token expires the program refreshes its session and sends the new token on the
channel (`event: "access_token"`); Realtime closes a channel whose token expired. After any close it reconnects with
backoff 1, 2, 5, 10, 30 s.

## An order's life

1. The CLI opens its socket and joins its channel, and at the same time calls `POST /order`.
2. The function signs and inserts the order: status `new`. The insert rings the device's doorbell.
3. The device calls `node_take` on every frame whose row has status `new`, on the join reply, on the
   `Subscribed to PostgreSQL` system message (it comes up to 2.5 s after the join reply), after every reconnect, and
   after it delivered the answer to an order it took. An order is taken once: status `taken`; the member's channel sees
   the update.
4. The CLI reads its order row when `POST /order` answered (its signed order gives the deadlines, 5), once after
   `Subscribed to PostgreSQL`, so that a change before its subscription is not lost, after each attempt to reconnect
   its socket, and on every frame about its order. A read or a ring that does not reach the hub (network, 5xx, 429)
   is tried again until the order's deadline.
5. Not `taken` 5 s after `POST /order` answered: the CLI calls `order_ring` and says on stderr that the device has not
   taken the order yet, with the device's `last_seen`; it rings again every 30 s until `exp`. Still `new` at `exp`:
   `expired: <device> did not take the order in time: it was away or busy with another order` (exit 255, `info` 1).
   The CLI counts `exp` on its own clock, as the moment `POST /order` answered plus `exp - issued_at` of the signed
   order (both of the hub's clock), so a local clock that is off moves none of its deadlines.
6. The device checks the order (Node checks), runs it, signs the answer and calls `node_answer`: status `answered`.
7. On `answered` the CLI reads the answer from `hub_answers` and takes it only when the order's `host_key` signed it
   and its `order_id` and `host` are the order's; it prints the output and exits with the command's exit code (255 for
   a refusal or an interruption). `taken` with no answer by `exp + timeout_s + 30`: `taken, no answer` (exit 255,
   `info` 1).

## Node checks; the first failure refuses the order with that reason

0. `bad order`: the payload, read without checking its signature, is not one JSON object, a key appears twice,
   `order_id` is not 32 lowercase hex characters, or `kind` is not a string of 1–64 bytes. The answer carries
   `order_id` `""` unless the id itself was readable.
1. `bad order signature`: not signed by the owner key, does not parse, `v` is not 4 or `typ` is not `order`.
2. `wrong host`: `host` is not this device's name or `host_key` is not its node key.
3. `order expired`: `exp <= now`; `order from the future`: `issued_at > now + 60`; `now` is the corrected time (Clock).
4. `kind not allowed on this host`: the kind is not among the device's kinds.
5. A repeat: an `order_id` the node answered before is not run again; the stored answer is sent again.
6. `bad args`: the kind's arguments are missing or of the wrong type.

Every answer, a refusal too, goes back through `node_answer`. The node logs one line per order to its standard error:
`order "<id>" "<kind>" from <sub>: <decision> <reason>`; the command text and the output are not logged.

## Clock

`node_take` returns the hub's time. The node keeps the offset `now_hub - (sent + received) / 2` of the take with the
shortest round trip in the last hour, so its error is at most half that round trip, and checks orders against the
corrected time. A device has no order to check before its first take answers. The latest hub time is kept in
`hub-time.json` and the corrected time never goes below it, so a restart cannot check an order against an earlier time.
When the wall and monotonic clocks drift apart by more than 10 s (a sleep), the samples are dropped.

## Node behaviour

1. Configuration: `<dir>/node.json` `{"name","owner_key","hub","hub_key","kinds","health_addr"}`, written by `join`.
   `<dir>` is `/var/lib/device-access` on Linux unless `--dir` names another; `run` reads nothing else.
2. On start: load the node key, the answers and the journal; for a leftover `running.json`, send its stored answer
   again; an order Node checks 0–1 refuse, whose answer is not stored, gets the same refusal again; else answer it
   `interrupted`, reason `node restarted while running`; log in (the stored session, refreshed; else the password);
   open Realtime and take as in "An order's life" 3.
3. The session: refreshed 5 minutes before its access token expires; the new session is written to `login.json`
   before it is used; a refresh that fails, or a 401 from `node_take`, falls back to the password; a password the hub
   refuses is logged as `the hub refused this device's login (removed?)` and tried again every 10 minutes.
4. `GET http://<health_addr>/health` (default `127.0.0.1:7701`) → `{"name","node_key","hub_up","version"}`, `hub_up`
   while the channel is joined. Nothing else listens.
5. Failures that go on (the socket, a take, an answer) are logged when they start, at most once a minute while they
   last, and when they end.

## Install on a device

`device-access` is one static binary (Linux amd64, arm64, armv7, armv6; macOS arm64, amd64; Windows amd64, arm64).
The steps are Linux's (systemd); on macOS `join` installs a launchd daemon and on Windows a service, in the same
order.

1. `device-access join - [--dir D] [--no-service] [--health-addr A]` reads the invite from stdin. Unless
   `--no-service`, it needs root (Administrator on Windows) and systemd; with `--no-service` it writes only into `<dir>`
   and needs only the right to write there. In this order: checks the invite; loads or makes
   the node key in `<dir>`; calls `POST /join`; writes `node.json` and `login.json` (0600) in `<dir>` (0700); then,
   unless `--no-service`, copies its executable to `/usr/local/bin/device-access` (on macOS
   `/Library/PrivilegedHelperTools/device-access`, which with each parent must be root's alone), writes the unit
   `device-access-node.service` (`ExecStart=/usr/local/bin/device-access run --dir <dir>`, `Restart=always`,
   `RestartSec=1`, `StartLimitIntervalSec=0`, `KillMode=mixed`, `WantedBy=multi-user.target`), enables and restarts
   it, and waits up to 20 s for `/health` with its name, its node key and `hub_up`. A failed `POST /join` writes
   nothing.
2. `device-access run [--dir D]`; `device-access check [--dir D]` (one `PASS` or `FAIL` line each for the service, the
   node key, `/health` and `hub_up`; exit 1 when one failed); `device-access uninstall [--purge]`;
   `device-access version`.
3. The one line `add` prints (with the sha256 of the release binary, or of `--sha256`):
   `f=$(mktemp) && curl -fsSLo "$f" '<download url>' && echo "<sha256>  $f" | sha256sum -c - && chmod +x "$f" && printf '%s\n' '<invite>' | sudo "$f" join - && rm -f "$f"`
   (macOS checks with `shasum -a 256`; Windows gets a PowerShell line).

## State on disk (in `<dir>`)

Every replaced file is written as a temp file, fsynced, renamed, and the directory fsynced.

1. `node-key.txt`: the 32-byte Ed25519 seed as b64, 0600, made when missing, never replaced.
2. `node.json`: the configuration (Node behaviour 1).
3. `login.json`, 0600: `{"email","password","access_token","refresh_token","expires_at","user_id"}`.
4. `answers.jsonl`: one line `{"order_id","answer","exp"}` per answered order, written before `node_answer`; lines
   whose `exp` is more than an hour before the latest hub time are dropped, at start and at most once an hour.
5. `journal.jsonl`: `{"at","order_id","sender","kind","decision","reason"}` per order.
6. `running.json`: `{"order_id","signed"}` of the order taken last, until the hub took or refused its answer.
7. `hub-time.json`: `{"now"}`, the latest time `node_take` returned (Clock).

## The CLI

1. The hub link `https://<ref>.supabase.co#<publishable key>` comes from `DEVICE_ACCESS_HUB`, else from the store,
   where `login <link>` keeps it.
2. The session comes from the store (`login`: browser for Google or GitHub, or `--password`; `mfa enroll` adds TOTP).
   With `DEVICE_ACCESS_EMAIL` and `DEVICE_ACCESS_PASSWORD` set, the CLI logs in with them when the store holds no
   session for that email, and keeps the session in the store item `session-<hex SHA-256 of the lowercased email>`,
   never in the `session` of `login`; `login` and `mfa enroll` refuse while `DEVICE_ACCESS_EMAIL` is set and change
   nothing.
3. Exit codes: 0 done; 1 a device-access error; 2 a usage error, and for `upgrade` also an old install that did not
   come back after a failed upgrade; for `exec`, the device's exit code, or 255 for every other failure but a usage
   error, as `ssh` does.
