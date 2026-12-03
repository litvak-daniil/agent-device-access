# Changelog

The version of the project; the wire contract has its own number (`CONTRACT.md`, the payload field `v`).

## 0.13.2 (2026-12-03)

Wire contract v4 still: a 0.13.1 binary works with this hub.

1. Hub: a login with a verified TOTP factor, the owner's or a member's, is served only from a session that used it
   (`aal2`). The function refused only the owner's other sessions; now it answers any other session of such a login
   with 403 `your login has a second factor, so the hub takes only a session that used it: log in again with your
   TOTP code`, and the policies of `hub_orders` and `hub_answers` show it none of the login's orders and answers
   through PostgREST and Realtime. Before, the owner's password alone read his commands and their output there.
   Logins without a factor, every device's among them, work as before. `member add` with an owner's address answers
   403. Deploy the function `hub` before running the migration `20261204090000_hub_second_factor_reads.sql`:
   `supabase functions deploy hub`, then `supabase db push --remote`.
2. `login` and `mfa enroll` refuse while `DEVICE_ACCESS_EMAIL` is set and change nothing: `login` kept the person's
   session in the agent's store item, and the next command replaced it with the agent's login; after `mfa enroll`
   the agent's password alone would no longer pass the hub. When the hub refuses an agent's kept session, the CLI says
   to run `logout`, and the next command logs in again with `DEVICE_ACCESS_PASSWORD`.
3. `upgrade` on the device: the binary it replaces waits in `<state dir>.upgrade/swap` and becomes `previous` only
   once the new node is healthy, so a failed upgrade no longer overwrites `previous` with the running binary. After a
   run that did not end (killed, the power gone), `--rollback` returns to the binary that ran before it, and the next
   upgrade keeps that binary as `previous`.
4. A node that restarts before the hub took its refusal of an order with a bad signature sends that refusal again,
   not `interrupted`.

## 0.13.1 (2026-12-03)

Wire contract v4 still: a 0.13.0 binary works with this hub, except a 0.13.0 node's long late answer (item 1).

1. Hub: each login, the owner's too, gets a share of the last 24 hours: at most 500 orders and 12 MiB of signed
   orders with their answers, an order whose answer is still due (new before its exp, or taken in the last 930 s:
   300 s of order life, 600 s of the longest `timeout_s`, 30 s of the CLI's grace) counting 256 KiB; past either,
   `POST /order` answers 429 naming the share and when it frees. After its due time `node_answer` takes an answer of
   at most 1024 bytes and refuses a longer one with 400, which a 0.13.0 node takes as final and drops; its late
   answers (`interrupted` after a restart, a sleep's `slept <n>s`) are under 600 bytes. At most 250 refusal rows a day
   per login besides the 60 a minute; a ring writes no audit row; a refusal's reason repeats at most 100 characters of
   what the caller sent. Orders and their answers are kept 2 days (was 7); the audit stays 90. Deploy the function
   `hub` before running the migration `20261203180000_hub_day_budget.sql`: `supabase functions deploy hub`, then
   `supabase db push --remote`.
2. `status` and `devices` print `last order taken <time>` or `no order taken yet` instead of `last seen`, and the wait
   on stderr says `(last order taken <time>)`: the time is the device's last take of orders (an order's arrival or its
   connection to the hub opening again), never a heartbeat. The JSON field `last_seen` is unchanged.
3. A release no longer carries a build provenance attestation: no `.intoto.jsonl` file and no `gh attestation verify`
   in its notes; check a file with `sha256sum -c <file>.sha256`.

## 0.13.0 (2026-12-03)

Wire contract v4, a breaking change: a v4 binary and a v3 device, CLI or project do not work together.

1. The hub replaces the board and the relays. One Supabase project logs in the owner, the members and the devices,
   keeps the rules and the orders, signs each order with the owner key (the function's secret `OWNER_SEED`) and rings
   the device over Realtime. A device needs outbound TCP 443 to the project only ([`docs/hub.md`](docs/hub.md)).
2. Gone: passes and bundles (`pass`, `use`, `revoke`, `request`, `--sender`, `DEVICE_ACCESS_BUNDLE`), the local mode
   with the owner key on the owner's computer, renewal, the Pkarr board and the Nostr relays (`DEVICE_ACCESS_GATEWAYS`,
   `DEVICE_ACCESS_RELAYS`), the direct port and `GET /journal`, `node.env` and `run --env-file`,
   `DEVICE_ACCESS_ISSUER`, `DEVICE_ACCESS_ISSUER_TOKEN`, `add --wait`, `member add --days` and `--no-add` (members add
   no devices), and the function `issuer`.
3. New: a member holds no key, only a login; an agent logs in with `DEVICE_ACCESS_EMAIL` and `DEVICE_ACCESS_PASSWORD`,
   which `member add` prints for a new login. `member add` needs `--devices` and takes `--name` and
   `--password-stdin`; `info` and `exec` take `--agent NAME`, a label on the order. `DEVICE_ACCESS_HUB` replaces
   `DEVICE_ACCESS_ISSUER`. `add` prints the line and returns; its invite lives 1 hour. `join` takes `--dir`,
   `--no-service` and `--health-addr`; the node answers `GET /health` only.
4. Orders and answers are signed, not encrypted: the hub reads every command and output and keeps them 7 days. What
   that means: [`SECURITY.md`](SECURITY.md).
5. On a device: one order runs at a time, and an order not taken in time says the device "was away or busy with another
   order"; `exec` keeps the last 30720 bytes of output (was 65536), so the signed answer of any output fits the hub;
   a service stop (SIGTERM) or Ctrl-C answers the running order `interrupted`, reason `node stopped while running`
   (the systemd unit gets `KillMode=mixed`); an answer not delivered before a restart goes out after it; on macOS the
   node binary is `/Library/PrivilegedHelperTools/device-access` and must be root's alone; `update` keeps only the
   binary it replaces, in `<state dir>.upgrade/previous` (`previous.exe` on Windows), which `update --rollback` swaps
   back, and restarts the service without writing its definition (unit, plist, service config) again.
6. From v3, in this order:
   1. The hub: a v3 issuer project can stay the hub. `supabase db push --remote` applies
      `20261203000000_hub.sql`, `20261203120000_hub_review_fixes.sql`, `20261203140000_hub_limits.sql` and
      `20261203160000_hub_recheck_fixes.sql` (the v3 tables stay, unread); then `supabase functions deploy hub`; set
      `HUB_OWNERS` to the owner's user id and keep `OWNER_SEED`, which the issuer reads too; then
      `supabase functions delete issuer` and
      `supabase secrets unset ISSUER_ADMINS PKARR_GATEWAYS`. Replace `OWNER_SEED` only after that, then join every
      device again. Without an issuer, set up a hub as `docs/hub.md` says. A hub already on v4 takes
      `20261203160000_hub_recheck_fixes.sql` and the new function in either order: the older function on the new
      migration gets the bound on refusal rows and the narrowing of 8; the new function before it refuses every case
      of `owner`, and the rest waits for the migration.
   2. Every machine with the CLI: the v0.13.0 binary, then `device-access login <hub link>`. v4 reads none of the v3
      store items or the `sign-in-link` file.
   3. Every device: `update` cannot carry it to v4. On the device, `sudo device-access uninstall --purge` with the v3
      binary, then the line of a new `device-access add <device>`.
   4. Every member: `member add <email> --devices ...` again; a login that exists keeps its password or Google sign-in.
      While v3 devices still run, `member remove` of someone with a v3 rule deletes their v3 login and rule too, and
      their v3 pass keeps working until it expires: revoke it with the v3 binary first.
   5. Once every device has joined again, delete the v3 owner key from the owner's store: on macOS
      `security delete-generic-password -s device-access -a owner-key`, elsewhere the file `owner-key` in
      `~/.config/device-access/secrets/`.
7. What a member notices: log in again with the same link; an agent uses `DEVICE_ACCESS_HUB`, `DEVICE_ACCESS_EMAIL`
   and `DEVICE_ACCESS_PASSWORD` from `member add` instead of a bundle or an issuer token; an order waits up to 300 s
   to be taken (`info` waited 30 s); `status` and `devices` print `last seen`, the last take, not a heartbeat; members
   add no devices; `member remove` deletes the login and its orders; `logout` ends the session on the hub; `add`
   returns before the device joins; `login --provider github`, once the owner turns GitHub on.
8. Limits of the hub: at most 60 orders a minute from one login (429); an order's `args` at most 16384 bytes of JSON
   (400); a POST needs a `Content-Length` of at most 65536 bytes; a member may not be named `owner` in any case; at
   most 60 refusal rows a minute from one login in `hub_audit` (later refusals answer the same, unrecorded);
   `member add` with a narrower rule deletes the member's orders still waiting that it no longer covers.
   `remove <device>` before the device joined voids its unused line.

## 0.12.0 (2026-12-02)

1. `update <device> --rollback` replaces `rollback <device>`; `--rollback` takes no `--version`, `--download-url` or
   `--sha256`.
2. `logout` finds this machine's passes and keys through `issuer-passes`, `request-agents` and the new `issuer-names`
   (every name a pass from the issuer was kept under), so an expired agent pass goes after `use` too; it no longer
   reads stores of CLIs before v0.10.0.
3. One way to join: `add` prints only the one line, which checks the download's sha256, and stops saying why when it
   has none (an `http` `--download-url` without `--sha256`, or no `.sha256` beside the download). The short code, its
   two typed lines, `join <code|invite>` and `join --gateways` are gone: `join -` reads the invite from stdin.
4. `enroll` is gone: when `add` stopped waiting, run `add` again and its new line on the device, which keeps its node
   key. An invite expires 5 minutes after its `add` stops waiting (was 1 day); `--wait` is more than 0 and at most 1
   day. `add --relays` is gone (`DEVICE_ACCESS_RELAYS` sets the relays).
5. `DEVICE_ACCESS_ISSUER` takes the sign-in link `<project URL>#<publishable key>`; `DEVICE_ACCESS_ISSUER_KEY`,
   `import`, `login --provider` and `member add --devices all` (use `'*'`) are gone.
6. Upgrade a project: `supabase db push --remote` applies `20261202180000_issuer_cleanup.sql` (drops `issuer_import`,
   the table `requests` and unused functions; `revoke_and_next` loses `p_by_owner`, kept as an overload for the
   v0.10.0 and v0.11.0 functions), then `supabase functions deploy issuer`. The answers lose `via` and `read_back`.
7. The node drops an order its pass's sender key did not sign before it takes a place in the queue, and gives orders
   under a revoked or expired pass, or issued outside the order window, at most half of it, as those under another
   device's pass.

## 0.11.0 (2026-12-02)

1. `init` is gone: the first `add` makes the owner key. `DEVICE_ACCESS_SENDER` (use `--sender`) and
   `DEVICE_ACCESS_KNOWN_DEVICES` (use `XDG_CONFIG_HOME`) are gone.
2. Shorter output: `device-access` alone lists the commands in 42 lines, `revoke` takes a `<pass id>`, and durations
   read `1 day`, `10 min`.
3. `exec`, `update` and `rollback` with a pass without `exec` stop before anything is sent: `your pass for <device>
   allows info only; ...`.
4. The node drops an order whose pass the owner key did not sign before it takes a place in the queue, and gives
   orders under another device's pass at most half of it. It keeps an answer in `answers.jsonl` for at least 1230 s,
   not for ever, publishes refusals it does not store within budgets of 3 at once and one per 5 s, and closes a
   direct-port connection that does not send its request in time; `GET /journal` serves the newest 1000 entries.
5. `docs/` holds a GitHub Pages site: a landing page and the docs.

## 0.10.0 (2026-12-02)

1. `logout` asks the issuer nothing: it deletes this machine's passes, its keys (the next pass is for a new key) and
   the session; the passes stay valid until they expire.
2. Only the owner revokes: `POST /revoke` answers a member 403.
3. `member add` gives passes of up to 1 day by default (was 7).
4. A node key the issuer held is registered again only by the owner or by the member who added it; the owner's
   registration makes a device his.
5. Upgrade a project: `supabase db push --remote` applies `20261202120000_issuer_retired_keys.sql`, then
   `supabase functions deploy issuer`; no secret changes, and the v0.9.0 function runs on the new schema meanwhile. A
   key that an older CLI made for an agent whose pass has expired is not found by `logout`: delete its
   `request-key:<agent>` by hand.

## 0.9.0 (2026-12-01)

1. Passes from the issuer come only from the member's current rule: `approve`, `GET /requests` and `POST /approve`
   are gone. A `request` outside the rule exits 1 with the `member add` that would widen it; `request` stays for a
   pass for an agent name, or narrower than the rule.
2. `member remove` deletes the rule and the member's devices first, then revokes the member's live passes into 8
   places of the owner record that every other revoke and `import` leave free. It names the owner's own passes for the
   member with their revoke command.
3. `member add` with a narrower rule revokes the member's live passes it no longer covers.
4. Before every `info` and `exec`, a pass from the issuer is checked (`GET /me`) and replaced by a pass by the rule
   when it was revoked, does not name the device, or names an old node key.
5. The issuer keeps one node key per device name and at most 64 devices. Upgrade a project, right after each other:
   in the SQL editor `select node_key, count(*) from public.devices group by 1 having count(*) > 1` must return no
   row; `supabase db push --remote` applies `20261201200000_issuer_rules_only.sql`; `supabase functions deploy
   issuer`.
6. `pass --days` is 1 to 30; `revoke` of a pass that expired over a day ago is refused; `add` through an issuer says
   which issuer and owner key the device will trust.

## 0.8.0 (2026-12-01)

1. `logout` revokes the passes this machine got from the issuer before it deletes them (redeploy the function; no
   migration).
2. `update <device>` and `rollback <device>` update the node on a device through `exec`; the device rolls back by
   itself when the new node is not healthy within 2 minutes (`docs/reference.md`, "Updating and rolling back").

## 0.7.0 (2026-12-01)

1. A Mac or a Windows PC can be a device: `add --os macos|windows` prints the line for Terminal or PowerShell, and
   `join` installs a launchd daemon or a Windows service. On Linux the one line picks amd64, arm64, armv7 or armv6.

## 0.6.0 (2026-12-01)

1. Release binaries for Linux (amd64, arm64, armv7, armv6), macOS (Apple silicon, Intel) and Windows (amd64, arm64),
   each with its `.sha256`. The owner's and the users' commands run on Windows, with their store
   and config in `%AppData%\device-access`.

## 0.5.0 (2026-12-01)

1. The member flow (`docs/issuer.md`): `login <sign-in link>` and `link`, Google sign-in by default, `member add`,
   `member list`, `member remove`, a pass by rule on the first `info` or `exec`, members who add devices, and
   `remove <device>`. The owner's second factor is optional until he enrolls one.
2. `devices` with an issuer lists the issuer's devices; `info` and `exec` warn when a device looks offline.
3. Upgrade: the migration `20261201120000_issuer_lab_members.sql`, then the function, then `supabase config push`
   with the Google client.

## 0.4.0 (2026-12-01)

1. The node stops at start, naming the value, when `ALLOWED_KINDS` names an unknown kind or `published.txt` is
   unreadable.
2. A pass that `request` got from the issuer by rule renews itself at half its life.
3. A relay that floods the node no longer delays orders that arrive through the other relays.
4. For Go importers: `pkarr` exports `HTTPClient`, `AnyOK` and `ResultsText`; `OrderKind`, `AnswerKind` and
   `ChunkBytes` moved from `wire` to `nostr`.

## 0.3.0 (2026-12-01)

1. The first public release. Wire contract v3: no server of ours. The board is signed records in the Mainline DHT
   through public Pkarr gateways, the channel encrypted events through public Nostr relays; a device needs only
   outbound TCP 443 and DNS.
2. One Go binary, `device-access`, for the owner, the users and the device; a user's name, key and pass travel as one
   bundle, `DEVICE_ACCESS_BUNDLE`. `add` prints one line to paste on the device, with the sha256 of the release
   binary, and two short lines to type.
3. The optional issuer: a Supabase project that holds the owner key and grants passes by the owner's rules.
