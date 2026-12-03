# Security

agent-device-access hands out root (SYSTEM on Windows) on devices, so a flaw here is serious. References in brackets
point at [`CONTRACT.md`](CONTRACT.md); how an order travels is in
[`docs/how-it-works.md`](docs/how-it-works.md).

## Reporting a vulnerability

1. Report it privately on GitHub: https://github.com/litvak-daniil/agent-device-access/security/advisories/new
   (this repository's Security tab, Report a vulnerability). Do not open a public issue, pull request or discussion.
2. Say what the attacker needs (a member's login, a device's login or root on a device, a local account on a device,
   access to the Supabase project), the version or commit, the steps, and what happens.
3. You get a first answer within 14 days. A fix is released with an advisory that names the report, unless you ask
   not to be named.
4. There is no bug bounty.

## Supported versions

Pre-1.0: only the newest release and `main` get security fixes. A fix that changes the wire contract says so in
[`CHANGELOG.md`](CHANGELOG.md) and in `CONTRACT.md`.

## Who holds what

1. **The owner key** is the function's secret `OWNER_SEED`, and nowhere else. Whoever can deploy a function to the
   project or read its secrets has it [CONTRACT "Parties and keys" 1].
2. **The node key** is `node-key.txt` in the device's state directory, root's alone (0700; on Windows SYSTEM and the
   Administrators only). It signs every answer.
3. **The device's login** is `login.json` beside it (0600): an email, a random password and a session.
4. **A member holds no key**: a login to the hub (Google, GitHub, or an email and a password), and a session in the
   CLI's store (the macOS Keychain, or 0600 files). An agent's password is in its environment, and the CLI keeps its
   session in the store too.
5. **The project's secret key** gives the function Postgres and Auth; with it, anyone can write the tables.

## The hub is trusted

The hub signs orders with the owner key, so whoever controls the hub controls every device that joined it: the
Supabase account, whoever can deploy its function or read its secrets, whoever holds its secret key or can write its
tables (a row in `hub_members` makes a member), and Supabase as the operator. Such a party:

1. can run any command of a kind a device allows, on every device: `exec` is root;
2. reads every command and every output: orders and answers are signed, not encrypted;
3. names the node key a member's CLI checks answers against, so it can show a member a made-up answer;
4. can refuse, delay or drop any order.

It cannot run a kind a device did not allow at join (the kinds live in the device's own `node.json`), make a device
trust another owner key, learn a node key, or erase the device's own record of what it ran (`journal.jsonl`)
[CONTRACT "Parties and keys", "Node checks"].

Protect the hub: a second factor on the Supabase account, few people with access to the project, `OWNER_SEED`
generated in a pipe and never stored ([`docs/hub.md`](docs/hub.md)), and `device-access mfa enroll` for the owner.

## What a stolen login or a bad device can do

1. **A member's login** (the password, or the session in the store): what the member's rule allows on its devices,
   until the owner runs `member remove`, which the hub applies to the next order. A rule with `exec` is root on each
   device it names. It reads only the member's own orders and answers; it cannot add devices or members. With a
   verified TOTP factor the password alone is not enough, as for the owner (2).
2. **The owner's login**: what the owner's commands do, which includes adding a member with `exec` on every device.
   With a verified TOTP factor, the owner's or a member's, the hub takes the login's calls and shows its orders and
   answers (through the function, PostgREST and Realtime) only to a session that used the factor
   [CONTRACT "Parties and keys" 5], so a stolen password is not enough; a stolen session that used the factor is.
   A session without the factor learns at most the status of an order whose id it already holds (`order_ring`).
   Without a factor, a thief can also enroll one and lock the owner out of his commands. The owner's login never reads
   `OWNER_SEED`.
3. **A device's login** (`login.json`): it can take that device's orders before the node does, read their commands and
   keep them from running; the member then sees `taken, no answer`. An answer it makes is refused by the CLI: it has no
   node key. It sees no other device's orders and cannot ask for an order: a device is no member. It can make the hub
   keep at most what its orders' answers may hold: 256 KiB each while the answer is due, 1 KiB after
   [CONTRACT "The RPCs" 2]. The owner removes the device and adds it again.
4. **A bad device** (root on it, so the node key too): it reads the commands sent to it and answers what it likes,
   signed: what it says it ran is what the member sees. It sees no other device's orders or answers and gets no order
   signed.
5. **A local user of a device**, not root: `GET /health` on `127.0.0.1:7701` answers the device's name, node key,
   version and whether its channel is up. The state directory is closed to it.

Taking access away: `member remove` deletes the member's login, rule and orders, and the function reads the rule again
in the transaction that stores an order, so the next order is refused [CONTRACT "The function `hub`" 1, 7].
`remove <device>` deletes the device's login, which ends its sessions. An order a device has already taken still
runs.

## What a device trusts

1. Only the owner key its invite carried (`owner_key` in `node.json`), and the hub's clock for an order's expiry
   [CONTRACT "Install on a device", "Clock"]. A hub that lies about the time can delay or expire orders; it could sign
   them anyway.
2. The invite's signature catches a copy that is incomplete or edited, not who made it: the owner pasting the line his
   own `add` printed is the proof [CONTRACT "Payloads" 3].
3. The binary: the one line checks a sha256 before anything runs, the owner's (`add --sha256`) or the one the release
   serves beside the file, read over https. It catches another download, not a release that is not the project's
   build ([`docs/release.md`](docs/release.md)).

## What the hub keeps

1. Each order with its command's text, and each answer with its output, for 2 days [CONTRACT "The hub's tables" 7].
2. `hub_audit`: who did what and when, never a secret, a command or an output; kept 90 days.
3. Auth: the members' emails and, after a Google login, what Google returns about them.
4. The function's log: route, caller's id, `aal` and status per call; no tokens, passwords, blobs or emails.
5. How much one login can make the hub keep. A Free-plan project turns read-only when its database passes 500 MB
   ([Supabase](https://supabase.com/docs/guides/platform/database-size), "Free Plan behavior"), and a new project
   already takes 40–60 MB of it. Each login, the owner's too, gets in any 24 hours at most 500 orders, 12 MiB of
   signed orders with their answers, and 250 refusal rows [CONTRACT "The function `hub`" 1, "The hub's tables" 6]. An
   order whose answer is due (new before its exp, or taken less than 930 s ago) counts 256 KiB for it, so answers that
   come in time never pass the 12 MiB; a later answer is at most 1 KiB and passes the share by its own size, at most
   500 KiB a day [CONTRACT "The RPCs" 2]. An order makes at most three audit rows (the order, its take, its answer); a
   ring makes none. Orders stay up to 3 days and audit rows up to 91, since the job that deletes them runs once a day
   [CONTRACT "The hub's tables" 7].
   1. Measured on the local stack (Postgres 17.12, 8 KiB pages, pglz): rows inserted into a temporary copy of the
      table with its indexes, the growth of `pg_total_relation_size` divided by the rows, rolled back; 10000 rows of
      each kind. An audit row with its indexes takes: an order 216 bytes (406 at names of 64 characters), a take 183,
      an answer 160, a refusal at most 678 (its reason repeats at most 100 characters of what the caller sent: 417
      bytes at 4 bytes a character). An order with its answer takes 580 bytes more than its counted blobs when they
      are small, 10% more when they are large (TOAST).
   2. Per login that orders (the owner, a member): orders 3 × (1.1 × 12 MiB + 500 × (580 B + 1 KiB)) ≈ 44 MB, the
      1 KiB being a late answer's most, and audit 91 × (500 × (406 + 183 + 160) + 250 × 678) B ≈ 49.5 MB, the take
      and answer rows being the devices' for that login's orders: about 93.5 MB. A device's login cannot order; its
      refusal rows take at most 91 × 250 × 678 B ≈ 15 MB.
   3. For n logins that order and d devices: n × 93.5 MB + d × 15 MB, plus the project's 40–60 MB. 4 logins take
      374 MB, 414–434 MB with the project's own, which leaves room for 4 devices' worst case (62 MB); 5 logins take
      467 MB, 507–527 MB with it, and do not fit.
   4. Supabase Auth's own tables (`auth.sessions`, `auth.refresh_tokens`, `auth.audit_log_entries`) grow with every
      login and every token refresh. Supabase Auth's rate limits bound them, the hub does not. On a local stack an
      `auth.audit_log_entries` row took 274 bytes on average for a login, 257 for a token refresh and 345 for a user
      change.
   5. Not bounded by a day's share: the owner's own writes (invites, members added or removed, each with an audit
      row).

   The owner's answer is `member remove`, which deletes the member's orders; the audit rows stay their 91 days.

## Cryptography

Ed25519 for every signature: the owner key over orders and invites, the node key over answers [CONTRACT "Encoding"].
Transport is TLS to the Supabase project. Nothing is encrypted end to end between a member and a device.

## Not covered

1. No outside security audit has been done.
2. A compromised owner's or member's machine: its store holds a session.
3. Availability: while the project is down or paused, no order reaches any device.
