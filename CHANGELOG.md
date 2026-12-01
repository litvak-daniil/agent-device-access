# Changelog

The version of the project; the wire contract has its own number (`CONTRACT.md`, the payload field `v`).

## 0.9.0 (2026-12-01)

1. Passes from the issuer come only by the member's current rule: the approvals are gone. `device-access approve`,
   `GET /requests`, `POST /approve` and their SQL functions are removed (an approval never expired, and it outlived a
   member remove and a narrowed rule); the table `requests` stays, unused, as history, until a later release drops it. A request outside the rule exits 1 with the issuer's 403, which names what is
   outside and the `member add <your email> --devices .. --kinds .. --days ..` that would widen the rule. `request`
   stays, for a pass by the rule now: for an agent name of its own (`--agent`) or narrower than the rule.
2. `member remove` deletes the rule and the devices the member added first, whatever the owner record holds, so no new
   pass is granted from then on; then it revokes the member's live passes. Every other revoke (a user's own, `logout`,
   the owner's revoke of one pass, a narrowed rule's) and `import` stop at 16 listed revoked passes, so the last 8 of
   the 24 are always there for one member remove (a member holds at most 8 live passes). A member remove that did not
   publish publishes when run again; one that finds no room says until when the passes stay valid. It names the passes
   the owner signed with `pass` for the member's name, with their revoke command, and finds a member whose Auth user
   was deleted in the dashboard by the email now kept on their passes.
3. `member add` with a narrower rule revokes the member's live passes wider than it, and says so; their next `info` or
   `exec` gets a pass by the new rule.
4. Before every `info` and `exec` with a pass from the issuer, the CLI asks the issuer (`GET /me`, at most 20 s) whether
   the pass is still live and names the device's current node key, and gets a fresh pass by the rule first when it was
   revoked or the device was paired again; a renewal asks for what the pass had, cut to the rule as it is then. When
   the issuer does not answer, a valid pass still carries the order, with one stderr line.
5. The issuer: the grant reads the rule again under the user's lock; the cap of 8 live passes counts only passes not
   signed by the owner's `pass`; one node key per device name and at most 64 devices; an owner's re-pin makes the
   device his; `GET /me` lists the owner's devices by his rule too (every device in `all_devices`); a user's revoke
   answer carries no gateway's text; a bad `ISSUER_ADMINS` entry is named by its place; an oversized body is refused
   before it is read. Migration `20261201200000_issuer_rules_only.sql`, then the function (supabase/README.md,
   "Updating a project of v0.8.0 to passes by rule only", with the rollback). SQL scenarios on a real Postgres:
   `supabase test db`.
6. The local mode: `pass --days` is 1 to 30 (a pass over 31 days blocked `import`, and `--days 106752` gave an exp in
   1989); `revoke` of a pass that expired over a day ago is refused as unknown instead of publishing a record that
   lists nothing. `use` takes the renewal lock, so a renewal never writes over a bundle kept meanwhile. `add` through
   an issuer says which issuer and owner key the device will trust.

## 0.8.0 (2026-12-01)

1. `logout` revokes the passes this machine got from the issuer (`POST /revoke`, a user's own), then deletes them and
   the session: logging in on another machine or in another config dir no longer leaves passes that hold places under
   the cap of 8 live passes per user until they expire. The CLI lists every pass the issuer grants it in the new store
   item `issuer-passes`, so that the pass a renewal replaced is revoked too. In a store an earlier version kept, logout
   finds the default user's pass, and a renewal or a new pass lists the pass it replaces; a pass that version got under
   another name (`request --agent`) and that nothing has renewed since stays unknown to logout until its exp, and logout
   says so. A pass the issuer does not revoke (down, an error, the users' share of the owner record full) is deleted
   all the same, named with its expiry, and logout exits 1. The issuer's 409 at the cap now says when
   the first live pass expires and that `logout` on the other machines frees theirs (the function needs a deploy; no
   migration).
2. `device-access update <device>` updates the node on a device through `exec` (by default to this binary's release;
   `--version`, or `--download-url` with `--sha256`): the device checks the download's sha256 and runs its new
   `upgrade --detach`, which snapshots the install into `<state dir>.prev`, installs and restarts, and puts the
   snapshot back by itself when the new node is not healthy within 2 minutes (the service runs, the direct port
   answers, a relay holds the subscription, the board serves the new version's record). `update` exits 1 then, with
   the end of the device's upgrade log. `device-access rollback <device>` swaps the install with the snapshot and
   keeps the running node's state. A device of 16b7710 moves to this layout on its first update. The status and the
   log are in `<state dir>.upgrade`; `uninstall --purge` removes them and the snapshot. The wire is unchanged.
   `device-smoke.yml` updates and rolls back on each runner (S6, S7), and updates to a broken candidate on Linux and
   macOS (S8).

3. Docs: the README starts with direct downloads for every OS from the latest release and three short paths (member,
   owner, agent) and a short "Update a device"; the tested quick start and the examples moved to
   docs/reference.md; CONTRACT.md, SKILL.md and docs/release.md no longer say Linux only.

## 0.7.0 (2026-12-01)

1. A device can now be a Mac or a Windows PC as well as Linux: `device-access add <name> --os macos|windows` prints
   one line to paste (sh with shasum on macOS, PowerShell with .NET's SHA-256 on Windows) that picks the release binary
   for the device's arch itself and checks its sha256, and `join` installs the node as a launchd daemon or a Windows
   service (SYSTEM) with `check` and `uninstall` on all three; on Linux the one line now picks among amd64, arm64,
   armv7 and armv6 too, and `--sha256` needs `--arch` or `--download-url`. `run` takes `--env-file`. The workflow
   `device-smoke.yml` installs, checks, runs a command on and uninstalls a real device on Linux, macOS and Windows
   runners.

## 0.6.0 (2026-12-01)

1. Every desktop OS: the release builds `device-access` for Linux (amd64, arm64, armv7, armv6), macOS (Apple silicon
   and Intel) and Windows (amd64, arm64), each with its `.sha256` and build provenance; CI runs `go vet` and the tests
   on macOS and Windows too. On Windows the owner's and the users' commands keep the store and the config in
   `%AppData%\device-access` (unless `XDG_CONFIG_HOME` is set), `login` opens the browser through rundll32, and the
   renewal lock is LockFileEx; the node's `exec` runs `cmd.exe /S /C "<cmd>"` in a job object, killing its whole
   tree at the timeout, and `info` reads the Windows facts (`load1` null). On Linux `login` opens a browser only in a
   desktop session. `join` and the service stay Linux-only. The wire and the Linux node are unchanged.

## 0.5.0 (2026-12-01)

The member flow (docs/issuer.md, design §3.11). The wire, the devices and the node are unchanged. Deploy order: the
migration `20261201120000_issuer_lab_members.sql`, then the function, then `supabase config push` with Google's client
(supabase/README.md, "Updating a project of v0.4.0").

1. The sign-in link: `login <sign-in link>` keeps `<project URL>#<publishable key>` in `<config dir>/sign-in-link`, and later
   commands need no variable; `DEVICE_ACCESS_ISSUER` and its key, when set, win. `link` prints the link; `status`
   says which issuer is in use and where it came from; `logout` keeps the link.
2. `login` opens Google by default (`--provider github` and `--password` stay); `config.toml` turns Google on and
   GitHub off (it was on; an owner with a GitHub app sets it back before `config push`). Sign-up stays off: a
   member's Google sign-in links to the user the owner added.
3. Members, from the owner's terminal: `member add <email> [--devices all|a,b] [--kinds info,exec] [--days 7]
   [--no-add]` creates the project's user when there is none and writes the rule (by default every device, present
   and future, `info,exec`, 7 days, may add devices); `member list`; `member remove <email>` deletes the rule and
   revokes the member's live passes in one owner record. The `rules` table gains `may_add_devices` and the devices
   `{*}`.
4. The pass comes by itself: when `info` or `exec` names a device and a logged-in user has no pass, or a pass from the
   issuer that does not name it, the CLI gets one by the rule (every device it covers, its kinds, one day) and renews
   it as before. A rule that does not cover the device stops the command with what to run and asks nothing. A bundle
   is never replaced. New route `GET /me`; `/pass` takes `"devices": ["*"]`, the devices registered then (at most 64).
5. A member who may add devices runs `add`: `/sign-invite` and `/devices` take him, for new names only. New command
   `remove <device>` (route `/device-remove`): off the issuer's list (the owner any device, a member one he added)
   and this machine's `known_devices`, in the local mode too; it revokes nothing.
6. The second factor is optional and enforced once enrolled: the owner's routes accept a session without it while the
   owner has no verified factor. SECURITY.md says what a stolen owner session can do then.
7. `devices` with an issuer lists the issuer's devices your rule covers (every one for the owner), not only those
   enrolled from this machine.
8. `request` that waits for the owner's approval exits 1 (it exited 0), the request id still on stdout.
9. `info` and `exec` say on stderr that a device looks offline (its record older than 70 minutes) before they send the
   order and wait.
10. Docs: README's Quick start installs on macOS and Linux and keeps a bundle with `use -`; the the member's three commands;
    the examples say which mode they show.
11. Code only, no change of behaviour: the CLI's commands are one table, `commands` in `cli/cli.go` (name, role,
    function `run<Command>`), in place of three lists of names and a `switch` per role; `import` and `approve` check
    for the issuer mode as `member` and `link` do, outside the interface `ownerMode`. No exported Go identifier changed.

## 0.4.0 (2026-12-01)

1. The public repository no longer carries the design notes (`design/`) or the probe pages (`docs/probes/`); README,
   "Status" says that 0.3.0 is released and records what was run with its dates, and CONTRACT.md names the probe
   without a link.
2. README's Quick start gets the owner's Mac binary from the release, checked against its `.sha256`, gives the
   example passes one day and documents `use -`; it says that `add` signs with the owner key already in the Mac's
   store. `join` names `enroll` only for an `add` that stopped waiting, and the agent skill pins v0.3.0, says how to
   put the `go install` directory on PATH and that `info` exits 1 where `exec` exits 255.
3. The node stops at start when `ALLOWED_KINDS` in `/etc/device-access/node.env` names a kind it does not know, or
   none (`ALLOWED_KINDS=,`). The error names the value and lists `echo,exec,info,sleep`. Before, such a kind was
   taken silently and every order of it refused. `join` writes only the invite's kinds, checked against the same
   list, so a device installed by `join` (v0.3.0 included) keeps starting. A hand-edited `node.env` with a typo now
   stops the node until it is fixed.
4. The node stops at start when `published.txt` in its state directory cannot be read or holds no timestamp, with an
   error naming it. Before, it started from 0. A missing file is still 0, so removing a damaged file lets the node
   start again.
5. The command line writes its files (the file store's items, `board-timestamps.json`) the way the node does: temp
   file, fsync, rename, fsync of the directory. A write that fails leaves no `.tmp` behind.
6. A relay that answers one event with OK more than once no longer stops the connection: the first OK counts and the
   rest are dropped. Before, the connection read nothing more and never ended, so the node did not reconnect to that
   relay and kept reporting it as up.
7. The VM tests write their transcripts to `tests/flow/transcripts/<UTC date of the run>/`, which git ignores, and
   create that directory themselves, so the quick start test no longer ends in FileNotFoundError on a fresh clone;
   before, they wrote to `docs/probes/evidence-2026-11-20/` and `-11-28/` under fixed past dates.
8. The agent skill installs from the release `v0.3.0` first: it downloads the binary for its machine (darwin-arm64,
   linux-arm64 or linux-amd64), checks it against the `.sha256` beside it and needs no Go; it runs the owner's
   commands only when the owner asks, as README's Quick start has an agent run `add`, and README says the Linux
   release binaries serve users on Linux too.
9. Package `pkarr` exports `HTTPClient`, `AnyOK` and `ResultsText`, the gateway client and the two helpers over
   gateway answers of which the CLI and the node each had a copy; nothing changes on the wire, on disk or in the
   output.
10. A user's `info` and `exec` subscribe again on a relay that ended their answer subscription (CLOSED) instead of
    waiting out their patience there. For importers of the Go packages, `OrderKind`, `AnswerKind` and `ChunkBytes`
    moved from `wire` to `nostr`, which now builds and reads both channel events (`nostr/channel.go`).
11. A pass that `request` got from the issuer by rule renews itself: before `info` and `exec` send an order, a pass
    with less than half its life left, or none, is asked for again with the same request on the same key through the
    stored session; the new pass is kept and used, and the old one stays valid until it runs out. A failed renewal
    leaves a valid pass in use, says so in one stderr line and is retried an hour later; a run-out pass stops the
    command with the failure and the commands that fix it (`login`, `request`). The issuer's answer to a granted `POST
    /pass` now says how it granted the pass, `"via"`: `rule`, `approval` or `owner`, the words of its audit; a client
    that does not know the field ignores it, and a v0.3.0 CLI keeps working. Only a pass granted by rule renews
    itself: one from the owner's approval is used as it is and never asks the issuer again, so no request is queued
    for the owner; `status` says why, and once it has run out the command names the same `request` to run. A renewal
    that comes back waiting for the owner's approval turns renewal off for that pass until a `request` is granted by
    rule. Against an issuer deployed before `via`, every pass renews as before. `status` says when the pass renews
    itself, or why it does not. The CLI keeps the request in a new store item, `renewal:<name>`, and takes
    `renewal.lock` in its config dir, so commands run at once renew once. The function is redeployed; the database,
    the wire and the devices are unchanged, and a v0.3.0 CLI reads the store as before.
12. `status` with a flag it does not know now prints only the usage on stderr, as every other command does;
    before, package flag's own error and help for `status` came first.
13. On the device, a relay that floods the node with events no longer delays the orders that arrive through its
    other relays: each relay's events are checked in that relay's own connection. `node.Link` is now a relay pool,
    an inbound part and an outbound part (`node/relays.go`, `node/inbound.go`, `node/outbound.go`). For importers
    of `channel`, `Close` also frees a connection whose events no `Deliver` reads.
14. README is now a quick start, four examples with real output and a reading list; its reference text moved
    unchanged to `docs/reference.md`, `docs/release.md` and `docs/issuer.md` and its test commands to
    CONTRIBUTING.md. The new ARCHITECTURE.md follows each path (add, pass, issuer, exec, revoke) step by step to
    the function that does it, and the test `internal/archdoc` fails when a function or file it names is gone.

## 0.3.0 (2026-12-01)

1. Wire contract v3: no server of ours. The board is signed records in the Mainline DHT through public Pkarr
   gateways, the channel is encrypted ephemeral events through public Nostr relays; a device needs only outbound
   TCP 443 and DNS. The HTTP relay of v2 is gone. The time comes from the gateways' and relays' `Date` headers.
2. Passes list each device by name and node key; a device enrolls through a one-time invite key, and `join` takes a
   12-character short code instead of the long invite.
3. One Go binary, `device-access`, for the owner (`init`, `add`, `enroll`, `pass`, `revoke`, `devices`), the users
   (`use`, `status`, `info`, `exec`) and the device (`join`, `check`, `run`, `uninstall`); the Python command line is
   gone. A user's name, key and pass travel as one bundle, `DEVICE_ACCESS_BUNDLE`.
4. The issuer: an optional Supabase project holds the owner key and grants passes by the owner's rules; a user makes
   their own key and runs `login` and `request`, the owner `approve`; `revoke` publishes the owner record from the
   issuer.
5. Fixes after three reviews (CONTRACT.md E15-E28), among them: a repeat gets the stored answer only for the
   byte-identical order, the clock moves only on a majority of its sources and runs on the monotonic clock, fields
   read before the signature checks are bounded, a repeat is answered at most once per 5 s, one relay that took an
   answer is enough, no HTTP redirect is followed, and the direct port waits for the clock.
6. Adding a device is two steps: `add` on the Mac prints one line to paste on the device, with the sha256 it reads
   from the release's `.sha256` (or `--sha256`), then the two short lines to type by hand. The download URL defaults
   to the release `v0.3.0` of this repository, with `.sha256` files beside its binaries (CONTRACT.md E29).
7. The first public release. GitHub Actions builds the release from the tag with the reproducible flags of README,
   "Release build", and attests each file's build provenance; CodeQL and OpenSSF Scorecard run on `main`.

## 0.2.0 (2026-11-20)

Wire contract v2: a one-line install on a device, an HTTP relay in the middle, and the owner's command line in Python.

## 0.1 (2026-11-20)

Wire contract v1: the signed entrance contract, a Go node and a Python reference node, and their probes.
