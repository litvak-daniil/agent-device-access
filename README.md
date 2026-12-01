# agent-device-access

An agent's hand on remote Linux devices, with no server of ours: the device needs only outbound TCP 443. One binary,
`device-access`, plays all three roles; the wire contract is [`CONTRACT.md`](CONTRACT.md) (v3).

## Quick start

Three roles: the **owner** issues keys on his Mac; **users** (each Claude, Codex or person has its own key and pass,
and many users can share one device) run orders; the **device** runs the node. Once, on the owner's Mac (Apple
silicon), download the release binary; it becomes `bin/device-access` only when its sha256 matches the `.sha256` file
the release publishes beside it ("Release build" below says what that check proves):

    u=https://github.com/litvak-daniil/agent-device-access/releases/download/v0.3.0/device-access-darwin-arm64
    curl -fsSLO "$u" -O "$u.sha256" && shasum -a 256 -c device-access-darwin-arm64.sha256 && mkdir -p bin && mv device-access-darwin-arm64 bin/device-access && chmod +x bin/device-access

Or build it in a clone of this repository with Go 1.27 (an Intel Mac has no release binary):

    go build -o bin/device-access ./cmd/device-access

The commands below run in that directory.

1. Owner, per device, on the Mac: one command prints one line for the device, then waits until the device has
   joined and says it is ready.

       bin/device-access add jetson-1

   For an amd64 device add `--arch amd64`. The line carries the sha256 of the release binary, which `add` reads from
   the `.sha256` file beside it in the release ("Release build" below); `--sha256 <hex>` puts yours there instead,
   say of a binary you built yourself.

   `add` signs with the owner key already in the Mac's store (by default the Keychain service `device-access`) and
   makes one only when there is none: on a Mac that already holds an owner key, the new device joins that owner. For
   a separate owner, run its commands with a store and config dir of their own, such as
   `DEVICE_ACCESS_KEYCHAIN_SERVICE=<another name> XDG_CONFIG_HOME=<new dir>` ("Configuration, all explicit").
2. Device: paste that one line on jetson-1 as a user with `sudo` (it needs `curl`, `sha256sum` and `sudo`). It
   downloads the release binary, checks its sha256 before anything runs, and installs it as a service, the invite
   going in on stdin, never in the process list:

       f=$(mktemp) && curl -fsSLo "$f" '<download url>' && echo "<sha256>  $f" | sha256sum -c - && chmod +x "$f" && printf '%s\n' '<invite>' | sudo "$f" join - && rm -f "$f"

   To type by hand instead, `add` also prints two short lines, with the code it drew in place of `K7QM-3XRA-9TPW`;
   they do not check the download. When `add` could not read the sha256, it prints only these and says why:

       curl -fLo d https://github.com/litvak-daniil/agent-device-access/releases/download/v0.3.0/device-access-linux-arm64
       chmod +x d && sudo ./d join K7QM-3XRA-9TPW

   Then one line says whether it works (the service, the node key, the board record, the relays), and
   `systemctl is-active device-access-node` says `active`:

       sudo device-access check

   An agent on the owner's Mac runs step 1 the same way (in the background, since `add` waits for the join) and hands
   the first line `add` printed on stdout to a person at the device, or, where it has ssh to the device, runs it
   there with `ssh -t jetson-1 "$line"` (the line in `$line`; `-t` lets sudo ask for the password; over ssh the
   line, invite included, stands in the arguments of the device's shell while it runs, readable by its local users).

3. Owner, per user: one command prints the user's bundle, a secret like an API key. One pass per agent, here for one
   day (without `--kinds` and `--days`, a pass grants `info,exec` for 7 days):

       bin/device-access pass claude --devices jetson-1 --days 1
       bin/device-access pass codex --devices jetson-1 --days 1

4. User or agent: one command, with the bundle in its environment (an agent's secret), or kept in a Mac's Keychain
   with `use`:

       DEVICE_ACCESS_BUNDLE=<bundle> bin/device-access exec jetson-1 -- uname -a
       bin/device-access use <bundle> && bin/device-access exec jetson-1 -- uname -a

   `use -` reads the bundle from stdin instead, so that it stands in no process's arguments and no shell history.

To hand jetson-1 to an agent, give it the bundle as the secret `DEVICE_ACCESS_BUNDLE` and one sentence:
"Install agent-device-access and use the bundle in DEVICE_ACCESS_BUNDLE to run `uname -a` on jetson-1."
The agent follows [`.claude/skills/agent-to-device/SKILL.md`](.claude/skills/agent-to-device/SKILL.md) (Codex finds it
through [`AGENTS.md`](AGENTS.md)). `tests/flow/test_quick_start.py` runs these lines, read from this file, on a fresh
VM (the build line rather than the release download; the device's download from a file server of its own, serving the
binary built from this tree).

**A pass that grants `exec` is root on the device**: `exec` runs `/bin/sh -c <cmd>` as the node's user, root. Give
`exec` only to a user you would give a root shell, with a short `--days`, and revoke it when done.

## Passes from an issuer: the user makes the key, no secret changes hands

In the Quick start the owner makes each user's key, so the bundle is a secret to hand over. With an issuer, each user
makes their own key on their own machine and only its public key leaves it; the owner key lives in one Supabase
project (free plan, nothing to run), which grants passes by the owner's rules
([`docs/design/supabase-issuer.md`](docs/design/supabase-issuer.md)). Devices do not change: they check the same pass.

1. Owner, once: set up the project as [`supabase/README.md`](supabase/README.md) says (tables, Auth, the function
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
   user runs the same `request` again and gets the pass. `add`, `pass` and `revoke` work as above, signed by the
   issuer; `init` refuses, the owner key is not on the Mac.
5. Revoke: `bin/device-access revoke <jti>` (the owner any pass, a user their own). The issuer reads the board
   first and refuses when a newer owner record is there (one writer per owner key), publishes, reads the record
   back, and a device refuses the pass within 5 min (`tests/flow/test_issuer.py` measured 234.79 s). One owner record
   lists at most 24 unexpired revoked passes; users' revocations stop at 16, so 8 stay for the owner.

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
`request`. A pass the issuer granted from the owner's approval (its answer says `"via": "approval"`, a grant by rule
`"rule"`) never renews itself: the issuer would not grant the same request again by rule, and sent again it would wait
as a new request on the owner's list. It is used as it is, `info` and `exec` say nothing about it while it is valid,
`status` says why it does not renew, and once it has run out the command stops and names the same `request` to run
again (the owner approves it again), or ask the owner for a rule that covers it. A renewal that comes back waiting for
the owner's approval (the rule no longer covers it) turns renewal off for that pass, because the issuer keeps one
pending request per user and a new one replaces the old: every `info` and `exec` then says to ask the owner to approve
it and to run the same `request`, which turns renewal on again when the issuer grants it by rule. An issuer deployed
before `via` does not say how it granted a pass: the command line then renews every pass as one granted by rule, and a
pass from an approval ends at its first renewal, which waits for the owner's approval as above. `status` says from
when the pass renews itself, or why it does not. Commands run at once renew once: each takes the lock `renewal.lock` in
the config dir (as `request` does to store a pass) and looks again; one that waits more than 5 s goes on with its valid
pass. A bundle (`use`, `DEVICE_ACCESS_BUNDLE`) never renews itself: its key is not the one `request` made.

When the project is paused (free plan, a week without calls) or down, passes already issued keep working; new passes
and revocations wait until it is up. Keep passes short.

## What runs where

1. Device (Linux with systemd, arm64 or amd64): `device-access run`, a system unit (`device-access-node.service`,
   root, started at boot, restarted one second after any exit). Files: `/usr/local/bin/device-access`,
   `/etc/device-access/node.env` (0600), the unit, and the state with the node key in `/var/lib/device-access`. It
   writes its device record to the board (two public Pkarr gateways) and keeps a subscription on three public Nostr
   relays; it calls out on TCP 443 only. Its direct port listens on `127.0.0.1:7701` only.
2. The owner's Mac: the owner key, the open invites, the ledger of passes and the revocations in the login Keychain
   (service `device-access`), the enrolled devices in `~/.config/device-access/known_devices`.
3. A user: its bundle in `DEVICE_ACCESS_BUNDLE`, or kept by `device-access use` (the Keychain on macOS, a 0600 file
   in `$XDG_CONFIG_HOME/device-access/secrets/` elsewhere).

Nothing in the middle is trusted: the device checks the owner's signature on the pass and the user's on the order,
the user checks the device's signature on the answer, the board records are signed, the channel's contents are
encrypted to their recipient (CONTRACT.md, "Parties and keys").

## Commands

Owner: `init`; `add <device> [--arch arm64|amd64 | --download-url URL] [--sha256 HEX] [--kinds info,exec]
[--relays ..] [--wait 10m]` (makes the owner key when there is none; the download URL defaults to
`https://github.com/litvak-daniil/agent-device-access/releases/download/v0.3.0/device-access-linux-<arch>`;
without `--sha256` it reads the sha256 from `<URL>.sha256`, over https only); `enroll <device>` (finish an `add`
that stopped waiting);
`pass <user> --devices a,b [--kinds info,exec] [--days 7]`; `revoke <jti>` (the jti is printed by `pass`); `devices`.
User: `use <bundle>|-`; `status`; `info <device>`; `exec <device> [--timeout-s 60] -- <command>`; with several kept
passes, `--sender <name>` or `DEVICE_ACCESS_SENDER` picks one. Device: `join <code>|<invite>|- [--gateways ..]` (a
code's record is read through the gateways compiled into the binary, or `--gateways`; `add` prints the flag when the
owner's gateways are others), `check`, `run`, `uninstall [--purge]`, `version`.

`exec` prints the output and exits with the device's exit code; 255 means device-access itself failed, or the device
refused or cut the order (the reason is on stderr). `status` says who you are, when your pass expires, when a pass
from `request` renews itself, its devices and kinds, and whether each device is online (its record on the board is younger than 70 minutes; a node writes it
at start and every hour).

## Cloud mode and agents

A cloud agent, or any machine without a Keychain, gets its own narrow, short pass:
`device-access pass claude-cloud --devices jetson-1 --kinds info --days 1`, and the printed bundle goes into the
agent's secret `DEVICE_ACCESS_BUNDLE`. **The bundle is a secret like an API key**: whoever holds it can run the
granted kinds on the named devices until it expires; never paste it into a chat, a log or a commit; revoke it with
`device-access revoke <jti>` when the work is done. One pass per agent (claude, codex, claude-cloud), so that one
can be revoked alone.

## Configuration, all explicit

1. `DEVICE_ACCESS_BUNDLE`: a user's bundle; when set, it is the user (`--sender` must name the same user or none).
2. `DEVICE_ACCESS_STORE`: `keychain` (the macOS login Keychain, service `DEVICE_ACCESS_KEYCHAIN_SERVICE`, default
   `device-access`) or `file` (0600 files in `$XDG_CONFIG_HOME/device-access/secrets/`); unset: the Keychain on macOS,
   files elsewhere. Values reach `security` on stdin, never in a process argument.
3. `XDG_CONFIG_HOME` (default `~/.config`): `device-access/known_devices` (the owner's enrolled devices),
   `device-access/board-timestamps.json` (the highest timestamp verified per key: an older board record is never
   taken) and `device-access/renewal.lock` (held while a command renews a pass, "Passes from an issuer").
   `DEVICE_ACCESS_KNOWN_DEVICES` names another `known_devices` file (as in 16b7710); `board-timestamps.json` then sits
   next to it.
4. `DEVICE_ACCESS_GATEWAYS`, `DEVICE_ACCESS_RELAYS`: comma-separated URLs; defaults `https://pkarr.pubky.app`,
   `https://relay.pkarr.org` and `wss://relay.primal.net`, `wss://nos.lol`, `wss://relay.damus.io` (`wire/public.go`).
   An invite carries the owner's lists to the device; the device record tells users its relays.
5. On the device: `/etc/device-access/node.env`, written by `join` (CONTRACT.md, "Install on a device").
6. `DEVICE_ACCESS_ISSUER`: the issuer project's URL. Set, every owner signing goes through the issuer and the local
   owner key is never read; unset, everything stays local. `DEVICE_ACCESS_ISSUER_KEY` (the project's publishable
   key) is then required. `DEVICE_ACCESS_ISSUER_TOKEN`: an access token to use instead of the session `login` keeps
   (tests, CI).

## Release build

A release is a tag `v<version>` of this repository; `add` names it by default through one constant, `ReleaseTag` in
`cli/release.go`, which a new release changes together with the version in the commands below. Pushing the tag runs
[`.github/workflows/release.yml`](.github/workflows/release.yml): it refuses a tag other than `ReleaseTag`, runs the
commands below on GitHub's runner, attests the build provenance of each file and publishes the release. The build uses
`GOTOOLCHAIN=go1.27.4` (the `toolchain` line of `go.mod` is only a minimum: a newer local Go would build with itself),
`CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false` and the tag as the version,
`-X github.com/litvak-daniil/agent-device-access/node.Version=v0.3.0`, so the same commit gives the same bytes on any
machine: run the commands yourself and compare the sha256 with the release's. Two binaries for Linux (the devices, and
users on Linux), one for Macs (the owner's and the users' commands), each with its `.sha256` in the format of
`sha256sum` (`<64 hex>  <file>`; `shasum -a 256` on macOS writes the same), and the third-party notices:

    GOTOOLCHAIN=go1.27.4 CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags "-s -w -X github.com/litvak-daniil/agent-device-access/node.Version=v0.3.0" -o dist/device-access-linux-arm64 ./cmd/device-access
    GOTOOLCHAIN=go1.27.4 CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "-s -w -X github.com/litvak-daniil/agent-device-access/node.Version=v0.3.0" -o dist/device-access-linux-amd64 ./cmd/device-access
    GOTOOLCHAIN=go1.27.4 CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags "-s -w -X github.com/litvak-daniil/agent-device-access/node.Version=v0.3.0" -o dist/device-access-darwin-arm64 ./cmd/device-access
    (cd dist && for f in device-access-linux-arm64 device-access-linux-amd64 device-access-darwin-arm64; do shasum -a 256 "$f" > "$f.sha256"; done) && cp NOTICE dist/THIRD_PARTY_NOTICES.txt

The release serves the seven files and the provenance bundle `device-access-v0.3.0.intoto.jsonl` as its assets, at
`https://github.com/litvak-daniil/agent-device-access/releases/download/v0.3.0/<file>`; GitHub answers that
URL with a 302 to its asset host, which `curl -L` and `add` follow. `add` names `device-access-linux-<arch>` there and
reads its `.sha256` for the one line, which checks that sha256 on the device before anything runs. That sha256 is the
one the release serves: it catches a download other than the file `add` was told about, not a release that is not
your build; to pin your own build, give `add --sha256` of the binary you built. The two short lines trust the HTTPS
server alone. To check that a downloaded file was built by this repository's workflow from the tagged commit:
`gh attestation verify device-access-linux-arm64 -R litvak-daniil/agent-device-access` (online), or with the
bundle from the release, `--bundle device-access-v0.3.0.intoto.jsonl`.

Without a binary from the release: `go install github.com/litvak-daniil/agent-device-access/cmd/device-access@v0.3.0`
on any machine with Go 1.27.4 (it reports its version as `dev`: the release build sets it with `-X`), or
`go build ./cmd/device-access` in a clone; `add --download-url` and `--sha256` then
point a device at a binary you serve yourself.

## Tests

    go vet ./... && GOOS=linux GOARCH=arm64 go vet ./... && go test -race ./...   # unit, contract, process, CLI; ~3 min
    uv run ruff check tests && uv run ruff format --check tests && uv run mypy
    uv run pytest -m flow tests/flow/test_flow.py --flow-run 1            # F1-F10 on the Lima VM, local fakes
    uv run pytest -m live tests/flow/test_flow.py --flow-run 1            # the same against the public infrastructure
    uv run pytest -m quickstart tests/flow/test_quick_start.py --flow-run 1   # this README's Quick start, two users

The Go tests need no Keychain and no VM (they run on Linux too): the contract suite runs the node built from this tree
next to in-process fakes of the gateways and relays (`internal/fakes`); `DEVICE_ACCESS_TEST_NODE=<binary>` runs the
same suite against another node build. The VM tests need the Lima VM `device-access-test` (the create command is in
`tests/flow/test_flow.py`); they use a Keychain service `device-access-test-<random>`, delete it at the end, and
stop the VM. The live test publishes test records with random keys to the public gateways and relays.

## Known limits

1. The owner key is in the Mac's login Keychain, online whenever the Mac is: anyone who runs code as the owner on the
   Mac can sign passes. An offline owner key is a later step.
2. A revocation reaches a device within 5 minutes (its fetch of the owner record). A BEP44 record may expire from the
   DHT after about 2 hours without a put: devices re-announce the owner record every hour, but when every device is
   offline longer than that, a device that comes back may not find the revocation. Keep passes short, and run the
   same `revoke` again after a device was offline long.
3. Time on the device comes from the `Date` headers of the gateways and relays (no NTP under a 443-only firewall):
   the clock moves only when most sources, and at least two, agree within 5 s, so one lying source cannot move it, but
   most of them together can. A device whose clock is so far behind that TLS certificates are not yet valid cannot
   reach any source. A step of the local clock (NTP after boot, `date -s`) moves nothing; a suspend leaves the device
   behind by the time suspended for up to an hour.
4. Gateways and relays see who talks to whom (Nostr keys, times, sizes), not what: contents are encrypted. relay.damus.io
   bans an IP that sends more than about 5 events in 7 s; the other relays carry on.
5. `answers.jsonl` on the device keeps every answer to an order its sender signed under a valid pass (a 64 KiB output
   of control bytes makes about 512 KiB) and is never pruned; refusals before that check are not kept.
6. One order runs at a time on a device; a long `exec` holds the rest (at most 600 s).
7. The one line holds the one-time invite key until `add` (or `enroll`) has pinned the device; `join` reads it on
   stdin, but it stays in the shell's history. `add` fails when the gateways serve two different devices under the
   invite (someone else used it).
8. The short code is a secret until the device joined, and a stronger one than the one line: whoever learns it
   before the device's `join` read its record can write a record of his own under it, and a device that reads that
   one joins his owner key. `add` reads the record back every 15 s while it waits and stops with "someone else who
   knows the code wrote under it"; `join` prints the owner key it joined, and `add` prints the owner's to compare. So
   type the code on the device yourself, or send it only where nobody else reads. It also stands in `join`'s
   arguments and in sudo's log; once the device joined, `add` empties the record and the code is worth nothing. Its
   60 bits take 2^59 tries on average to guess, each an HKDF and an Ed25519 key derivation against a record key seen
   on the board, within the 24 hours an invite lives.
9. The record under a code may leave the board 2 hours after its last put (BEP44): `add` writes it again every hour
   while it waits; once `add` stopped waiting, a code older than 2 hours may not be found: run `add` again.
10. Install supports Linux with systemd only; the binary also builds for macOS, for the owner's and users' commands
   and the contract suite.

## Compatibility with 16b7710

A device installed from commit 16b7710 (v3 with the Python CLI) keeps working with this binary without a reinstall:
the board records, the invite, the pass, the order and answer, the Nostr kinds and tags, the envelope, the key
derivation and the device's state directory are unchanged (the contract suite passes against that node,
`DEVICE_ACCESS_TEST_NODE=<its binary> go test ./contract`, built with `-X main.nodeVersion=test`, but for what the
third review fixed in this node: S4 and S12, which that node journals (CONTRACT.md E23), and
`TestOneRelayThatNeverAnswersOKSlowsNothing` (E25); run of 2026-11-28). The owner's Keychain items of that CLI (`owner-key`,
`sender:<name>`, `passes`, `revocations`, `invite:<device>`) are read as they are (`cli/store_test.go`). What changed:
the binary on the device is `/usr/local/bin/device-access` (a join or an uninstall of this binary removes the old
`/usr/local/bin/device-access-node`); a cloud sender uses one `DEVICE_ACCESS_BUNDLE` instead of
`DEVICE_ACCESS_SENDER_SEED` and `DEVICE_ACCESS_PASS`; `grant` is now `pass`, and `invite` is part of `add`.

## Layout

1. `cmd/device-access`: the binary. `cli/`: the owner's and the users' commands, the secret store. `node/`: the
   device (join, check, run, uninstall). `channel/`: the user's side of the channel.
2. `wire/` (signed blobs, the pass, orders, answers, invites, the public lists), `records/` (the board records),
   `shortcode/` (the short code), `pkarr/`, `nostr/` (the channel's events and relays), `envelope/`, `keys/`,
   `clock/`: the protocol, shared by both sides.
3. `contract/`, `internal/fakes/`: the contract suite and its fakes. `tests/flow/`: the VM tests (Python).
4. `docs/design/supabase-issuer.md`: the issuer's design. The VM tests write their transcripts to
   `tests/flow/transcripts/<UTC date of the run>/`, which git ignores; those, the probe programs and the research notes
   are not published: they carry local paths and network addresses.

## Status

Pre-1.0: version 0.3.0, released on 2026-12-01 as the GitHub release `v0.3.0` ("Release build" above,
[`CHANGELOG.md`](CHANGELOG.md)); the wire contract is v3 ([`CONTRACT.md`](CONTRACT.md)). There has been no outside
security audit ([`SECURITY.md`](SECURITY.md), "Not covered"). What it has run on (the transcripts are not published,
"Layout" 4):

1. macOS: the Go suite with `-race` ("Tests", the first line). Linux: the same suite in the `golang:1.27` container
   on 2026-11-20, at a commit before the short code.
2. A Lima VM, aarch64 Ubuntu 26.04 with systemd, as the device, on 2026-11-20: the flow F1-F10 with local fakes, and
   against the public gateways and relays under a TCP 443-only firewall, three counted runs each; this README's
   Quick start with two users ("Tests", `-m flow`, `-m live` and `-m quickstart`).
3. The issuer: `tests/flow/test_issuer.py` (I1-I7) on the same VM against a Supabase test project, two runs on
   2026-11-28, both passing.
4. A real NVIDIA Jetson (Ubuntu 22.04, aarch64) has run the node of commit 16b7710 (the first v3, with the Python
   CLI) since 2026-11-20; the one binary of this tree has not run on a real device yet.
5. Not run: linux/amd64 on a device (no recorded run), a device behind a captive portal or a proxy, and an install
   from the GitHub release's binary on a device (no recorded run: the VM tests serve the binary built from this tree
   from a file server of their own, `DownloadServer` in `tests/flow/vm.py`).

## License

Apache License 2.0, [`LICENSE`](LICENSE). The release binaries contain third-party code under BSD-3-Clause and ISC;
their notices are in [`NOTICE`](NOTICE).

## Contributing

[`CONTRIBUTING.md`](CONTRIBUTING.md): build, tests, one concern per pull request, tests first. Conduct:
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md). What changed per version: [`CHANGELOG.md`](CHANGELOG.md).

## Security

Report a vulnerability privately, as [`SECURITY.md`](SECURITY.md) says, never in a public issue. It also holds the
threat model: what a device trusts, what gateways, relays and the issuer can and cannot do, how long a revocation
takes, and the clock.
