# Reference

The tested quick start, adding and updating a device, where everything lives, the configuration and the known
limits. The code: [ARCHITECTURE.md](https://github.com/litvak-daniil/agent-device-access/blob/main/ARCHITECTURE.md);
the wire: [CONTRACT.md](https://github.com/litvak-daniil/agent-device-access/blob/main/CONTRACT.md).

## Quick start: one device, two users

The owner's computer, here a Mac, adds `raspberry`, a Linux device with systemd, `curl` and `sudo`, and gives two
users a pass each. `tests/flow/test_quick_start.py` runs these lines on a fresh VM.

1. Put the binary at `bin/device-access`: the
   [README's download step](https://github.com/litvak-daniil/agent-device-access/blob/main/README.md#use-it), or a
   build in a clone of this repository with Go 1.27:

       go build -o bin/device-access ./cmd/device-access

   On Windows, in PowerShell, this line downloads `device-access.exe` and keeps it only when its sha256 matches; run
   `.\device-access.exe` wherever the docs say `device-access`:

       $f="device-access-windows-$($env:PROCESSOR_ARCHITECTURE.ToLower()).exe"; $u="https://github.com/litvak-daniil/agent-device-access/releases/latest/download/$f"; curl.exe -fsSLO $u -O "$u.sha256"; if ($LASTEXITCODE -eq 0 -and (Get-FileHash $f).Hash -eq (Get-Content "$f.sha256").Split(' ')[0]) { Move-Item -Force $f device-access.exe; .\device-access.exe version } else { "not kept: no download, or its sha256 differs" }

2. Add the device. `add` makes the owner key in the Mac's login Keychain when there is none, prints one line for the
   device and waits until it has joined:

       bin/device-access add raspberry

   On raspberry, as a user with `sudo`, paste the line `add` printed: it picks the release binary for the device's
   arch, checks its sha256 and installs the node as a systemd service.

   `add` ends with `raspberry is ready`. On the device, `check` prints one `PASS` line per part:

       sudo device-access check

3. Give a pass per user or agent. Each prints a bundle, a secret like an API key, and the command that revokes it:

       bin/device-access pass claude --devices raspberry --days 1
       bin/device-access pass codex --devices raspberry --days 1

4. Run a command with the bundle in the environment, or kept in the Keychain with `use -` (paste it, then Ctrl-D):

       DEVICE_ACCESS_BUNDLE=<bundle> bin/device-access exec raspberry -- uname -a
       bin/device-access use - && bin/device-access exec raspberry -- uname -a

## Adding a device, in detail

1. `add` signs with the owner key already in this computer's store and makes one only when there is none, so every
   device added here joins the same owner. A separate owner needs a store and config dir of its own:
   `DEVICE_ACCESS_KEYCHAIN_SERVICE=<name> XDG_CONFIG_HOME=<dir>`. A member whose rule may add devices runs the same
   `add`, for a new name, signed by the issuer ([issuer.md](issuer.md)).
2. Linux is the default and needs `curl`, `sha256sum` and `sudo`. `--os macos` prints the line for Terminal (a
   launchd daemon); `--os windows` the line for PowerShell 5.1 or 7 run as Administrator (a Windows service).
3. The one line carries the sha256 of each binary of the OS, read from the `.sha256` file beside it in the release;
   when `add` cannot read one, it prints no line and says why. `--arch <arch>` or `--download-url <URL>` names one
   binary, and `--sha256 <hex>` its sha256, say of your own build.
4. The invite reaches `join -` on stdin, never in its arguments.
5. When `add` stopped waiting before the device joined, run `add` again and the new line on the device: a device
   that ran the old line joins again and keeps its node key. Every `add` makes a new invite, which expires 5 minutes
   after that `add` stops waiting (`--wait`, 10 minutes by default, at most 24 hours); no `add` reads it again.
6. An agent on the owner's computer runs `add` in the background, since it waits for the join, and hands the
   line to a person at the device, or runs it with `ssh -t raspberry "$line"` (`-t` lets sudo ask for the password;
   the line then stands in the device shell's arguments while it runs).
7. `sudo device-access check` says whether the service, the node key, the direct port, the board record and the relays
   work. On Windows, as Administrator: `& "$env:ProgramFiles\device-access\device-access.exe" check`.

## What runs where

1. Device: `device-access run`, a service of the OS running as root (SYSTEM on Windows), started at boot and again
   after any exit. It calls out on TCP 443 and DNS only; its direct port listens on `127.0.0.1:7701` only.
   `uninstall` removes the service and the binary, `--purge` also the state with the node key. Nothing rotates the
   logs on macOS and Windows; they grow by a few lines an hour and an order.
2. Linux (systemd; arm64, amd64, armv7, armv6): the unit `device-access-node.service`, `/usr/local/bin/device-access`,
   `/etc/device-access/node.env` (0600), the state in `/var/lib/device-access`. `systemctl status device-access-node`,
   `journalctl -u device-access-node`, `sudo device-access uninstall`.
3. macOS (arm64, amd64): the launchd daemon `device-access-node` (`/Library/LaunchDaemons/device-access-node.plist`),
   `/usr/local/bin/device-access`, `/etc/device-access/node.env`, the state in `/var/db/device-access`, the log in
   `/var/log/device-access.log`. `sudo launchctl print system/device-access-node`, `sudo device-access uninstall`. A
   root daemon has no Full Disk Access unless System Settings gives it.
4. Windows (amd64, arm64): the service `device-access-node` (LocalSystem, automatic start),
   `%ProgramFiles%\device-access\device-access.exe`; node.env, the log `node.log` and the state in
   `%ProgramData%\device-access`, open to SYSTEM and the Administrators only. `Get-Service device-access-node`; as
   Administrator, `& "$env:ProgramFiles\device-access\device-access.exe" uninstall`.
5. The owner's computer: the owner key, the ledger of passes and the revocations in the store (on
   macOS the login Keychain, service `device-access`; elsewhere files in the config dir's `secrets/`), the enrolled
   devices in the config dir's `known_devices`. With an issuer, the issuer holds the owner key.
6. A user: the bundle in `DEVICE_ACCESS_BUNDLE`, or kept by `use` in the same store. A member: also the session and
   the passes from the issuer, and the sign-in link in the config dir's `sign-in-link`. The config dir is
   `$XDG_CONFIG_HOME/device-access`: `~/.config/device-access`, on Windows `%AppData%\device-access`.

## Commands

`device-access` with no arguments lists every command with its flags. Exit codes: 0 done, 1 an error or not done yet,
2 a usage error. `exec` exits with the device's exit code, or 255 when device-access failed or the device refused or
cut the order (the reason is on stderr). `upgrade` exits 0 done, 1 rolled back, 2 the rollback failed too.

A device is online while its board record is younger than 70 minutes (a node writes it at start and every hour);
`status` and `devices` say so, and `info` and `exec` warn on stderr before they send an order to an offline one.

## Updating and rolling back

`update` and `update --rollback` need a pass that grants `exec` and work through `info` and `exec` alone, which every
node answers.

1. `update raspberry` takes the release file for the device's OS and arch of `--version` (default: this binary's
   release) and its sha256 from `<file>.sha256`, or `--download-url` with `--sha256`. One `exec` downloads it to a temp
   file, checks the sha256 and runs its `upgrade --binary <file> --detach`. `update` then reads the device's upgrade
   status every 10 s: `ok` exits 0; `rolled-back`, `rollback-failed` or the end of `--wait` exits 1 after the last 40
   lines of the upgrade log.
2. `upgrade` first checks root, that the new binary runs, an installed node, room for a snapshot and that no other
   upgrade runs. A copy of it then runs outside the node's service (on Linux the transient unit
   `device-access-upgrade`): it waits until the node has answered the order that started it, stops the service,
   snapshots every path of the install into `<state dir>.prev`, installs the new binary and service definition, keeps
   node.env and the state (no new join), and starts the service.
3. Healthy within 2 minutes (the service runs, the direct port answers, a relay holds the subscription, the board
   serves a record of the new version): `ok`. Not: the snapshot is put back but for the state directory, which stays
   the running node's, and the old version must be healthy the same way: `rolled-back`, else `rollback-failed`.
4. `update raspberry --rollback` runs the installed binary's `upgrade --rollback --detach`: it swaps the running
   install with `.prev`, keeps the running node's state, and checks it the same way. A second `update --rollback`
   returns to the newer install. `--rollback` takes no `--version`, `--download-url` or `--sha256`.
5. The status is `<state dir>.upgrade/status.json` (`running`, `ok`, `rolled-back`, `rollback-failed`), the log
   `upgrade.log` beside it: `/var/lib/device-access.upgrade/`, `/var/db/device-access.upgrade/` or
   `%ProgramData%\device-access.upgrade\`. `uninstall` keeps them and the snapshot, which holds a copy of the node key;
   `--purge` removes them.
6. A restore loses what the failed node wrote to the state: an order it answered runs again if it is sent again within
   its 10 minutes.

## Examples

**An agent.** One narrow, short pass per agent (claude, codex, claude-cloud), so that each can be revoked alone. The
bundle is a secret like an API key: never put it in a chat, a log or a commit. It goes into a cloud agent's secret
`DEVICE_ACCESS_BUNDLE`, or is exported before starting a local agent (`export DEVICE_ACCESS_BUNDLE=<bundle>`). Then
one sentence is enough: "Install agent-device-access and use the bundle in DEVICE_ACCESS_BUNDLE to run `uname -a` on
raspberry." The agent follows
[SKILL.md](https://github.com/litvak-daniil/agent-device-access/blob/main/.claude/skills/agent-to-device/SKILL.md).

```console
$ bin/device-access pass claude-cloud --devices raspberry --kinds info --days 1
$ device-access info raspberry
{"hostname":"<the machine's own hostname>","os":"linux","arch":"aarch64","kernel":"...","uptime_s":13,...,"node_version":"v0.12.0"}
$ device-access exec raspberry -- df -h /
device-access: your pass for raspberry allows info only; ask the owner for a pass with exec
```

**A member** ([issuer.md](issuer.md)). The owner adds the person once and gives them the sign-in link:

```console
$ device-access member add anna@example.com
anna  anna@example.com  devices *  kinds info,exec  up to 1 day  adds devices
added anna@example.com as anna, a new user of the project, confirmed, without a password: they sign in with Google under that email; give them the sign-in link (device-access link)
$ device-access link
https://<ref>.supabase.co#<publishable key>
```

Anna, on her machine:

```console
$ device-access login 'https://<ref>.supabase.co#<publishable key>'
log in with Google in the browser within 5 min; if it does not open, open https://<ref>.supabase.co/auth/v1/authorize?...
logged in as anna@example.com
$ device-access exec raspberry -- uname -m
device-access: got a pass of anna by your rule: devices raspberry, kinds info,exec, valid until 2026-12-03 13:10 UTC
aarch64
```

**Taking access away**, in the local mode:

```console
$ bin/device-access revoke <pass id>
revoked <pass id>: devices refuse it within 5 min; one offline for over 2 hours may miss it: run revoke again when it is back
$ device-access exec raspberry -- true
device-access: raspberry refused the order: token revoked
```

## Configuration, all explicit

1. `DEVICE_ACCESS_BUNDLE`: a user's bundle; when set, it is the user.
2. `DEVICE_ACCESS_STORE`: `keychain` (the macOS login Keychain, service `DEVICE_ACCESS_KEYCHAIN_SERVICE`, default
   `device-access`) or `file` (0600 files in `$XDG_CONFIG_HOME/device-access/secrets/`); unset: the Keychain on macOS,
   files elsewhere.
3. `XDG_CONFIG_HOME` (default `~/.config`, on Windows `%AppData%`): `device-access/` holds `known_devices`,
   `board-timestamps.json` (the newest timestamp verified per key: an older board record is refused), `renewal.lock`
   and `sign-in-link`.
4. `DEVICE_ACCESS_GATEWAYS`, `DEVICE_ACCESS_RELAYS`: comma-separated URLs; defaults `https://pkarr.pubky.app`,
   `https://relay.pkarr.org` and `wss://relay.primal.net`, `wss://nos.lol`, `wss://relay.damus.io` (`wire/public.go`).
   An invite carries the owner's lists to the device; the device record tells users its relays.
5. On the device: `node.env`, written by `join` (CONTRACT.md, "Install on a device"; its path in "What runs where").
6. The issuer: `DEVICE_ACCESS_ISSUER`, the sign-in link `<project URL>#<publishable key>` that `link` prints and
   `login` takes, else the sign-in link `login` kept, else the local mode. A project URL without `#<publishable key>`
   is an error. With an issuer, every owner signing goes through it.
   `DEVICE_ACCESS_ISSUER_TOKEN`: an access token to use instead of the session `login` keeps (tests, CI).

## When something fails

Start with `device-access status` on the computer that sends the order: it names the issuer, your rule, your pass
and when it expires, and each device with the age of its board record. A device whose record is older than 70
minutes is offline: look at the device itself.

On the device, `sudo device-access check` tests the service, the node key, the direct port, the board record and the
relays one by one. The service log tells why the node stopped or what it refused: `journalctl -u device-access-node`
on Linux, `/var/log/device-access.log` on macOS, `node.log` in `%ProgramData%\device-access` on Windows.

To see what users did on a device, read its journal: who sent each order, which kind, the decision and its reason,
never the command. It is served only on the device, so ask the device for it:
`device-access exec raspberry -- curl -s 127.0.0.1:7701/journal` (the newest 1000 entries).

With an issuer, the owner sees every grant, refusal and revocation in the `audit` table of the Supabase project, for
example `select at, action, detail from public.audit order by at desc limit 50`, and the function's own errors under
Edge Functions, `issuer`, Logs in the dashboard.

## Known limits

1. In the local mode the owner key is online whenever the owner's computer is: anyone who runs code as the owner
   there can sign passes.
2. A revocation reaches an online device within 5 minutes. A BEP44 record may leave the DHT about 2 hours after its
   last put; devices re-announce the owner record hourly, but when every device was offline longer, one that comes
   back may not find the revocation. Keep passes short, and run the same `revoke` again after such an outage.
3. The device's clock comes from the `Date` headers of the gateways and relays (a 443-only firewall drops NTP) and
   moves only when most sources, at least two, agree within 5 s: one lying source cannot move it, most of them can. A
   clock so far behind that TLS certificates are not yet valid reaches no source; a suspend leaves the device behind
   by the time suspended, for up to an hour. A device keeps an answer for at least 1230 s; after that only the
   10-minute window of an order keeps a recorded copy from running again, so most sources moving the time back by more
   than about 630 s together could make a device run such a copy again while its pass is valid.
4. Gateways and relays see who talks to whom (Nostr keys, times, sizes), not contents. relay.damus.io bans an IP that
   sends more than about 5 events in 7 s; the other relays carry on.
5. `answers.jsonl` on the device holds each answer, with the command's output, for at least 1230 s (about 20
   minutes); `journal.jsonl` (who, which kind, the decision; no command) is never pruned.
6. One order runs at a time on a device; a long `exec` (at most 600 s) holds the rest.
7. The one line holds the one-time invite key and stays in the shell's history; once its `add` has ended, no `add`
   reads the invite again, and 5 minutes later `join` refuses it. `join` and `add` print the owner key to compare.
8. A device is Linux with systemd, macOS or Windows; Linux without systemd (OpenWrt, Alpine with OpenRC) is not.

## Status

Pre-1.0, version 0.12.0 ([CHANGELOG.md](https://github.com/litvak-daniil/agent-device-access/blob/main/CHANGELOG.md)),
wire contract v3, no outside security audit. It ran on:

1. GitHub's Linux, macOS and Windows runners: the Go suite, and the device smoke (install, update, rollback, uninstall).
2. A Lima VM (aarch64 Ubuntu, systemd): F1-F10 with local fakes and on the public infrastructure behind a 443-only
   firewall, the Quick start, U1-U6, the issuer I1-I8 on a local Supabase.
3. A real NVIDIA Jetson (Ubuntu 22.04, aarch64): `update` to v0.10.0, a rollback, `update`; commands through the issuer.
4. Not run: linux/amd64, armv7, armv6 on a real device; a Mac or Windows PC as a device outside CI; a captive portal
   or proxy.
