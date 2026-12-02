# Reference

What the [README](../README.md) leaves out: the tested quick start, the commands with examples, the configuration,
where everything lives and the known limits. The code: [`ARCHITECTURE.md`](../ARCHITECTURE.md); the wire:
[`CONTRACT.md`](../CONTRACT.md).

## Quick start: one device, two users

The owner's computer, here a Mac, adds `jetson-1`, a Linux device with systemd, `curl` and `sudo`, and gives two users
a pass each. `tests/flow/test_quick_start.py` runs these lines on a fresh VM.

1. Put the binary at `bin/device-access`: the README's download lines, or a build in a clone of this repository with
   Go 1.27:

       go build -o bin/device-access ./cmd/device-access

2. Add the device. `add` makes the owner key in the Mac's login Keychain when there is none, prints the lines for the
   device and waits until it has joined:

       bin/device-access add jetson-1

   On jetson-1, as a user with `sudo`, paste the one line `add` printed first: it picks the release binary for the
   device's arch, checks its sha256 and installs the node as a systemd service. Or type the two short lines printed
   after it, with its code in place of `K7QM-3XRA-9TPW` (they download the arm64 binary and check nothing; other CPUs: `add --arch amd64|armv7|armv6`):

       curl -fLo d https://github.com/litvak-daniil/agent-device-access/releases/download/v0.10.0/device-access-linux-arm64
       chmod +x d && printf %s K7QM-3XRA-9TPW | sudo ./d join

   `add` ends with `jetson-1 is ready`. On the device, `check` prints one `PASS` line per part:

       sudo device-access check

3. Give a pass per user or agent. Each prints a bundle, a secret like an API key, and the command that revokes it:

       bin/device-access pass claude --devices jetson-1 --days 1
       bin/device-access pass codex --devices jetson-1 --days 1

4. Run a command with the bundle in the environment, or kept in the Keychain with `use -` (paste it, then Ctrl-D):

       DEVICE_ACCESS_BUNDLE=<bundle> bin/device-access exec jetson-1 -- uname -a
       bin/device-access use - && bin/device-access exec jetson-1 -- uname -a

## Adding a device, in detail

1. `add` signs with the owner key already in this computer's store and makes one only when there is none, so every
   device added here joins the same owner. A separate owner needs a store and config dir of its own:
   `DEVICE_ACCESS_KEYCHAIN_SERVICE=<name> XDG_CONFIG_HOME=<dir>`.
2. Linux is the default and needs `curl`, `sha256sum` and `sudo`. `--os macos` prints the line for Terminal (a
   launchd daemon); `--os windows` the line for PowerShell 5.1 or 7 run as Administrator (a Windows service).
3. The one line carries the sha256 of each binary of the OS, read from the `.sha256` file beside it in the release;
   when `add` cannot read them, it prints only the short lines and says why. `--arch <arch>` or `--download-url <URL>`
   names one binary, and `--sha256 <hex>` its sha256, say of your own build.
4. The invite and the code reach `join` on stdin, never in its arguments; `join` with no argument asks on a terminal.
5. An agent on the owner's computer runs `add` in the background, since it waits for the join, and hands the first
   line to a person at the device, or runs it with `ssh -t jetson-1 "$line"` (`-t` lets sudo ask for the password;
   the line then stands in the device shell's arguments while it runs).
6. `sudo device-access check` says whether the service, the node key, the direct port, the board record and the relays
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
5. The owner's computer: the owner key, the open invites, the ledger of passes and the revocations in the store (on
   macOS the login Keychain, service `device-access`; elsewhere files in the config dir's `secrets/`), the enrolled
   devices in the config dir's `known_devices`. With an issuer, the issuer holds the owner key.
6. A user: the bundle in `DEVICE_ACCESS_BUNDLE`, or kept by `use` in the same store. A member: also the session and
   the passes from the issuer, and the sign-in link in the config dir's `sign-in-link`. The config dir is
   `$XDG_CONFIG_HOME/device-access`: `~/.config/device-access`, on Windows `%AppData%\device-access`.

## Commands

`device-access` with no command lists them. Exit codes: 0 done, 1 an error or not done yet, 2 a usage error. `exec`
exits with the device's exit code, or 255 when device-access failed or the device refused or cut the order (the
reason is on stderr).

1. Owner: `init`; `add <device> [--os linux|macos|windows] [--arch A | --download-url URL [--sha256 HEX]] [--kinds
   info,exec] [--relays ..] [--wait 10m]` (by default the binaries of its own release); `enroll <device>`
   (finishes an `add` that stopped waiting); `remove <device>` (off the issuer's list and this machine's
   `known_devices`; the device runs until `uninstall`, and a pass granted before works on it until it expires);
   `pass <user> --devices a,b [--kinds info,exec] [--days 7]` (`--days` 1 to 30); `revoke <jti>` (the jti `pass`
   printed); `devices`.
2. Owner with an issuer: `member add <email> [--devices all|a,b] [--kinds info,exec] [--days 1] [--no-add]`,
   `member list`, `member remove <email>`, `link` (prints the sign-in link), `import` ([`issuer.md`](issuer.md)).
3. User: `use <bundle>|-`; `status`; `info <device>`; `exec <device> [--timeout-s 60] -- <command>`; with several kept
   passes, `--sender <name>` or `DEVICE_ACCESS_SENDER` picks one. With an issuer ([`issuer.md`](issuer.md)): `login
   [<sign-in link>] [--provider google|github]` or `login [<sign-in link>] --password --email <email>`; `logout`;
   `mfa enroll`; `request <device>,..|'*' [--kinds info] [--days 1] [--agent NAME]`. With a pass that grants `exec`:
   `update <device> [--version vX.Y.Z | --download-url URL --sha256 HEX] [--wait 5m]` and
   `rollback <device> [--wait 5m]` ("Updating and rolling back").
4. Device, as root or Administrator: `join [<code>|<invite>|-] [--gateways ..]`; `check`; `run [--env-file PATH]` (what
   the service starts); `uninstall [--purge]`; `upgrade --binary PATH [--wait 2m] [--detach]` and
   `upgrade --rollback [--wait 2m] [--detach]` (what `update` and `rollback` send; exit 0 done, 1 rolled back, 2 the
   rollback failed too); `version`.

A device is online while its board record is younger than 70 minutes (a node writes it at start and every hour);
`status` and `devices` say so, and `info` and `exec` warn on stderr before they send an order to an offline one.

## Updating and rolling back

`update` and `rollback` need a pass that grants `exec` and work through `info` and `exec` alone, which every node
answers.

1. `update jetson-1` takes the release file for the device's OS and arch of `--version` (default: this binary's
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
4. `rollback` runs the installed binary's `upgrade --rollback --detach`: it swaps the running install with `.prev`,
   keeps the running node's state, and checks it the same way. A second `rollback` returns to the newer install.
5. The status is `<state dir>.upgrade/status.json` (`running`, `ok`, `rolled-back`, `rollback-failed`), the log
   `upgrade.log` beside it: `/var/lib/device-access.upgrade/`, `/var/db/device-access.upgrade/` or
   `%ProgramData%\device-access.upgrade\`. `uninstall` keeps them and the snapshot, which holds a copy of the node key;
   `--purge` removes them.
6. A restore loses what the failed node wrote to the state: an order it answered runs again if it is sent again within
   its 10 minutes.
7. A device of the pre-release layout (`/usr/local/bin/device-access-node`) moves to this layout on its first update.

## Examples

**An agent.** One narrow, short pass per agent (claude, codex, claude-cloud), so that each can be revoked alone. The
bundle is a secret like an API key: never put it in a chat, a log or a commit. It goes into a cloud agent's secret
`DEVICE_ACCESS_BUNDLE`, or is exported before starting a local agent (`export DEVICE_ACCESS_BUNDLE=<bundle>`). Then
one sentence is enough: "Install agent-device-access and use the bundle in DEVICE_ACCESS_BUNDLE to run `uname -a` on
jetson-1." The agent follows [`.claude/skills/agent-to-device/SKILL.md`](../.claude/skills/agent-to-device/SKILL.md).

```console
$ bin/device-access pass claude-cloud --devices jetson-1 --kinds info --days 1
$ device-access info jetson-1
{"hostname":"<the machine's own hostname>","os":"linux","arch":"aarch64","kernel":"...","uptime_s":13,...,"node_version":"v0.10.0"}
$ device-access exec jetson-1 -- df -h /
device-access: jetson-1 refused the order: kind not in token
```

**A member** ([`issuer.md`](issuer.md)). The owner adds the person once and gives them the sign-in link:

```console
$ device-access member add anna@example.com
anna  anna@example.com  devices all  kinds info,exec  up to 1 days  adds devices
$ device-access link
https://<ref>.supabase.co#<publishable key>
```

Anna, on her machine:

```console
$ device-access login https://<ref>.supabase.co#<publishable key>
kept the sign-in link in ~/.config/device-access/sign-in-link: the later commands use https://<ref>.supabase.co without any variable
logged in as anna@example.com (aal1); the session is in Keychain service device-access
$ device-access exec jetson-1 -- uname -a
device-access: got a pass of anna by your rule through the issuer: devices jetson-1, kinds info,exec, valid until 2026-12-02 13:10 UTC; it renews itself
Linux <the machine's own hostname> 5.15.148-tegra ... aarch64 GNU/Linux
```

**Taking access away**, in the local mode; a device takes the revocation within 5 minutes:

```console
$ bin/device-access revoke <jti>
revoked <jti>; owner record rev_seq 1 with 1 unexpired revoked passes published; devices take it within 5 min. ...
$ device-access exec jetson-1 -- true
device-access: jetson-1 refused the order: token revoked
```

**Checking what I have**, with an issuer:

```console
$ device-access status
issuer https://<ref>.supabase.co (from the sign-in link in ~/.config/device-access/sign-in-link)
member anna (anna@example.com): devices all; kinds info,exec; passes of up to 1 days; may add devices
user anna (from Keychain service device-access item sender:anna); pass <jti> expires 2026-12-02 13:10 UTC (23h41m0s left); kinds info,exec
renews itself by your rule from 2026-12-02 01:10 UTC (half its life); before each info or exec it is checked with the issuer and replaced when it was revoked or the device was paired again
jetson-1  online (record published 12m0s ago, node v0.10.0)
$ device-access devices
jetson-1  node key <node key>  online (record published 12m0s ago, node v0.10.0)
```

## Configuration, all explicit

1. `DEVICE_ACCESS_BUNDLE`: a user's bundle; when set, it is the user.
2. `DEVICE_ACCESS_STORE`: `keychain` (the macOS login Keychain, service `DEVICE_ACCESS_KEYCHAIN_SERVICE`, default
   `device-access`) or `file` (0600 files in `$XDG_CONFIG_HOME/device-access/secrets/`); unset: the Keychain on macOS,
   files elsewhere.
3. `XDG_CONFIG_HOME` (default `~/.config`, on Windows `%AppData%`): `device-access/` holds `known_devices`,
   `board-timestamps.json` (the newest timestamp verified per key: an older board record is refused), `renewal.lock`
   and `sign-in-link`. `DEVICE_ACCESS_KNOWN_DEVICES` names another `known_devices` file, and `board-timestamps.json`
   then sits next to it.
4. `DEVICE_ACCESS_GATEWAYS`, `DEVICE_ACCESS_RELAYS`: comma-separated URLs; defaults `https://pkarr.pubky.app`,
   `https://relay.pkarr.org` and `wss://relay.primal.net`, `wss://nos.lol`, `wss://relay.damus.io` (`wire/public.go`).
   An invite carries the owner's lists to the device; the device record tells users its relays.
5. On the device: `node.env`, written by `join` (CONTRACT.md, "Install on a device"; its path in "What runs where").
6. The issuer: `DEVICE_ACCESS_ISSUER` (the project URL) with `DEVICE_ACCESS_ISSUER_KEY` (its publishable key), else
   the sign-in link `login` kept, else the local mode. With an issuer, every owner signing goes through it.
   `DEVICE_ACCESS_ISSUER_TOKEN`: an access token to use instead of the session `login` keeps (tests, CI).

## Known limits

1. In the local mode the owner key is online whenever the owner's computer is: anyone who runs code as the owner
   there can sign passes.
2. A revocation reaches an online device within 5 minutes. A BEP44 record may leave the DHT about 2 hours after its
   last put; devices re-announce the owner record hourly, but when every device was offline longer, one that comes
   back may not find the revocation. Keep passes short, and run the same `revoke` again after such an outage.
3. The device's clock comes from the `Date` headers of the gateways and relays (a 443-only firewall drops NTP) and
   moves only when most sources, at least two, agree within 5 s: one lying source cannot move it, most of them can. A
   clock so far behind that TLS certificates are not yet valid reaches no source; a suspend leaves the device behind
   by the time suspended, for up to an hour.
4. Gateways and relays see who talks to whom (Nostr keys, times, sizes), not contents. relay.damus.io bans an IP that
   sends more than about 5 events in 7 s; the other relays carry on.
5. `answers.jsonl` on the device keeps every answer to an order signed under a valid pass and is never pruned.
6. One order runs at a time on a device; a long `exec` (at most 600 s) holds the rest.
7. The one line holds the one-time invite key and stays in the shell's history; it is worth nothing once `add` (or
   `enroll`) has pinned the device.
8. The short code is a secret until the device joined: whoever learns it first can make the device join his owner
   key. `add` watches the record and stops if someone else wrote under it, and `join` and `add`
   print the owner key to compare. Type the code on the device yourself.
9. The record under a code may leave the board 2 hours after its last put: `add` rewrites it hourly while it waits;
   after that, run `add` again.
10. A device is Linux with systemd, macOS or Windows; Linux without systemd (OpenWrt, Alpine with OpenRC) is not.

## Status

Pre-1.0, version 0.10.0 ([`CHANGELOG.md`](../CHANGELOG.md)), wire contract v3, no outside security audit. It ran on:

1. GitHub's Linux, macOS and Windows runners: the Go suite, and the device smoke (install, update, rollback, uninstall).
2. A Lima VM (aarch64 Ubuntu, systemd): F1-F10 with local fakes and on the public infrastructure behind a 443-only
   firewall, the Quick start, U1-U6, the issuer I1-I9 on a local Supabase.
3. A real NVIDIA Jetson (Ubuntu 22.04, aarch64): `update` to v0.10.0, `rollback`, `update`; commands through the issuer.
4. Not run: linux/amd64, armv7, armv6 on a real device; a Mac or Windows PC as a device outside CI; a captive portal
   or proxy.
