# Reference

What the [README](../README.md) leaves out: the quick start the tests run, each step in detail, the commands, examples
with their output, the configuration, where everything lives, the known limits and what the code has run on. How the
code does it: [`ARCHITECTURE.md`](../ARCHITECTURE.md); the wire: [`CONTRACT.md`](../CONTRACT.md) (v3).

## Quick start: one device, two users

The owner's computer, here a Mac, adds `jetson-1`, a Linux device with systemd, `curl` and `sudo`, and gives two users
a pass each. `tests/flow/test_quick_start.py` reads the command lines of this section and runs them on a fresh VM
("Adding a device, in detail" says what it substitutes). The one line in step 2 is a sketch with placeholders (`u`, `s`,
`<invite>`) and is not run: the test types the two short lines `add` printed instead.

1. Put the binary at `bin/device-access`: move the README's Download there, or build it in a clone of this
   repository with Go 1.27:

       go build -o bin/device-access ./cmd/device-access

2. Add the device. `add` makes the owner key in the Mac's login Keychain when there is none, prints the lines for the
   device and waits until it has joined:

       bin/device-access add jetson-1

   On jetson-1, as a user with `sudo`, paste the one line `add` printed first: it picks the release binary for the
   device's arch, checks its sha256 (`add` read each from the release) before anything runs and installs the node as
   a systemd service:

       case $(uname -m) in aarch64) u='<arm64 binary url>' s=<its sha256>;; x86_64) u=...;; esac && f=$(mktemp) && curl -fsSLo "$f" "$u" && echo "$s  $f" | sha256sum -c - && chmod +x "$f" && printf '%s\n' '<invite>' | sudo "$f" join - && rm -f "$f"

   Or type the two short lines `add` printed after it, with its code in place of `K7QM-3XRA-9TPW` (they download the
   arm64 binary, `add --arch amd64` (or `armv7`, `armv6`) prints them for another, and they check nothing):

       curl -fLo d https://github.com/litvak-daniil/agent-device-access/releases/download/v0.9.0/device-access-linux-arm64
       chmod +x d && printf %s K7QM-3XRA-9TPW | sudo ./d join

   A Mac or a Windows PC is added the same way: `add mac-1 --os macos` prints the line for Terminal (it checks with
   `shasum` and installs a launchd daemon), `add pc-1 --os windows` the line for PowerShell run as Administrator (it
   checks with .NET's SHA-256 and installs a Windows service).

   `add` ends with `jetson-1 is ready: node key <node key>, node v0.9.0, relays ...`. On the device, this prints one
   `PASS` line each for the service, the node key, the direct port, the board record and the relays (on Windows, as
   Administrator: `& "$env:ProgramFiles\device-access\device-access.exe" check`):

       sudo device-access check

3. Give a pass, one per user or agent. Each prints a bundle, a secret like an API key, and the command that revokes
   it. Here for one day (without `--kinds` and `--days`, a pass grants `info,exec` for 7 days):

       bin/device-access pass claude --devices jetson-1 --days 1
       bin/device-access pass codex --devices jetson-1 --days 1

4. Run a command, with the bundle in the environment, or kept in the Mac's Keychain with `use -`, which reads the
   bundle you paste (then Ctrl-D), so it stands in no process list and no shell history. Each prints the device's
   `uname -a` line and exits with the command's exit code:

       DEVICE_ACCESS_BUNDLE=<bundle> bin/device-access exec jetson-1 -- uname -a
       bin/device-access use - && bin/device-access exec jetson-1 -- uname -a

To hand jetson-1 to an agent: the README's [Agent](../README.md#agent).

## Adding a device, in detail

Three roles: the **owner** issues keys on his computer; **users** (each Claude, Codex or person has its own key and
pass, and many users can share one device) run orders; the **device** runs the node.

1. Owner, per device, on his computer: `bin/device-access add jetson-1` prints one line for the device, then waits
   until the device has joined and says it is ready. A Mac is `--os macos`, a Windows PC `--os windows` (Linux is the
   default). The line picks the release binary for the device's arch itself (`uname -m`, or
   `%PROCESSOR_ARCHITECTURE%` on Windows) and carries the sha256 of each of the OS's binaries, which `add` reads from
   the `.sha256` files beside them in the release ([`release.md`](release.md)); a release that lacks one gives no
   line. `--arch <arch>` or `--download-url <URL>` names one binary instead, and `--sha256 <hex>` puts its sha256
   there, say of a binary you built yourself.

   `add` signs with the owner key already in this computer's store (on macOS by default the Keychain service
   `device-access`) and makes one only when there is none: on a computer that already holds an owner key, the new
   device joins that owner. For
   a separate owner, run its commands with a store and config dir of their own, such as
   `DEVICE_ACCESS_KEYCHAIN_SERVICE=<another name> XDG_CONFIG_HOME=<new dir>` ("Configuration, all explicit").
2. Device: paste that one line on jetson-1 as a user with `sudo` (it needs `curl`, `sha256sum` and `sudo`; a Mac has
   `curl`, `shasum` and `sudo`); on Windows in PowerShell run as Administrator (Windows PowerShell 5.1 or PowerShell 7;
   it checks with .NET's SHA-256, not `Get-FileHash`, which Windows PowerShell 5.1 cannot load when started from
   PowerShell 7). It downloads the release binary, checks its sha256 before anything runs, and installs it as a service,
   the invite going in on stdin, never in the process list. To type by hand instead, `add` also prints two short lines,
   with the code it drew in place of `K7QM-3XRA-9TPW`; they download the binary of one arch (the first of the release
   for the OS: arm64, or amd64 on Windows; `--arch` another) and do not check it. The code goes to `join` on stdin (`printf` in the shell, a pipe in
   PowerShell), not in its arguments, where every local user can read it; `join` with no argument asks for it when
   stdin is a terminal. When `add` could not read every sha256, it prints only these and says why.

   Then `check`, as root or Administrator, says whether it works (the service, the node key, the direct port, the
   board record, the relays), and the service manager shows the service (next section).

   An agent on the owner's computer runs step 1 the same way (in the background, since `add` waits for the join) and
   hands the first line `add` printed on stdout to a person at the device, or, where it has ssh to the device, runs it
   there with `ssh -t jetson-1 "$line"` (the line in `$line`; `-t` lets sudo ask for the password; over ssh the
   line, invite included, stands in the arguments of the device's shell while it runs, readable by its local users).
3. Owner, per user: `pass` prints the user's bundle, a secret like an API key. One pass per agent.
4. User or agent: one command, with the bundle in its environment (an agent's secret), or kept with `use` (in the
   Keychain on macOS). `use -` reads the bundle from stdin instead, so that it stands in no process's arguments and no
   shell history.

`tests/flow/test_quick_start.py` runs the lines of "Quick start" above, read from this file, on a fresh VM, as written
but for: the one line, a sketch it does not run; the build line rather than a download; the device's download from a file server of its own, serving the
binary built from this tree; the board and the channel of local fakes.

## What runs where

1. Device: `device-access run` as a service of the OS, as root (SYSTEM on Windows), started at boot with nobody
   logged in and started again after any exit. It writes its device record to the board (two public Pkarr gateways)
   and keeps a subscription on three public Nostr relays; it calls out on TCP 443 and DNS only. Its direct port listens on
   `127.0.0.1:7701` only. Items 2-4 say what `join` puts where on each OS, how to look at it, and how to remove it
   (`uninstall`; `--purge` also removes the state with the node key). Each log grows by a few lines an hour and an
   order; nothing rotates the files on macOS and Windows.
2. Linux with systemd (arm64, amd64, armv7, armv6): the unit `device-access-node.service` (restarted a second after
   an exit), `/usr/local/bin/device-access`, `/etc/device-access/node.env` (0600), the state in
   `/var/lib/device-access`. `systemctl status device-access-node`, `journalctl -u device-access-node`;
   `sudo device-access uninstall`.
3. macOS (arm64, amd64): the launchd daemon `device-access-node`, `/Library/LaunchDaemons/device-access-node.plist`
   (`KeepAlive`: launchd starts it again, at least 10 s after the last start), which runs
   `/usr/local/bin/device-access run --env-file /etc/device-access/node.env`; the state in `/var/db/device-access`,
   the log in `/var/log/device-access.log`. `sudo launchctl print system/device-access-node`,
   `tail -f /var/log/device-access.log`; `sudo device-access uninstall` (`--purge` also removes the log). A root
   daemon has no Full Disk Access unless given it in System Settings, so `exec` cannot read what macOS keeps from
   such processes.
4. Windows (amd64, arm64): the service `device-access-node` (LocalSystem, automatic start; the service manager starts
   it again a second after it ends without having been stopped), running
   `"%ProgramFiles%\device-access\device-access.exe" run --env-file %ProgramData%\device-access\node.env`; node.env,
   the log `node.log` and the state in `%ProgramData%\device-access`, which only SYSTEM and the Administrators may
   open. `Get-Service device-access-node`, `Get-Content -Wait $env:ProgramData\device-access\node.log`; in
   PowerShell as Administrator, `& "$env:ProgramFiles\device-access\device-access.exe" uninstall` (run from there,
   it moves itself to `%TEMP%`, and Windows deletes it at the next restart).
5. The owner's computer: the owner key, the open invites, the ledger of passes and the revocations in its store (on
   macOS the login Keychain, service `device-access`; elsewhere files in the config dir's `secrets/`, as in 6), the
   enrolled devices in the config dir's `known_devices`. With an issuer the issuer holds the owner key instead.
6. A user: its bundle in `DEVICE_ACCESS_BUNDLE`, or kept by `device-access use` (the Keychain on macOS, a 0600 file
   in the config dir's `secrets/` elsewhere; on Windows 0600 is no access list, and the file is as private as
   `%AppData%\device-access`). A member of a group: the session `login` kept and the passes by rule in the same store,
   the sign-in link in the config dir's `sign-in-link`. The config dir is `$XDG_CONFIG_HOME/device-access`, by default
   `~/.config/device-access`, on Windows `%AppData%\device-access` ("Configuration, all explicit" 3).

Nothing in the middle is trusted: the device checks the owner's signature on the pass and the user's on the order,
the user checks the device's signature on the answer, the board records are signed, the channel's contents are
encrypted to their recipient (CONTRACT.md, "Parties and keys").

## Commands

`device-access` with no command prints them all. Exit codes: 0 done, 1 an error or not done yet (`add` whose device
has not joined), 2 a usage error; `exec` exits with the device's exit code, or 255.

1. Owner: `init`; `add <device> [--os linux|macos|windows] [--arch A | --download-url URL [--sha256 HEX]] [--kinds
   info,exec] [--relays ..] [--wait 10m]` (makes the owner key when there is none, local mode; the downloads are
   `https://github.com/litvak-daniil/agent-device-access/releases/download/v0.9.0/device-access-<os>-<arch>`, with
   `.exe` on Windows and `darwin` for macOS, one per arch of the OS; without `--sha256` it reads each sha256 from
   `<URL>.sha256`, over https only; with an issuer a member who may add devices runs it too); `enroll <device>` (finish
   an `add` that stopped waiting); `remove <device>` (off the issuer's list and this machine's `known_devices`; the
   device keeps running until `sudo device-access uninstall` on it, and a pass granted before keeps working on it until
   it expires; added again, the device has a new node key, so a bundle made before names the old one and no longer
   reaches it: give new bundles, while a member's CLI gets a new pass by itself); `pass <user> --devices a,b [--kinds info,exec] [--days 7]` (`--days` 1 to 30); `revoke <jti>` (the
   jti is printed by `pass`; a pass that expired over a day ago is no longer listed, so its revoke is refused);
   `devices` (the enrolled ones, or with an issuer the ones your rule covers as the issuer holds them, every one for
   the owner).
2. Owner with an issuer: `member add <email> [--devices all|a,b] [--kinds info,exec] [--days 7] [--no-add]`
   (`--days` 1 to 30; a narrower rule for a member revokes their live passes wider than it), `member list`,
   `member remove <email>` (deletes the rule and the devices the member added, then revokes their live passes; names
   your own passes for the member's name with their revoke command), `link` (prints the sign-in link), `import`.
   There is no `approve`: a pass comes only from a member's rule, or from your `pass`.
3. User: `use <bundle>|-` (`-` reads the pasted bundle from stdin: no process list, no shell history); `status`;
   `info <device>`; `exec <device> [--timeout-s 60] -- <command>`; with several kept passes, `--sender <name>` or
   `DEVICE_ACCESS_SENDER` picks one. With an issuer: `login [<sign-in link>] [--provider google|github]` or
   `login [<sign-in link>] --password --email <email>` (the password as one line of stdin); `logout` (revokes the passes
   this machine got from the issuer, which frees their places under the cap of 8 live passes per user, then deletes
   them and the session here; at Supabase Auth the session stays valid until its tokens expire; a pass the issuer did
   not revoke is named with its expiry and logout exits 1); `mfa enroll`; `request <device>,..|'*'
   [--kinds info] [--days 1] [--agent NAME]` (a pass by your rule now, for an agent name of its own or narrower than
   the rule; defaults `--kinds info --days 1`, at most 30; the same agent name again replaces the kept pass of that
   name; outside your rule it exits 1 with the `member add` that would widen it). How a group uses them:
   [`issuer.md`](issuer.md). With a pass that grants `exec`:
   `update <device> [--version vX.Y.Z | --download-url URL --sha256 HEX] [--wait 5m]` (by default this binary's
   release, `v0.9.0`) and `rollback <device> [--wait 5m]` ("Updating and rolling back").
4. Device, as root or Administrator: `join [<code>|<invite>|-] [--gateways ..]` (no argument: the code or the invite is read from stdin, asked for on a
   terminal; a code's record is read through the
   gateways compiled into the binary, or `--gateways`; `add` prints the flag when the owner's gateways are others),
   `check`, `run [--env-file PATH]` (what the service starts; launchd and the Windows service give node.env with
   `--env-file`, systemd sets it itself), `uninstall [--purge]` (`--purge` also removes the snapshot and the
   upgrade's status and log), `upgrade --binary PATH [--wait 2m] [--detach]` and
   `upgrade --rollback [--wait 2m] [--detach]` (what `update` and `rollback` send; exit 0 done, 1 rolled back, 2
   the rollback failed too), `version`.

`exec` prints the output and exits with the device's exit code; 255 means device-access itself failed, or the device
refused or cut the order (the reason is on stderr). A device whose record is older than 70 minutes is said on stderr
before the order goes. `status` says, with an issuer, which one and where it came from and your membership; then who
you are, when your pass expires, when a pass from the issuer renews itself, its devices and kinds, and whether each
device is online (its record on the board is younger than 70 minutes; a node writes it at start and every hour).

## Updating and rolling back

`update` and `rollback` work through `info` and `exec` alone, which every node answers, the node of 16b7710 too
(`cli/update.go`); the device does the rest as root, outside the node's service (`node/upgrade.go`).

1. `update jetson-1`: `info` gives the OS (Go's name) and the arch (`uname -m`, `%PROCESSOR_ARCHITECTURE%` or Go's
   name: `aarch64` and `arm64` are one arch); `update` picks the release's file `device-access-<os>-<arch>[.exe]` of
   `--version` (default: this binary's release) and reads its sha256 from `<file>.sha256`, or takes `--download-url`
   with `--sha256`. One `exec` order downloads it to a new temp file (`mktemp`, PowerShell on Windows), checks the
   sha256 before anything runs it, and runs its `upgrade --binary <the file> --detach`. Then `update` reads the
   device's `status.json` through `exec` every 10 s until it says how the upgrade ended, and on `ok` waits until `info`
   says the new version: exit 0. `rolled-back`, `rollback-failed` or `--wait` (5 min) running out: exit 1, after the
   last 40 lines of the device's upgrade log, read with `cat` (`type` on Windows), which works whichever node runs.
   The download stays in the temp directory.
2. `upgrade --binary PATH --detach` changes nothing until it has checked: root (Administrator), that the binary runs
   (`<binary> version`, the new version), an installed node (the service, a binary of this layout or of 16b7710's,
   node.env, the node key), free space for a snapshot of the install, the binary and 32 MiB more, and that no
   upgrade runs (a lock in `<state dir>.upgrade`). Then it copies itself to `<state dir>.upgrade/supervisor`, starts
   that copy outside the node's service, writes the status `running` and returns, printing where the status and the
   log are. Outside the service: on Linux a transient systemd unit `device-access-upgrade` (`systemd-run`, whose
   fixed name refuses a second one while it runs; stopping the node's unit ends every process in it); on macOS a new
   session (`setsid`: launchd kills the process group of a job it stops, and only that); on Windows a detached
   process (the service manager ends only the service's own process, and the job object of `exec` ends its processes
   only at a timeout). Without `--detach` it runs in the foreground, from a root shell, not through `exec`; on Linux it refuses to run inside the node's own unit (`/proc/self/cgroup`), since systemd would end it with the unit.
3. The supervisor waits until the node has written its answer to the order that started it (`running.json` gone,
   CONTRACT.md "State on disk" 4; up to a minute) and 3 s more for the answer to go out; reads the node's record on
   the board (no record: nothing changes, `rolled-back`); stops the service; snapshots into `<state dir>.prev` (made
   as the state directory is: 0700, or SYSTEM and the Administrators only) every path the install owns, with a
   manifest of each path, its mode, and whether it existed (written last, so a cut snapshot is none): Linux
   `/usr/local/bin/device-access`, `/usr/local/bin/device-access-node`, the unit file, `/etc/device-access`,
   `/var/lib/device-access`; macOS `/usr/local/bin/device-access`, the plist, `/etc/device-access`,
   `/var/db/device-access` (not the log, which goes on); Windows the `.exe` and `%ProgramData%\device-access` (the
   service's definition lives in the service manager, the same for every version). It then installs the binary
   and the service's definition of this layout, keeps node.env and the state (the node key and the owner: no new
   join), and starts the service.
4. Healthy, within `--wait` (2 min): the service runs, the direct port answers with the node's name and key, a relay
   holds its subscription, and the board serves a device record newer than the one before the restart, published by
   the new version; then 10 s more of the service running and the port answering. Healthy: `ok`, and the binary of
   16b7710 goes. Not: the end of the node's log goes into the upgrade log, the snapshot is put back (a path
   that did not exist is removed; the state directory stays the running node's, as in `rollback`, so that the answers
   the node tried gave are not lost), the service starts again and must be healthy the same way with the version
   before: `rolled-back` (exit 1); else `rollback-failed` (exit 2), everything in the log.
5. `rollback` runs the installed binary's `upgrade --rollback --detach` (after a rollback to the layout of 16b7710,
   whose binary has no `upgrade`, the copy `<state dir>.upgrade/supervisor`, which no restore touches): it snapshots
   the running install into `<state dir>.swap`, puts `.prev` back but for the state directory, which stays the
   running node's, and checks it as above; healthy, the swap becomes `.prev`, so a second `rollback` returns to the
   newer install; not, the running install comes back from the swap (`rolled-back`). The state stays because the
   snapshot's is as old as the last upgrade: its answers lack every order answered since, which would run again
   when sent again within their 10 minutes (CONTRACT.md "State on disk" 2), and the revocations taken since would
   wait for the next fetch of the owner record. Every version so far keeps the same state.
6. `<state dir>.upgrade/status.json`: `{"status","action","from","to","started","finished","detail"}`, `status`
   one of `running`, `ok`, `rolled-back`, `rollback-failed`; `upgrade.log` beside it, appended to by every run. Both
   lie outside the state directory, which a restore replaces: `/var/lib/device-access.upgrade/` on Linux,
   `/var/db/device-access.upgrade/` on macOS, `%ProgramData%\device-access.upgrade\` on Windows. `uninstall` keeps
   them, `.prev` (it holds a copy of the node key) and `.swap`; `--purge` removes them.
7. From 16b7710 (`/usr/local/bin/device-access-node`, the same unit name, node.env and state, no `published.txt`):
   the upgrade writes `/usr/local/bin/device-access` and the unit that runs it, and removes the old binary once the
   new node is healthy; a restore puts the old binary and unit back and removes the new binary.
8. What a restore after a failed upgrade (or a failed rollback) loses: what the failed node wrote to the state in
   its minutes (an order it answered runs again if it is sent again within its 10 minutes), since a node that is not
   healthy may have written a state the one before cannot read; an order of someone else that still runs after the
   minute of item 3 is answered `interrupted`.

## Cloud mode and agents

A cloud agent, or any machine without a Keychain, gets its own narrow, short pass:
`device-access pass claude-cloud --devices jetson-1 --kinds info --days 1`, and the printed bundle goes into the
agent's secret `DEVICE_ACCESS_BUNDLE`. **The bundle is a secret like an API key**: whoever holds it can run the
granted kinds on the named devices until it expires; never paste it into a chat, a log or a commit; revoke it with
`device-access revoke <jti>` when the work is done. One pass per agent (claude, codex, claude-cloud), so that one
can be revoked alone.

## Examples

**An agent works on a device.** One narrow pass per agent, so that each can be revoked alone; the bundle goes into the
agent's environment as `DEVICE_ACCESS_BUNDLE` (a cloud agent's secret, or `export` before starting Claude Code):

```console
$ bin/device-access pass claude-cloud --devices jetson-1 --kinds info --days 1
$ device-access info jetson-1
{"hostname":"<the machine's own hostname>","os":"linux","arch":"aarch64","kernel":"...","uptime_s":13,...,"node_version":"v0.9.0"}
$ device-access exec jetson-1 -- df -h /
device-access: jetson-1 refused the order: kind not in token
```

`exec` exits with the device's exit code, or 255 when device-access failed or the device refused (here the pass grants
`info` only); the reason is on stderr.

**A member works on a device.** With an issuer (a Supabase project that holds the owner key,
[`supabase/README.md`](../supabase/README.md)), the member's key is made on their machine and no secret changes hands.
The owner adds the person once and gives them the sign-in link:

```console
$ device-access member add anna@example.com
anna  anna@example.com  devices all  kinds info,exec  up to 7 days  adds devices
$ device-access link
https://<ref>.supabase.co#<publishable key>
```

Anna, on her machine (stderr lines start with `device-access:` or say what happened):

```console
$ device-access login https://<ref>.supabase.co#<publishable key>
kept the sign-in link in ~/.config/device-access/sign-in-link: the later commands use https://<ref>.supabase.co without any variable
logged in as anna@example.com (aal1); the session is in Keychain service device-access
$ device-access exec jetson-1 -- uname -a
device-access: got a pass of anna by your rule through the issuer: devices jetson-1, kinds info,exec, valid until 2026-12-02 13:10 UTC; it renews itself
Linux <the machine's own hostname> 5.15.148-tegra ... aarch64 GNU/Linux
```

The pass renews itself at half its life, by the rule as it is then; before every order it is checked with the issuer,
and a pass that was revoked, does not name the device (one added later) or names an old node key of it is replaced
first by a pass by the same rule. Outside the rule nothing waits: ask the owner to widen it with the `member add` the
refusal names ([`issuer.md`](issuer.md)).

**Taking access away.** `pass` printed the jti; `status` shows it too. A device takes the revocation within 5 minutes.
In the local mode (no issuer: the owner key on the owner's computer):

```console
$ bin/device-access revoke <jti>
revoked <jti>; owner record rev_seq 1 with 1 unexpired revoked passes published; devices take it within 5 min. ...
$ device-access exec jetson-1 -- true
device-access: jetson-1 refused the order: token revoked
```

With an issuer, `revoke <jti>` prints one line per gateway (`https://relay.pkarr.org  204`) and then
`revoked <jti>; the issuer published owner record rev_seq <n>; ...`; `member remove anna@example.com` deletes her rule
and revokes every live pass of hers in one record.

**Checking what I have.** A device is online while its board record is younger than 70 minutes. With an issuer,
`status` starts with the issuer and the membership, and `devices` lists the issuer's devices your rule covers:

```console
$ device-access status
issuer https://<ref>.supabase.co (from the sign-in link in ~/.config/device-access/sign-in-link)
member anna (anna@example.com): devices all; kinds info,exec; passes of up to 7 days; may add devices
user anna (from Keychain service device-access item sender:anna); pass <jti> expires 2026-12-02 13:10 UTC (23h41m0s left); kinds info,exec
renews itself by your rule from 2026-12-02 01:10 UTC (half its life); before each info or exec it is checked with the issuer and replaced when it was revoked or the device was paired again
jetson-1  online (record published 12m0s ago, node v0.9.0)
$ device-access devices
jetson-1  node key <node key>  online (record published 12m0s ago, node v0.9.0)
```

Without an issuer (the local mode, a bundle), `status` has only the user and device lines, and `devices` lists the
devices enrolled from this computer.

## Configuration, all explicit

1. `DEVICE_ACCESS_BUNDLE`: a user's bundle; when set, it is the user (`--sender` must name the same user or none).
2. `DEVICE_ACCESS_STORE`: `keychain` (the macOS login Keychain, service `DEVICE_ACCESS_KEYCHAIN_SERVICE`, default
   `device-access`) or `file` (0600 files in `$XDG_CONFIG_HOME/device-access/secrets/`); unset: the Keychain on macOS,
   files elsewhere. Values reach `security` on stdin, never in a process argument.
3. `XDG_CONFIG_HOME` (default `~/.config`, on Windows `%AppData%`): `device-access/known_devices` (the owner's enrolled
   devices), `device-access/board-timestamps.json` (the highest timestamp verified per key: an older board record is
   never taken) and `device-access/renewal.lock` (held while a command renews a pass, [`issuer.md`](issuer.md)).
   `DEVICE_ACCESS_KNOWN_DEVICES` names another `known_devices` file (as in 16b7710); `board-timestamps.json` then sits
   next to it.
4. `DEVICE_ACCESS_GATEWAYS`, `DEVICE_ACCESS_RELAYS`: comma-separated URLs; defaults `https://pkarr.pubky.app`,
   `https://relay.pkarr.org` and `wss://relay.primal.net`, `wss://nos.lol`, `wss://relay.damus.io` (`wire/public.go`).
   An invite carries the owner's lists to the device; the device record tells users its relays.
5. On the device: `node.env`, written by `join` (CONTRACT.md, "Install on a device"): `/etc/device-access/node.env`
   on Linux and macOS, `%ProgramData%\device-access\node.env` on Windows.
6. The issuer: `DEVICE_ACCESS_ISSUER`, the project's URL, with `DEVICE_ACCESS_ISSUER_KEY` (its publishable key,
   required with it); when unset, the sign-in link `login <sign-in link>` kept in `$XDG_CONFIG_HOME/device-access/sign-in-link`
   (`<project URL>#<publishable key>`); with neither, everything stays local. With an issuer, every owner signing goes
   through it and the local owner key is never read. The variables win over the link; `status` says which is in use.
   To forget the group, delete the `sign-in-link` file (`logout` keeps it). `DEVICE_ACCESS_ISSUER_TOKEN`: an access token to
   use instead of the session `login` keeps (tests, CI).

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
4. Gateways and relays see who talks to whom (Nostr keys, times, sizes), not what: contents are encrypted.
   relay.damus.io bans an IP that sends more than about 5 events in 7 s; the other relays carry on.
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
10. A device is Linux with systemd, macOS or Windows; Linux without systemd (OpenWrt, Alpine with OpenRC) is not.

## Compatibility with 16b7710

A device installed from commit 16b7710 (v3 with the Python CLI) keeps working with this binary without a reinstall: the
board records, the invite, the pass, the order and answer, the Nostr kinds and tags, the envelope, the key derivation
and the device's state directory are unchanged (the contract suite passes against that node,
`DEVICE_ACCESS_TEST_NODE=<its binary> go test ./contract`, built with `-X main.nodeVersion=test`, but for what the third
review fixed in this node: S4 and S12, which that node journals (CONTRACT.md E23), and
`TestOneRelayThatNeverAnswersOKSlowsNothing` (E25); run of 2026-11-28). The owner's Keychain items of that CLI
(`owner-key`, `sender:<name>`, `passes`, `revocations`, `invite:<device>`) are read as they are (`cli/store_test.go`).
What changed: the binary on the device is `/usr/local/bin/device-access` (a join or an uninstall of this binary removes
the old `/usr/local/bin/device-access-node`); a cloud sender uses one `DEVICE_ACCESS_BUNDLE` instead of
`DEVICE_ACCESS_SENDER_SEED` and `DEVICE_ACCESS_PASS`; `grant` is now `pass`, and `invite` is part of `add`.

## Layout

1. `cmd/device-access`: the binary. `cli/`: the owner's and the users' commands, the secret store. `node/`: the device
   (join, check, run, uninstall; per OS `paths_<os>.go` and `service_<os>.go`). `channel/`: the user's side of the
   channel.
2. `wire/` (signed blobs, the pass, orders, answers, invites, the public lists), `records/` (the board records),
   `shortcode/` (the short code), `pkarr/`, `nostr/` (the channel's events and relays), `envelope/`, `keys/`,
   `clock/`: the protocol, shared by both sides.
3. `contract/`, `internal/fakes/`: the contract suite and its fakes. `tests/flow/`: the VM tests (Python).
   `tests/smoke/`: the device on GitHub's runners of each OS (`.github/workflows/device-smoke.yml`).
4. `docs/design/supabase-issuer.md`: the issuer's design. The VM tests write their transcripts to
   `tests/flow/transcripts/<UTC date of the run>/`, which git ignores; those, the probe programs and the research notes
   are not published: they carry local paths and network addresses.

## Status

Pre-1.0: version 0.9.0, released on 2026-12-01 as the GitHub release `v0.9.0` ([`release.md`](release.md),
[`CHANGELOG.md`](../CHANGELOG.md)); the wire contract is v3 ([`CONTRACT.md`](../CONTRACT.md)). There has been no
outside security audit ([`SECURITY.md`](../SECURITY.md), "Not covered"). What it has run on (the transcripts are not
published, "Layout" 4):

1. macOS: the Go suite with `-race` ([`CONTRIBUTING.md`](../CONTRIBUTING.md), "Tests", the first line). Linux: the
   same suite in the `golang:1.27` container on 2026-11-20, at a commit before the short code.
2. A Lima VM, aarch64 Ubuntu 26.04 with systemd, as the device, on 2026-11-20: the flow F1-F10 with local fakes, and
   against the public gateways and relays under a TCP 443-only firewall, three counted runs each; this file's Quick
   start with two users (CONTRIBUTING.md, "Tests", `-m flow`, `-m live` and `-m quickstart`).
3. The issuer: `tests/flow/test_issuer.py` (I1-I7) on the same VM against a Supabase test project, two runs on
   2026-11-28, both passing.
4. On 2026-12-01, on this tree: the Go suite with `-race` on macOS; on the Lima VM (aarch64 Ubuntu with systemd) as
   the device, the flow F1-F10 with local fakes and this file's Quick start (`-m flow`, `-m quickstart`), and the
   flow against the public gateways and relays under a TCP 443-only firewall, one run, all criteria passing
   (`-m live`).
5. A real NVIDIA Jetson (Ubuntu 22.04, aarch64, systemd 249) ran the node of commit 16b7710 (the first v3, with the
   Python CLI) from 2026-11-20. On 2026-12-01 the owner's Mac, as a member with a pass by rule, updated it to
   v0.8.0 with `device-access update` (46 s; `check` five PASS), rolled it back to 16b7710 (the binary, unit,
   node.env and node key byte for byte as before) and updated it again. The same evening the v0.9.0 CLI, through
   the issuer of v0.9.0, updated it from v0.8.0 to v0.9.0 (32 s), rolled it back to v0.8.0 (28 s; binary, unit,
   node.env and node key byte for byte as before) and updated it again (29 s; `check` PASS); it runs v0.9.0 with
   the same node key.
6. On 2026-12-01, release v0.4.0, this file's Quick start from the release binaries on the Lima VM: the one line
   `add` printed downloaded the v0.4.0 node and checked its sha256; `add` said ready after 87 s; a revoked pass was
   refused within 4 min; in the local mode and through an issuer project (add as the owner, a pass by rule with its
   renewal, a pass by approval, a revoke through the issuer refused after 2 min).
7. On 2026-12-01, release v0.5.0, the member flow through a Supabase issuer project as the owner signed in with Google:
   the README's install lines, the Lima VM added by the one line, `check`, `exec` with a pass by rule, `info`, an
   exit code passed through, a member outside the rule refused, `add` refused to a member without the right,
   `remove`, `uninstall`. The issuer test I1-I9 (`-m issuer`) on a local `supabase start`, four runs, all passing
   (CONTRIBUTING.md, "The issuer test on a local Supabase").
8. On 2026-12-01, the macOS arm64 binary of release v0.6.0 as a user ran a command on the real Jetson (node 16b7710)
   with a pass by rule from the issuer.
9. On 2026-12-01, at commit 8da1806, `.github/workflows/device-smoke.yml` on GitHub's runners (ubuntu-24.04,
   macos-latest, windows-latest): the one line `add --os` printed, run as root or Administrator, installed the node
   as a systemd unit, a launchd daemon and a Windows service; `check`, `exec`, `info` through it, and
   `uninstall --purge` left nothing behind, on all three.
10. On 2026-12-01, at commit 86b27ed, `update` and `rollback`: on GitHub's runners (ubuntu-24.04, macos-latest,
    windows-latest) an update to another build, a rollback, and on Linux and macOS an update to a broken candidate
    that rolled back by itself, each followed by `exec` (`device-smoke.yml` S6-S8); on the Lima VM
    (`tests/flow/test_update.py`, U1-U6) from the layout of 16b7710 and from v0.7.0: update, rollback with the
    binary, unit and env byte for byte as before, update again, a broken candidate rolled back by itself,
    uninstall leaving nothing.
11. Not run: linux/amd64 on a real device (only the runner above), armv7 and armv6 on a device, a device behind a
    captive portal or a proxy, a Mac or a Windows PC as a device outside GitHub's runners.
