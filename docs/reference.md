# Reference

Every command and flag as `device-access` accepts them, the exit codes, the environment and the files on disk.
`device-access` with no arguments prints the same list in short. How an order travels:
[how-it-works.md](how-it-works.md); the hub: [hub.md](hub.md); the bytes:
[CONTRACT.md](https://github.com/litvak-daniil/agent-device-access/blob/main/CONTRACT.md).

Flags go after the command's object and before `--`: `exec raspberry --timeout-s 300 -- make test`, not
`exec --timeout-s 300 raspberry -- make test`. A device or member name is 1–64 of `A-Z a-z 0-9 _ -`. The kinds of
command are `echo`, `sleep`, `info` and `exec`.

## Everyone

### `login [<hub link>] [--provider google|github]`

Logs in to the hub and keeps the session in the store ([Files](#the-clis-store)). The hub link
`https://<ref>.supabase.co#<publishable key>` comes from the owner (`device-access link` prints it); `login` keeps it,
so later commands need no link. Without a link, `login` uses `DEVICE_ACCESS_HUB`, else the link it kept.

1. The browser opens the provider's login (Google by default; GitHub only when the owner turned it on in the hub). The
   CLI waits 5 minutes for the redirect to `http://127.0.0.1:53682/callback`, a port fixed in the hub's redirect URLs.
2. The CLI also prints the URL. On Linux it opens a browser only with `DISPLAY` or `WAYLAND_DISPLAY` set. Over ssh,
   forward the port first (`ssh -L 53682:127.0.0.1:53682 <machine>`) and open the URL on your own machine.
3. With a verified TOTP factor, `login` then asks for the code and keeps a session that used it (`aal2`).

### `login --password [--email E] [<hub link>]`

The same with an email and a password. It reads, one line each from stdin: the email (unless `--email`), the password,
and the TOTP code when you have a factor. A terminal shows the password as you type it: pipe it in from a password
manager. `--email` goes only with `--password`, and `--provider` never does.

### `mfa enroll`

Adds a TOTP factor. It prints two lines on stdout, the factor's `otpauth://` URI and its secret (a secret like a
password), and asks for the code your authenticator app shows. From then on `login` asks for a code, and the hub takes
every call and shows your orders and answers only to a session that used the factor
([hub.md](hub.md#the-second-factor)).

### `logout`

Ends the session on the hub and deletes it from the store. The hub link stays.

### `status`

Prints the hub, who you are (the owner and the session's `aal`, a member's name and kinds, or "not a member of this
hub"), and one line per device you may use:

    raspberry  last order taken 2026-12-03 12:00:05 UTC (3 min ago)  node v0.13.2  kinds info,exec  node key <b64>

`last order taken` is the device's last take of orders, which happens when an order arrives or its connection to the
hub opens again, not on a timer: a healthy device with nothing to do can show an old time, and one that never took an
order shows `no order taken yet`. `info <device>` tells for sure.

### `devices`

Only the device lines of `status`: the owner sees every device, a member the devices of the rule.

### `info <device> [--agent NAME]`

Prints the device's facts as one line of JSON: `hostname`, `os`, `arch`, `kernel`, `uptime_s`, `load1`,
`mem_total_mb`, `mem_available_mb`, `root_free_mb`, `node_version`; a fact the device cannot read is `null`.
A refusal exits 1.

### `exec <device> [--timeout-s 60] [--agent NAME] -- <command>`

Runs the command on the device and prints its output.

1. The words after `--` are joined with spaces, as `ssh` does. The device runs `/bin/sh -c '<command>'` in `/` (on
   Windows `cmd.exe /S /C "<command>"` in the system drive's root), with no stdin. **The node runs as root (SYSTEM on
   Windows): `exec` is root on the device.**
2. `--timeout-s` is 1 to 600 (default 60). At the timeout the device kills the command and everything it started;
   the answer is `interrupted`, reason `timed out`, with the output so far. When the node stops (a service stop,
   SIGTERM or Ctrl-C), it kills the command the same way, reason `node stopped while running`.
3. stdout and stderr come back combined, on stdout. Output over 30720 bytes keeps its last 30720 under a first line
   `[device-access: output cut to its last 30720 of <N> bytes]`.
4. The exit code is the command's. A refusal or an interruption exits 255 with
   `device-access: <device> refused the order: <reason>` (or `interrupted`) on stderr; so does every other failure of
   `device-access` itself, so that a script tells it from the command's own exit code.
5. `--agent NAME` (here and on `info`) labels the order: it is signed for `<your name>/<NAME>`, which the device's
   journal records. It uses your rule; an agent name gets no rule of its own.

While the order waits, the CLI rings the device and says so on stderr; an order nobody takes ends `expired` and one
taken but not answered ends `taken, no answer`, both exit 255 (`info` 1). The deadlines:
[how it works, "Waiting"](how-it-works.md#waiting).

### `version`

Prints the binary's version (`dev` for a build without the release's `-X` flag).

## The owner

`add`, `remove`, `member` and `link` call routes of the hub that answer the owner only. `update` needs `info` and
`exec` on the device, as any order does.

### `add <device> [--kinds info,exec] [--os linux|macos|windows] [--arch A | --download-url URL] [--sha256 HEX]`

Asks the hub for an invite and prints one line to paste on the device. It does not wait: after the paste,
`device-access devices` lists the device.

1. The line downloads the binary, checks its sha256, pipes the invite into `device-access join -` with `sudo` and
   deletes the download. Linux (the default) needs `curl` and `sha256sum`; `--os macos` prints the line for Terminal;
   `--os windows` the line for PowerShell 5.1 or 7 run as Administrator, without `sudo`.
2. The invite works once, for 1 hour. The line holds it and stays in the shell's history; after one use or an hour it is
   worth nothing.
3. `--kinds` (default `info,exec`) are the kinds the device will ever run. They live in the device's `node.json`; to
   change them, `remove` the device and `add` it again.
4. Without `--arch` or `--download-url` the line holds every binary of the OS from this CLI's release and picks one by
   `uname -m` (`%PROCESSOR_ARCHITECTURE%` on Windows). `--arch` names one: `amd64`, `arm64`, `armv7` or `armv6` for
   Linux, `arm64` or `amd64` for macOS and Windows. `--download-url` names your own binary over `http(s)`.
5. The sha256 comes from `<file>.sha256` beside each download, read over https, or from `--sha256` (64 lowercase
   hex, with `--arch` or `--download-url`). Without a sha256 `add` prints no line.
6. A name that is taken answers `a device named <device> exists: remove it first`.

### `remove <device>`

Deletes the device's login and its orders on the hub; before the device joined, it voids the line `add` printed. The
node keeps running and logs `the hub refused this device's login (removed?)` every 10 minutes until
`sudo device-access uninstall` runs on it. The line of a new `add` joins it again with the node key it has.

### `member add <email> --devices a,b|'*' [--kinds info,exec] [--name NAME] [--password-stdin]`

Writes the member's rule: the devices (`'*'` is every device, present and future) and the kinds (default `info,exec`).
Run again for the same email, it replaces the whole rule and deletes the member's orders still waiting that the new
rule does not cover; a flag left out takes its default.

1. `--name` is what devices see as the order's sender; default: the part of the email before `@`, any other character
   than `A-Z a-z 0-9 _ -` made a `-`. The hub refuses `owner` in any case, the sender of your own orders.
2. An email with no login on the hub gets one. Without `--password-stdin` the hub makes a random password and the CLI
   prints it once, as two lines an agent takes as its environment:

       DEVICE_ACCESS_EMAIL=anna@example.invalid
       DEVICE_ACCESS_PASSWORD=<password>

   `--password-stdin` reads the password (8 to 72 bytes) from one line of stdin instead and prints none. An email that
   has a login keeps its password.
3. A person may instead log in with Google under that email, when the hub has Google on.

### `member remove <email>`

Deletes the member's rule, login and orders. An order already taken still runs on the device.

### `member list`

One line per member: name, email, devices, kinds, the day added.

### `link`

Prints the hub link to give the members. It holds the project's URL and its publishable key, both public.

### `update <device> [--version vX.Y.Z | --download-url URL --sha256 HEX | --rollback] [--wait 5m]`

Updates the node on a device through `info` and `exec` orders, so your rule needs both kinds on it.

1. `--version` (default: this CLI's release) takes the release binary for the device's OS and arch and its sha256;
   `--download-url` with `--sha256` takes yours.
2. One `exec` downloads the binary to a temp file, checks the sha256 and starts its `upgrade --binary <file> --detach`.
   Every 10 s `update` reads the upgrade's status on the device: `ok` exits 0; `rolled-back`, `rollback-failed` or the
   end of `--wait` exits 1 after the last 40 lines of the upgrade log.
3. `--rollback` returns to the install before the last upgrade that took; a second `--rollback` returns to the newer
   one. It takes no `--version`, `--download-url` or `--sha256`.

## On the device

`check`, `uninstall`, `upgrade` and `join` with its service need root (`sudo`), or Administrator on Windows. None of
them reads the CLI's store or hub link.

### `join - [--dir D] [--no-service] [--health-addr A]`

What the line of `add` runs. It reads the invite from stdin, never from its arguments.

1. Checks the invite: the owner key's signature, the name, the hub URL, the kinds, and the expiry against the device's
   clock with 300 s of slack.
2. Makes the node key in `<dir>` (or keeps the one there), calls the hub's `POST /join`, and writes `node.json` and
   `login.json`. When `POST /join` fails nothing is installed.
3. Copies itself to the install path, installs and starts the service, and waits up to 20 s until the node's
   `/health` says its channel to the hub is up.
4. `--dir`: the state directory ([Files](#the-device)). `--health-addr` (default `127.0.0.1:7701`): where the node
   answers `GET /health`. `--no-service` installs no service: start the node with `device-access run --dir <dir>`.
   Linux needs systemd unless `--no-service`.

### `run [--dir D]`

The node itself, what the service starts. It logs to stderr: one line per order, `order "<id>" "<kind>" from
<sender>: <decision> <reason>`, never the command or its output.

### `check [--dir D]`

One `PASS` or `FAIL` line each for the service, the node key, `/health` and `hub_up` (the node's channel to the hub);
exit 1 when one failed, naming the command that shows the log.

### `uninstall [--purge]`

Removes the service, the binary, `node.json` and `login.json`. The state directory with the node key, the answers and
the journal stays; `--purge` removes it too, with the upgrade's directory and the binary it keeps there, and the copies
of the state that v0.12.0's `update` left in `<state dir>.prev` and `<state dir>.swap`.

### `upgrade --binary PATH [--wait 2m] [--detach]`; `upgrade --rollback [--wait 2m] [--detach]`

What `update` starts on the device. It checks the new binary, the install and the free space, then, outside the
node's service, stops the node, copies the installed binary to `<state dir>.upgrade/swap`, installs the new binary
and starts it. Healthy within `--wait` (the service runs, `/health` answers with this node's name and key, `hub_up`):
`ok`, and the copy becomes `<state dir>.upgrade/previous`, what `--rollback` installs. Not: the copy comes back and
`previous` stays as it was. Only the binary changes; the state directory and the service's definition stay. Exit 0:
the new install runs; 1: it rolled back, or failed before any change; 2: the old install did not come back either.

`--rollback` does the same with `previous` in place of the new binary. When a run did not end (its process was
killed, the power went) and left in `swap` a binary other than the installed one, the binary that ran before that run,
the next run moves it to `previous` first: `--rollback` installs it, and an upgrade keeps it for `--rollback`.

## Exit codes

1. 0: done.
2. 1: an error; one line on stderr starting `device-access:` says what failed and what to do.
3. 2: a usage error; the list of commands goes to stderr. `upgrade` also exits 2 when its rollback failed.
4. `exec`: the command's exit code, or 255 for every other failure but a usage error, as `ssh` does.

## Environment

1. `DEVICE_ACCESS_HUB`: the hub link. It wins over the link `login` kept; `login` with another link refuses.
2. `DEVICE_ACCESS_EMAIL`, `DEVICE_ACCESS_PASSWORD`: an agent's login, both or neither. When the store holds no usable
   session for that email, the CLI logs in with them and keeps the session in an item of its own (below). `login` and
   `mfa enroll` refuse while `DEVICE_ACCESS_EMAIL` is set: unset both to log in, or add a factor, as yourself. When
   the hub refuses the agent's kept session (a new password, a revoked session), `logout` deletes it and the next
   command logs in again with the password.
3. `DEVICE_ACCESS_STORE`: `keychain` (the macOS login Keychain) or `file`. Unset: the Keychain on macOS, files
   elsewhere.
4. `DEVICE_ACCESS_KEYCHAIN_SERVICE`: the Keychain service, default `device-access`.
5. `XDG_CONFIG_HOME`: where the file store lives (below).

## Files

### The CLI's store

The items: `hub-link` (the link `login` kept) and `session` (the session and the hub it belongs to; it is sent to no
other hub). With `DEVICE_ACCESS_EMAIL` set, every command uses `session-<hex SHA-256 of the lowercased email>` instead,
so that an agent's login never replaces the session of a person on the same OS user. In the Keychain they are
accounts of the service `device-access`; in the file store, 0600 files in `<config dir>/secrets/`. The config dir is
`$XDG_CONFIG_HOME/device-access`, else `~/.config/device-access` (`%AppData%\device-access` on Windows).

### The device

1. Linux (systemd): the binary `/usr/local/bin/device-access`, the unit `device-access-node.service`, the state in
   `/var/lib/device-access`, the log in `journalctl -u device-access-node`.
2. macOS: `/Library/PrivilegedHelperTools/device-access` (root's alone, not on the PATH: run it as
   `sudo /Library/PrivilegedHelperTools/device-access check`), the launchd daemon
   `/Library/LaunchDaemons/device-access-node.plist`, the state in `/var/db/device-access`, the log
   `/var/log/device-access.log`. A root daemon has no Full Disk Access unless System Settings gives it.
3. Windows: `%ProgramFiles%\device-access\device-access.exe`, the service `device-access-node` (LocalSystem), the state
   and the log `node.log` in `%ProgramData%\device-access`, open to SYSTEM and the Administrators only.

The state directory (0700) holds:

1. `node-key.txt` (0600): the node key's seed. Made once, never replaced; it signs every answer.
2. `node.json`: the name, the owner key, the hub, the kinds and the health address, written by `join`.
3. `login.json` (0600): the device's email, password and session on the hub.
4. `answers.jsonl`: each answer, with the command's output, until an hour after its order expired by the hub's time.
5. `journal.jsonl`: one line per order (time, id, sender, kind, decision, reason; no command), never pruned. To see who
   ran what on Linux: `device-access exec raspberry -- tail -n 20 /var/lib/device-access/journal.jsonl`.
6. `running.json`: the order being run, kept until its answer is delivered; after a crash the node sends that answer,
   or answers the order `interrupted`, reason `node restarted while running`, and never runs it again.
7. `hub-time.json`: the latest time the hub reported; the node never checks an order against an earlier one.

`update` keeps its status, its log and the binary it replaced in `<state dir>.upgrade/` (`status.json`, `upgrade.log`,
`previous`); while the new binary is on trial, the one it replaced is in `swap`. On Windows the binaries end in `.exe`.

## When something fails

1. `exec` says the device has not taken the order: the device is off, offline, or its node is down. On the device,
   `sudo device-access check`, then the log ([Files](#the-device)).
2. `expired: <device> did not take the order in time: ...`: the same, or the device ran other orders for the 300 s;
   nothing ran, so the order can be sent again.
3. `taken, no answer`: the device took the order and its answer did not come. The command may have run: look before
   sending a changing command again.
4. `the hub refused: ...`: the hub's own sentence names the rule or the device. A member asks the owner.
5. `the hub refused the session ...: run device-access login`: the session ended; log in again. An agent's shell
   says `run device-access logout` instead: the next command logs in again with `DEVICE_ACCESS_PASSWORD`.
6. `... is not signed by <device>'s node key`: the answer is not taken. Tell the owner.
7. The owner sees every order, refusal (up to 60 a minute and 250 a day per login), take, answer and change in the hub's
   `hub_audit` table and the function's log ([hub.md](hub.md#audit-and-retention)).

## Known limits

1. The hub holds the owner key and reads every command and its output: orders and answers are signed, not encrypted.
   What that means: [SECURITY.md](https://github.com/litvak-daniil/agent-device-access/blob/main/SECURITY.md).
2. One order runs at a time on a device; a long `exec` (up to 600 s) holds the rest, which expire after 300 s.
3. A device that is offline for the 300 s of an order's life misses it: nothing queues longer.
4. The hub takes from one login, the owner's too, at most 60 orders a minute, and in any 24 hours at most 500 orders
   and 12 MiB of orders with their answers, an answer still due counted as 256 KiB, so at most 47 orders wait for
   their answers at once (then 429, which names the limit); at most 16384 bytes of arguments as JSON per order, an
   `exec` command of about 16 KB (then 400). The hub keeps orders and answers 2 days. When a login's day is full, the
   owner can wait until its orders pass 24 hours, or `member remove` a member, which deletes the login with its
   orders; nothing else raises or resets the share, and the owner's own login can only wait.
5. A device is Linux with systemd, macOS or Windows. Linux without systemd runs the node only by hand
   (`join --no-service`, then `run`).
6. Pre-1.0, wire contract v4, no outside security audit.
