---
name: agent-to-device
description: Run commands on the owner's remote devices, Linux, macOS or Windows (a Jetson, a Raspberry Pi, a home server, a Mac, a Windows PC), through agent-device-access - install the device-access binary, use the bundle in DEVICE_ACCESS_BUNDLE, check which devices are online, read a device's system facts, run shell commands and read its logs. Use when the owner says to use agent-device-access or a bundle, or asks what a device is doing, why it is slow or broken, or to look at or change something on a device.
---

# agent-to-device: an agent's hand on the owner's devices

`device-access` sends one signed order to one device through public relays and prints the device's signed answer.
Your pass (inside the bundle) names the devices and the kinds of order you may use. The owner gives you the bundle
as the secret `DEVICE_ACCESS_BUNDLE`; you never need anything else.

## Install

1. No Go needed: the newest release of `github.com/litvak-daniil/agent-device-access` has
   `device-access-darwin-arm64` and `-darwin-amd64` (macOS), `device-access-linux-amd64`, `-linux-arm64`,
   `-linux-armv7` and `-linux-armv6`, and `device-access-windows-amd64.exe` and `-windows-arm64.exe`, each with its
   `.sha256` beside it, under `https://github.com/litvak-daniil/agent-device-access/releases/latest/download/`. These
   lines pick the file for this machine, check its sha256 (`shasum -a 256 -c` on macOS, `sha256sum -c` on Linux) and
   keep it as `device-access` only when it matches:

       f=device-access-$(uname -s | tr A-Z a-z)-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/; s/armv[78]l/armv7/; s/armv6l/armv6/'); u=https://github.com/litvak-daniil/agent-device-access/releases/latest/download/$f; curl -fsSLO "$u" -O "$u.sha256" && if [ "$(uname -s)" = Darwin ]; then shasum -a 256 -c "$f.sha256"; else sha256sum -c "$f.sha256"; fi && chmod +x "$f" && mv "$f" device-access && ./device-access version

   On Windows, in PowerShell, the same with `Get-FileHash`, kept as `device-access.exe`:

       $f = "device-access-windows-$($env:PROCESSOR_ARCHITECTURE.ToLower()).exe"; $u = "https://github.com/litvak-daniil/agent-device-access/releases/latest/download/$f"; curl.exe -fsSLO $u -O "$u.sha256"; if ($LASTEXITCODE -eq 0 -and (Get-FileHash $f).Hash -eq (Get-Content "$f.sha256").Split(' ')[0]) { Move-Item -Force $f device-access.exe; .\device-access.exe version } else { "not kept: no download, or its sha256 differs" }

   Run it by its path (`./device-access status`, `.\device-access.exe status`) or move it into a directory on
   `PATH`. The check proves that the file is the one the release serves, not who built the release
   (docs/release.md).
   `curl` saying `returned error: 404` means the release has no binary for this machine: build it with Go (2 or 3),
   or tell the owner.
2. In a checkout of this repository, with Go: `go build -o bin/device-access ./cmd/device-access`, then run
   `bin/device-access`.
3. Elsewhere, with Go:
   `go install github.com/litvak-daniil/agent-device-access/cmd/device-access@latest`
   (the binary lands in `$(go env GOPATH)/bin`, or in `$GOBIN` when that is set). That directory is often not on
   PATH, and then `device-access` is "command not found": run `export PATH="$(go env GOPATH)/bin:$PATH"` first.

## Order of work

1. `device-access status`: who you are, when the pass expires, its devices and kinds, and whether each device is
   online. A device that is offline does not take orders: say so and stop. A missing or broken
   `DEVICE_ACCESS_BUNDLE` is an error that names it: ask the owner, do not guess.
2. `device-access info <device>`: JSON with hostname, os, arch, kernel, uptime_s, load1, mem_total_mb,
   mem_available_mb, root_free_mb, node_version. Read it before running anything: a full disk or no free memory is
   often the answer.
3. `device-access exec <device> -- '<command>'`: runs `/bin/sh -c '<command>'` on the device **as root**
   (`cmd.exe /S /C "<command>"` on a Windows device, whose `info` says `"os":"windows"`). Quote the
   whole command once; words after `--` are joined with spaces, as ssh does. `--timeout-s N` (1-600, default 60).

## Rules

1. Read-only commands first. Linux: `journalctl -u <unit> -n 100 --no-pager`, `systemctl status <unit> --no-pager`,
   `systemctl --failed`, `dmesg | tail -n 50`, `df -h`, `free -m`, `ps aux --sort=-%mem | head`, `cat` of a config.
   macOS: `log show --last 10m`, `launchctl list`, `df -h`, `vm_stat`, `ps aux`. Windows (`cmd.exe`): `systeminfo`,
   `tasklist`, `sc query`, `wevtutil qe System /c:50 /rd:true /f:text`, `type` of a config. Change something
   (restart a unit, edit a file, install a package, reboot) only when the owner asked for that change on that device.
2. Every `exec` is root: never run a command whose effect you cannot state in one sentence, and never `rm -rf`,
   `mkfs`, `dd`, a firewall change or a reboot without the owner asking for it in this conversation.
3. The bundle is a secret like an API key: never print it, echo it, write it to a file, a log, a commit or the chat,
   and never read the device's `node.env` or `node-key.txt` into the chat (Linux `/etc/device-access/` and
   `/var/lib/device-access/`, macOS `/etc/device-access/` and `/var/db/device-access/`, Windows
   `%ProgramData%\device-access\`). `add`, `pass`, `revoke`, `enroll`, `remove` and `member` are the owner's
   commands: run one only when the owner asks you to (`docs/reference.md`, "Adding a device, in detail", has an agent
   run `add`). On a machine whose store holds an owner key they sign with that key: `add` attaches the new device to
   that owner, it does not make a new one.
4. Output is capped at the last 64 KiB, with a first line `[device-access: output cut ...]` when cut: narrow the
   command (`| tail -n 200`, `| grep`, `-n`) instead of reading huge output.
5. On Linux, something longer than 600 s goes to `systemd-run --unit=<name> <command>` and is checked later with
   `journalctl -u <name>`; on macOS and Windows, split it into commands under 600 s, or tell the owner. One order runs
   at a time on a device; a long command holds everything else sent to it.

## How an answer reads

These are the exit codes of `exec`. `info` prints the same messages on stderr, but exits 1 where `exec` exits 255;
a usage error exits 2.

1. Exit code 0..254 with output on stdout: the command ran; the code is the device's.
2. Exit 255 and `device-access: your pass for <device> allows info only; ...`: your pass has no `exec`, and nothing
   was sent. Tell the owner; do not run the `request` the line may name unless the owner asked for it, and do not look
   for another way in.
3. Exit 255 and `device-access: <device> refused the order: <reason>`: the device did not run it. "token" in a reason
   means your pass.
   1. `kind not in token`: your pass does not allow that kind. Tell the owner; do not look for another way in.
   2. `token revoked` or `token expired`: the owner has to give you a new bundle.
   3. `host not in token`: your pass does not name this device.
   4. `kind not allowed on this host`: the device's install does not allow that kind.
   5. `order too old` or `order from the future`: the device's clock is off; tell the owner.
   6. `bad args`: the command was empty or the timeout outside 1-600.
4. Exit 255 and `device-access: <device> interrupted the order: timed out`: it was killed at the timeout; the output so far is on stdout.
   `node restarted while running`: the device restarted during the command, which never ran to its end and is never
   repeated by itself.
5. Exit 255 and `no answer within`, `no relay of the device took`, or `no gateway serves a device record`: the device
   or the network is not there. Run `device-access status`; do not repeat a changing command blindly, since it may
   have run.
6. Exit 255 and `is not signed by`, `answers order ... of host`, `could not check the pass`, or `older than ... seen
   before`: the answer or the board record cannot be relied on. Stop and tell the owner; do not repeat a changing
   command.
7. A stderr line `device-access: got a pass of ... by your rule`, `... was not renewed` or `... was not checked with
   the issuer` is about a pass from the issuer, not about the device: the exit code is still the command's, so do not
   repeat the command for it. When the pass cannot carry the order instead (it ran out, or was revoked and no new one
   came), or the rule does not cover the device, the error says what to run or what to ask the owner.
