---
name: agent-to-device
description: Run commands on the owner's remote Linux devices (a Jetson, a Raspberry Pi, a lab box) through agent-device-access - install the device-access binary, use the bundle in DEVICE_ACCESS_BUNDLE, check which devices are online, read a device's system facts, run shell commands and read its logs. Use when the owner says to use agent-device-access or a bundle, or asks what a device is doing, why it is slow or broken, or to look at or change something on a device.
---

# agent-to-device: an agent's hand on the owner's devices

`device-access` sends one signed order to one device through public relays and prints the device's signed answer.
Your pass (inside the bundle) names the devices and the kinds of order you may use. The owner gives you the bundle
as the secret `DEVICE_ACCESS_BUNDLE`; you never need anything else.

## Install

1. In a checkout of this repository: `go build -o bin/device-access ./cmd/device-access`, then run `bin/device-access`.
2. Elsewhere:
   `go install github.com/litvak-daniil/agent-device-access/cmd/device-access@v0.3.0`
   (the binary lands in `$(go env GOPATH)/bin`, or in `$GOBIN` when that is set). That directory is often not on
   PATH, and then `device-access` is "command not found": run `export PATH="$(go env GOPATH)/bin:$PATH"` first.
3. No Go: tell the owner; do not download a binary from anywhere else.

## Order of work

1. `device-access status`: who you are, when the pass expires, its devices and kinds, and whether each device is
   online. A device that is offline does not take orders: say so and stop. A missing or broken
   `DEVICE_ACCESS_BUNDLE` is an error that names it: ask the owner, do not guess.
2. `device-access info <device>`: JSON with hostname, os, arch, kernel, uptime_s, load1, mem_total_mb,
   mem_available_mb, root_free_mb, node_version. Read it before running anything: a full disk or no free memory is
   often the answer.
3. `device-access exec <device> -- '<command>'`: runs `/bin/sh -c '<command>'` on the device **as root**. Quote the
   whole command once; words after `--` are joined with spaces, as ssh does. `--timeout-s N` (1-600, default 60).

## Rules

1. Read-only commands first: `journalctl -u <unit> -n 100 --no-pager`, `systemctl status <unit> --no-pager`,
   `systemctl --failed`, `dmesg | tail -n 50`, `df -h`, `free -m`, `ps aux --sort=-%mem | head`, `cat` of a config.
   Change something (restart a unit, edit a file, install a package, reboot) only when the owner asked for that
   change on that device.
2. Every `exec` is root: never run a command whose effect you cannot state in one sentence, and never `rm -rf`,
   `mkfs`, `dd`, a firewall change or a reboot without the owner asking for it in this conversation.
3. The bundle is a secret like an API key: never print it, echo it, write it to a file, a log, a commit or the chat,
   and never read `/etc/device-access/node.env` or `/var/lib/device-access/node-key.txt` into the chat. `add`,
   `pass`, `revoke`, `init` and `enroll` are the owner's commands: do not run them. On a Mac whose store holds an
   owner key they sign with that key: `add` attaches the new device to that owner, it does not make a new one.
4. Output is capped at the last 64 KiB, with a first line `[device-access: output cut ...]` when cut: narrow the
   command (`| tail -n 200`, `| grep`, `-n`) instead of reading huge output.
5. Something longer than 600 s goes to `systemd-run --unit=<name> <command>` and is checked later with
   `journalctl -u <name>`. One order runs at a time on a device; a long command holds everything else sent to it.

## How an answer reads

These are the exit codes of `exec`. `info` prints the same messages on stderr, but exits 1 where `exec` exits 255;
a usage error exits 2.

1. Exit code 0..254 with output on stdout: the command ran; the code is the device's.
2. Exit 255 and `device-access: <device> refused the order: <reason>`: the device did not run it.
   1. `kind not in token`: your pass does not allow that kind (often: no `exec`, only `info`). Tell the owner; do
      not look for another way in.
   2. `token revoked` or `token expired`: the owner has to give you a new bundle.
   3. `host not in token`: your pass does not name this device.
   4. `kind not allowed on this host`: the device's install does not allow that kind.
   5. `order too old` or `order from the future`: the device's clock is off; tell the owner.
   6. `bad args`: the command was empty or the timeout outside 1-600.
3. Exit 255 and `interrupted the order: timed out`: it was killed at the timeout; the output so far is on stdout.
   `node restarted while running`: the device restarted during the command, which never ran to its end and is never
   repeated by itself.
4. Exit 255 and `no answer within`, `no relay of the device took`, or `no gateway serves a device record`: the device
   or the network is not there. Run `device-access status`; do not repeat a changing command blindly, since it may
   have run.
5. Exit 255 and `is not signed by`, `answers order ... of host`, `could not check the pass`, or `older than ... seen
   before`: the answer or the board record cannot be relied on. Stop and tell the owner; do not repeat a changing
   command.
