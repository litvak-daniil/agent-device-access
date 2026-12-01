# agent-device-access

An agent's hand on remote devices (Linux with systemd, macOS, Windows), for someone with a few of them who wants an
agent or a colleague to run commands there without opening a port or running a server. The owner adds devices from his
Mac and gives each user or agent (Claude Code, Codex, a person) a signed pass; the device checks the pass itself and
runs the command. Orders and answers travel encrypted through public Pkarr gateways and Nostr relays, so there is no
server of ours and a device needs only outbound TCP 443. One binary, `device-access`, plays the owner, users and device.
With an issuer (one Supabase project, optional) the owner adds people instead of handing out secrets: a member signs in
with Google and gets passes by the owner's rule.

## Quick start

The owner's Mac adds `jetson-1`, a Linux device with systemd, `curl` and `sudo`.

1. Get the binary (macOS, Linux amd64, arm64, armv7 or armv6, Windows); it is kept only if its sha256 matches the
   one the release publishes ([`docs/release.md`](docs/release.md) says what that check proves):

       f=device-access-$(uname -s | tr A-Z a-z)-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/; s/armv[78]l/armv7/; s/armv6l/armv6/')
       u=https://github.com/litvak-daniil/agent-device-access/releases/download/v0.7.0/$f
       curl -fsSLO "$u" -O "$u.sha256" && if [ "$(uname -s)" = Darwin ]; then shasum -a 256 -c "$f.sha256"; else sha256sum -c "$f.sha256"; fi && mkdir -p bin && chmod +x "$f" && mv "$f" bin/device-access

   On Windows, in PowerShell (`bin\device-access.exe` then stands for `bin/device-access` below):

       $f = "device-access-windows-$(if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }).exe"
       $u = "https://github.com/litvak-daniil/agent-device-access/releases/download/v0.7.0/$f"
       curl.exe -fsSLO $u -O "$u.sha256"; if ($LASTEXITCODE -eq 0 -and (Get-FileHash $f).Hash -eq (Get-Content "$f.sha256").Split(' ')[0]) { mkdir -Force bin > $null; Move-Item -Force $f bin\device-access.exe } else { "not kept: no download, or its sha256 differs" }

   Or build it in a clone of this repository with Go 1.27:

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

       curl -fLo d https://github.com/litvak-daniil/agent-device-access/releases/download/v0.7.0/device-access-linux-arm64
       chmod +x d && sudo ./d join K7QM-3XRA-9TPW

   A Mac or a Windows PC is added the same way: `add lab-mac --os macos` prints the line for Terminal (it checks with
   `shasum` and installs a launchd daemon), `add lab-pc --os windows` the line for PowerShell run as Administrator (it
   checks with .NET's SHA-256 and installs a Windows service).

   `add` ends with `jetson-1 is ready: node key <node key>, node v0.7.0, relays ...`. On the device, this prints one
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

To hand jetson-1 to an agent, give it the bundle as the secret `DEVICE_ACCESS_BUNDLE` and one sentence:
"Install agent-device-access and use the bundle in DEVICE_ACCESS_BUNDLE to run `uname -a` on jetson-1."
It follows [`.claude/skills/agent-to-device/SKILL.md`](.claude/skills/agent-to-device/SKILL.md) (Codex finds it through
[`AGENTS.md`](AGENTS.md)).

**A pass that grants `exec` is root on the device**: `exec` runs `/bin/sh -c <cmd>` (`cmd.exe /S /C "<cmd>"` on
Windows) as the node's user: root, or SYSTEM on Windows. Give `exec` only to a user you would give a root shell, with a
short `--days`, and revoke it when done.

Each step in detail, and how `tests/flow/test_quick_start.py` runs these lines on a fresh VM:
[`docs/reference.md`](docs/reference.md), "Adding a device, in detail".

### Use a lab's devices

In a lab the owner runs an issuer ([`docs/issuer.md`](docs/issuer.md)) and gives each member the lab link. A member,
the first time, on their own machine: `login` opens Google in the browser and keeps the link; `exec` gets a pass by
the member's rule by itself, and renews it:

    device-access login <lab link>
    device-access exec jetson-1 -- uname -a

A member who may add devices (the default) adds one; `add` prints the line to paste on the device:

    device-access add pi-7
    device-access exec pi-7 -- uname -a

The owner, once per person: `device-access member add anna@example.com`; the lab link: `device-access link`.

### Update a device

With a pass that grants `exec`, `update` puts this binary's release on the device: the device downloads the binary
for its OS and arch, checks its sha256, and keeps the new node only when it comes up healthy; otherwise it puts back
the install it ran before by itself, and `update` exits 1 with the end of the device's upgrade log. `rollback` returns
to the install before the last update:

    device-access update jetson-1
    device-access rollback jetson-1

A device installed from commit 16b7710 moves to this layout on the way. What is kept where, and what counts as
healthy: [`docs/reference.md`](docs/reference.md), "Updating and rolling back".

## Examples

**An agent works on a device.** One narrow pass per agent, so that each can be revoked alone; the bundle goes into the
agent's environment as `DEVICE_ACCESS_BUNDLE` (a cloud agent's secret, or `export` before starting Claude Code):

```console
$ bin/device-access pass claude-cloud --devices jetson-1 --kinds info --days 1
$ device-access info jetson-1
{"hostname":"<the machine's own hostname>","os":"linux","arch":"aarch64","kernel":"...","uptime_s":13,...,"node_version":"v0.7.0"}
$ device-access exec jetson-1 -- df -h /
device-access: jetson-1 refused the order: kind not in token
```

`exec` exits with the device's exit code, or 255 when device-access failed or the device refused (here the pass grants
`info` only); the reason is on stderr.

**A lab member works on a device.** With an issuer (a Supabase project that holds the owner key,
[`supabase/README.md`](supabase/README.md)), the member's key is made on their machine and no secret changes hands.
The owner adds the person once and gives them the lab link:

```console
$ device-access member add anna@example.com
anna  anna@example.com  devices all  kinds info,exec  up to 7 days  adds devices
$ device-access link
https://<ref>.supabase.co#<publishable key>
```

Anna, on her machine (stderr lines start with `device-access:` or say what happened):

```console
$ device-access login https://<ref>.supabase.co#<publishable key>
kept the lab link in ~/.config/device-access/lab-link: the later commands use https://<ref>.supabase.co without any variable
logged in as anna@example.com (aal1); the session is in Keychain service device-access
$ device-access exec jetson-1 -- uname -a
device-access: got a pass of anna by your rule through the issuer: devices jetson-1, kinds info,exec, valid until 2026-12-02 13:10 UTC; it renews itself
Linux <the machine's own hostname> 5.15.148-tegra ... aarch64 GNU/Linux
```

The pass renews itself at half its life; a device the rule covers but the pass does not name (added later) gets a new
pass by the same rule on the first `exec` there. Outside the rule, `device-access request <device> --kinds exec` asks
the owner, who runs `device-access approve <id>` ([`docs/issuer.md`](docs/issuer.md)).

**Taking access away.** `pass` printed the jti; `status` shows it too. A device takes the revocation within 5 minutes.
In the local mode:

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
issuer https://<ref>.supabase.co (from the lab link in ~/.config/device-access/lab-link)
member anna (anna@example.com): devices all; kinds info,exec; passes of up to 7 days; may add devices
user anna (from Keychain service device-access item sender:anna); pass <jti> expires 2026-12-02 13:10 UTC (23h41m0s left); kinds info,exec
renews itself from 2026-12-02 01:10 UTC (half its life) with the same request to the issuer
jetson-1  online (record published 12m0s ago, node v0.7.0)
$ device-access devices
jetson-1  node key <node key>  online (record published 12m0s ago, node v0.7.0)
```

Without an issuer (the local mode, a bundle), `status` has only the user and device lines, and `devices` lists the
devices enrolled from this Mac.

## Read more

1. [`ARCHITECTURE.md`](ARCHITECTURE.md): how it works, each path step by step with the code that does it.
2. [`docs/reference.md`](docs/reference.md): commands, configuration, what runs where, known limits, status.
3. [`docs/issuer.md`](docs/issuer.md): a lab with an issuer: members, the lab link, passes by rule, approval, renewal.
4. [`supabase/README.md`](supabase/README.md): the owner's setup of the issuer project.
5. [`docs/release.md`](docs/release.md): the release build, and how to check a binary.
6. [`CONTRACT.md`](CONTRACT.md): the wire contract v3.
7. [`SECURITY.md`](SECURITY.md): the threat model, and how to report a vulnerability (privately, never in an issue).
8. [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), [`CHANGELOG.md`](CHANGELOG.md).
9. License: Apache 2.0 ([`LICENSE`](LICENSE)); third-party notices of the release binaries in [`NOTICE`](NOTICE).
