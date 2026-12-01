# agent-device-access

An agent's hand on remote Linux devices, for someone with a few of them (systemd, arm64 or amd64) who wants an agent
or a colleague to run commands there without opening a port or running a server. The owner adds devices from his Mac
and gives each user or agent (Claude Code, Codex, a person) a signed pass; the device checks the pass itself and runs
the command. Orders and answers travel encrypted through public Pkarr gateways and Nostr relays, so there is no server
of ours and a device needs only outbound TCP 443. One binary, `device-access`, plays the owner, users and device.

## Quick start

The owner's Mac (Apple silicon) adds `jetson-1`, a Linux device with systemd, `curl` and `sudo`.

1. Get the binary on the Mac; it is kept only if its sha256 matches the one the release publishes
   ([`docs/release.md`](docs/release.md) says what that check proves):

       u=https://github.com/litvak-daniil/agent-device-access/releases/download/v0.3.0/device-access-darwin-arm64
       curl -fsSLO "$u" -O "$u.sha256" && shasum -a 256 -c device-access-darwin-arm64.sha256 && mkdir -p bin && mv device-access-darwin-arm64 bin/device-access && chmod +x bin/device-access

   Or build it in a clone of this repository with Go 1.27 (an Intel Mac has no release binary):

       go build -o bin/device-access ./cmd/device-access

2. Add the device. `add` makes the owner key in the Mac's login Keychain when there is none, prints the lines for the
   device and waits until it has joined:

       bin/device-access add jetson-1

   On jetson-1, as a user with `sudo`, paste the one line `add` printed first: it downloads the release binary,
   checks its sha256 before anything runs and installs the node as a systemd service:

       f=$(mktemp) && curl -fsSLo "$f" '<download url>' && echo "<sha256>  $f" | sha256sum -c - && chmod +x "$f" && printf '%s\n' '<invite>' | sudo "$f" join - && rm -f "$f"

   Or type the two short lines `add` printed after it, with its code in place of `K7QM-3XRA-9TPW` (they do not check
   the download):

       curl -fLo d https://github.com/litvak-daniil/agent-device-access/releases/download/v0.3.0/device-access-linux-arm64
       chmod +x d && sudo ./d join K7QM-3XRA-9TPW

   `add` ends with `jetson-1 is ready: node key <node key>, node v0.3.0, relays ...`. On the device, this prints one
   `PASS` line each for the service, the node key, the direct port, the board record and the relays:

       sudo device-access check

3. Give a pass, one per user or agent. Each prints a bundle, a secret like an API key, and the command that revokes
   it. Here for one day (without `--kinds` and `--days`, a pass grants `info,exec` for 7 days):

       bin/device-access pass claude --devices jetson-1 --days 1
       bin/device-access pass codex --devices jetson-1 --days 1

4. Run a command, with the bundle in the environment, or kept in the Mac's Keychain with `use`. Each prints the
   device's `uname -a` line and exits with the command's exit code:

       DEVICE_ACCESS_BUNDLE=<bundle> bin/device-access exec jetson-1 -- uname -a
       bin/device-access use <bundle> && bin/device-access exec jetson-1 -- uname -a

To hand jetson-1 to an agent, give it the bundle as the secret `DEVICE_ACCESS_BUNDLE` and one sentence:
"Install agent-device-access and use the bundle in DEVICE_ACCESS_BUNDLE to run `uname -a` on jetson-1."
It follows [`.claude/skills/agent-to-device/SKILL.md`](.claude/skills/agent-to-device/SKILL.md) (Codex finds it through
[`AGENTS.md`](AGENTS.md)).

**A pass that grants `exec` is root on the device**: `exec` runs `/bin/sh -c <cmd>` as the node's user, root. Give
`exec` only to a user you would give a root shell, with a short `--days`, and revoke it when done.

Each step in detail, and how `tests/flow/test_quick_start.py` runs these lines on a fresh VM:
[`docs/reference.md`](docs/reference.md), "Adding a device, in detail".

## Examples

**An agent works on a device.** One narrow pass per agent, so that each can be revoked alone; the bundle goes into the
agent's environment as `DEVICE_ACCESS_BUNDLE` (a cloud agent's secret, or `export` before starting Claude Code):

```console
$ bin/device-access pass claude-cloud --devices jetson-1 --kinds info --days 1
$ device-access info jetson-1
{"hostname":"jetson-1","os":"linux","arch":"aarch64","kernel":"...","uptime_s":13,...,"node_version":"v0.3.0"}
$ device-access exec jetson-1 -- df -h /
device-access: jetson-1 refused the order: kind not in token
```

`exec` exits with the device's exit code, or 255 when device-access failed or the device refused (here the pass grants
`info` only); the reason is on stderr.

**A colleague gets a pass from the issuer.** With an issuer (a Supabase project that holds the owner key,
[`supabase/README.md`](supabase/README.md)), the colleague's key is made on their machine and no secret changes hands:

```console
$ export DEVICE_ACCESS_ISSUER=https://<ref>.supabase.co DEVICE_ACCESS_ISSUER_KEY=<publishable key>
$ device-access login
logged in as <email> (aal1); the session is in Keychain service device-access
$ device-access request jetson-1 --kinds info,exec --days 3
pass of <name>: jti <jti>, expires 2026-12-04 13:10 UTC
```

Inside the owner's rule for that user the pass comes back at once; otherwise `request` prints an id to give to the
owner's `device-access approve <id>`, and the same `request` then gets the pass. A pass granted by rule renews itself
at half its life, on the next `info` or `exec`, which says on stderr
`device-access: renewed the pass of <name> through the issuer; the new pass <jti> is valid until <time>`.

**Taking access away.** `pass` printed the jti; `status` shows it too. A device takes the revocation within 5 minutes:

```console
$ bin/device-access revoke <jti>
revoked <jti>; owner record rev_seq 1 with 1 unexpired revoked passes published; devices take it within 5 min. ...
$ device-access exec jetson-1 -- true
device-access: jetson-1 refused the order: token revoked
```

**Checking what I have.** A device is online while its board record is younger than 70 minutes; a pass from `request`
adds a line saying from when it renews itself.

```console
$ device-access status
user claude (from DEVICE_ACCESS_BUNDLE); pass <jti> expires 2026-12-02 13:10 UTC (23h41m0s left); kinds info,exec
jetson-1  online (record published 12m0s ago, node v0.3.0)
$ bin/device-access devices
jetson-1  node key <node key>  online (record published 12m0s ago, node v0.3.0)
```

## Read more

1. [`ARCHITECTURE.md`](ARCHITECTURE.md): how it works, each path step by step with the code that does it.
2. [`docs/reference.md`](docs/reference.md): commands, configuration, what runs where, known limits, status.
3. [`docs/issuer.md`](docs/issuer.md): passes from the issuer: login, request, approval, renewal, revoke.
4. [`supabase/README.md`](supabase/README.md): the owner's setup of the issuer project.
5. [`docs/release.md`](docs/release.md): the release build, and how to check a binary.
6. [`CONTRACT.md`](CONTRACT.md): the wire contract v3.
7. [`SECURITY.md`](SECURITY.md): the threat model, and how to report a vulnerability (privately, never in an issue).
8. [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), [`CHANGELOG.md`](CHANGELOG.md).
9. License: Apache 2.0 ([`LICENSE`](LICENSE)); third-party notices of the release binaries in [`NOTICE`](NOTICE).
