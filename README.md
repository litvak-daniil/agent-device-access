# agent-device-access

Run a command on a remote computer, as a person or an AI agent: `device-access exec <device> -- <command>`, with
Linux, macOS or Windows on either side. No port to open, and commands and answers pass through no server anyone has
to run or trust: they travel sealed over public relays, the device's address is on a public board, and the device
itself checks the sender's **pass**, a permission the owner signed (which devices, which kinds of order, until when). The optional issuer is the owner's own Supabase project: it holds the
owner key and hands out passes to signed-in members; without it the owner signs passes on their own computer.

**New here? [How it works in 2 minutes](docs/how-it-works.md)**: who is who, one command end to end, what is stored where.

1. The owner sent you a **sign-in link** (where the owner's members sign in): [Member](#member).
2. The devices are yours: [Owner](#owner).
3. You are an AI agent (Claude Code, Codex) with a **bundle** (a pass and its key in one string, a secret like an API
   key): [Agent](#agent).

## Download

One program, `device-access`, for every role and OS. The newest release (each file has its `.sha256` beside it):

1. macOS, Apple silicon: [`device-access-darwin-arm64`](https://github.com/litvak-daniil/agent-device-access/releases/latest/download/device-access-darwin-arm64)
2. macOS, Intel: [`device-access-darwin-amd64`](https://github.com/litvak-daniil/agent-device-access/releases/latest/download/device-access-darwin-amd64)
3. Windows, x64: [`device-access-windows-amd64.exe`](https://github.com/litvak-daniil/agent-device-access/releases/latest/download/device-access-windows-amd64.exe)
4. Windows on Arm: [`device-access-windows-arm64.exe`](https://github.com/litvak-daniil/agent-device-access/releases/latest/download/device-access-windows-arm64.exe)
5. Linux, x86-64: [`device-access-linux-amd64`](https://github.com/litvak-daniil/agent-device-access/releases/latest/download/device-access-linux-amd64)
6. Linux, 64-bit ARM (a Jetson, a Raspberry Pi with a 64-bit OS): [`device-access-linux-arm64`](https://github.com/litvak-daniil/agent-device-access/releases/latest/download/device-access-linux-arm64)
7. Linux, 32-bit ARM (a Raspberry Pi with a 32-bit OS): [`device-access-linux-armv7`](https://github.com/litvak-daniil/agent-device-access/releases/latest/download/device-access-linux-armv7)
8. Linux, ARMv6 (a Raspberry Pi Zero or 1): [`device-access-linux-armv6`](https://github.com/litvak-daniil/agent-device-access/releases/latest/download/device-access-linux-armv6)

Or in a terminal: these lines pick the file for this computer, keep it as `device-access` in the current folder only
when its sha256 matches, and print its version.

macOS:

    f=device-access-darwin-$(uname -m | sed s/x86_64/amd64/); u=https://github.com/litvak-daniil/agent-device-access/releases/latest/download/$f; curl -fsSLO $u -O $u.sha256 && shasum -a 256 -c $f.sha256 && chmod +x $f && mv $f device-access && ./device-access version

Linux:

    f=device-access-linux-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/; s/armv[78]l/armv7/; s/armv6l/armv6/'); u=https://github.com/litvak-daniil/agent-device-access/releases/latest/download/$f; curl -fsSLO $u -O $u.sha256 && sha256sum -c $f.sha256 && chmod +x $f && mv $f device-access && ./device-access version

Windows, in PowerShell:

    $f="device-access-windows-$($env:PROCESSOR_ARCHITECTURE.ToLower()).exe"; $u="https://github.com/litvak-daniil/agent-device-access/releases/latest/download/$f"; curl.exe -fsSLO $u -O "$u.sha256"; if ($LASTEXITCODE -eq 0 -and (Get-FileHash $f).Hash -eq (Get-Content "$f.sha256").Split(' ')[0]) { Move-Item -Force $f device-access.exe; .\device-access.exe version } else { "not kept: no download, or its sha256 differs" }

Below it is called `device-access`: run it as `./device-access` (`.\device-access.exe` on Windows) in that folder, or
move it into a folder on your PATH. Every release: [Releases](https://github.com/litvak-daniil/agent-device-access/releases).
What the sha256 check proves, and how to build the same bytes yourself: [`docs/release.md`](docs/release.md).

## Member

The owner added your email and sent you the sign-in link.

1. Get `device-access` for your computer ([Download](#download)).
2. `device-access login <sign-in link>` opens Google in your browser: sign in with the email the owner added. Once per
   computer: the link is kept.
3. `device-access exec jetson-1 -- uname -a` runs `uname -a` on the device `jetson-1`, prints its output and exits
   with its exit code. The first time, it gets you a pass by the rule the owner set for you; the pass renews itself.

`device-access devices` lists the devices you may use and whether each is online; `device-access info <device>` gives
its OS, memory and free disk. `exec` runs the command as root in `/bin/sh` (as SYSTEM in `cmd.exe` on a Windows device). If
the owner lets you add devices (the default), `device-access add <name>` works for you as in [Owner](#owner) 1. A
pass for an agent or narrower than your rule, what to ask the owner when your rule does not cover a device, the
renewal: [`docs/issuer.md`](docs/issuer.md).

## Owner

The devices are yours. Your **owner key** signs every pass: the first `add` makes it and keeps it on this computer
(in the login Keychain on macOS, in a file of your config folder on Linux and Windows); with an issuer (2), the issuer
keeps it.

1. `device-access add jetson-1` (a Mac: `--os macos`; a Windows PC: `--os windows`) prints one line. Paste it on the
   device in a terminal, as a user who may `sudo` (on Windows, in PowerShell run as Administrator): it downloads
   `device-access`, checks its sha256 and installs the **node**, the background service that runs the orders. `add`
   waits until the device has joined and ends with `jetson-1 is ready`.
2. A group of people who sign in with Google: once, set up an **issuer**, your own Supabase project that hands out passes
   by a rule per person ([`docs/issuer.md`](docs/issuer.md)). Then, per person,
   `device-access member add anna@example.com`, and send them the sign-in link that `device-access link` prints.
3. One user or agent, without an issuer: `device-access pass claude --devices jetson-1 --days 1` prints a bundle.
   Whoever holds it runs `DEVICE_ACCESS_BUNDLE=<bundle> device-access exec jetson-1 -- uname -a`.
4. Taking access back: `device-access revoke <jti>` (the jti is the pass's id: `pass` prints it, `status` shows it; devices refuse the
   pass within 5 minutes), or `device-access member remove anna@example.com`.

**A pass that grants `exec` is root on the device** (SYSTEM on Windows): give `exec` only to someone you would give a
root shell, keep `--days` short, and revoke the pass when done; `--kinds info` grants read-only facts. Every step in
detail, with what it prints: [`docs/reference.md`](docs/reference.md).

## Agent

Give each agent its own pass ([Owner](#owner) 3), so that each can be revoked alone, as the secret
`DEVICE_ACCESS_BUNDLE` (a cloud agent's secret, or `export` before starting Claude Code), and one sentence:
"Install agent-device-access and use the bundle in DEVICE_ACCESS_BUNDLE to run `uname -a` on jetson-1."

An agent follows [`.claude/skills/agent-to-device/SKILL.md`](.claude/skills/agent-to-device/SKILL.md) (Codex finds it
through [`AGENTS.md`](AGENTS.md)): install `device-access`, then `status`, `info` and `exec`.

## Update a device

    device-access update jetson-1
    device-access rollback jetson-1

`update <device> [--version vX.Y.Z | --download-url URL --sha256 HEX] [--wait 5m]` puts a new `device-access` on the
device, by default the release of the `device-access` you run, and keeps the device's identity (its node key, owner
and name: no new `add`). The device checks the download's sha256, restarts the node and checks that it is healthy; if
it is not, the device puts the old install back by itself and `update` exits 1 saying it rolled back.
`rollback <device>` returns to the install before the last update. Both need a pass that grants `exec`. In detail:
[`docs/reference.md`](docs/reference.md#updating-and-rolling-back), "Updating and rolling back".

## Read more

How it works, in short: a device publishes how to reach it on public Pkarr gateways (HTTPS servers in front of
the Mainline DHT, a worldwide signed phone book) and takes orders from public Nostr relays (public message servers that
pass sealed messages), encrypted to it ([`docs/how-it-works.md`](docs/how-it-works.md)); it checks the owner's signature on the pass and the sender's on the order, runs it and
signs the answer. It needs only outbound TCP 443 and DNS.

1. [`docs/reference.md`](docs/reference.md): the quick start the tests run, every command, examples with their
   output, where everything lives, the known limits, what it has run on.
2. [`docs/issuer.md`](docs/issuer.md): a group with an issuer (members, the sign-in link, passes by rule only,
   renewal); [`supabase/README.md`](supabase/README.md): setting the issuer up.
3. [`docs/release.md`](docs/release.md): the release build, and how to check a binary.
4. [`ARCHITECTURE.md`](ARCHITECTURE.md): each path step by step with the code that does it;
   [`CONTRACT.md`](CONTRACT.md): the wire contract v3.
5. [`SECURITY.md`](SECURITY.md): the threat model, and how to report a vulnerability (privately, never in an issue).
6. [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), [`CHANGELOG.md`](CHANGELOG.md).
   License: Apache 2.0 ([`LICENSE`](LICENSE)); third-party notices of the release binaries in [`NOTICE`](NOTICE).
