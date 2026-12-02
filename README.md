# agent-device-access

Run shell commands on your own computers from anywhere, yourself or through an AI agent, without a VPN, an open port
or a server of ours in between. Each computer connects out to public relays and runs a command only when it comes
with a pass the owner signed.

[![A 46-second video: install, sign in, add a Raspberry, run a command](docs/howto-poster.png)](https://litvak-daniil.github.io/agent-device-access/)

## Use it

The owner of the devices adds you and sends you a sign-in link.

1. **Download** `device-access`. On a Mac with Apple silicon:
   ```sh
   curl -fsSLo device-access https://github.com/litvak-daniil/agent-device-access/releases/latest/download/device-access-darwin-arm64
   chmod +x device-access && sudo mv device-access /usr/local/bin/
   ```
   On Linux, take `device-access-linux-amd64` (x86-64) or `device-access-linux-arm64` (a Raspberry Pi 4 or 5 with a
   64-bit OS) instead. Other systems: [which file](docs/release.md#which-file); checking a download:
   [its sha256](docs/release.md#checking-a-download).
2. **Sign in.** A browser opens: use the Google account the owner added.
   ```sh
   device-access login '<link from the owner>'
   ```
3. **Run** a command on a device. `device-access devices` lists their names.
   ```sh
   device-access exec raspberry -- uname -a
   ```
   The first command gets you a pass by the owner's rule, and the pass renews itself.

**A pass that allows `exec` is root on that device.** Run only what you would type in a root shell there.

`device-access logout` forgets this computer's passes, keys and session. The passes stay valid until they expire:
only the owner can revoke them.

### Add a device

If your rule allows it (`device-access status` says "may add devices"), add a device under a new name of your choice:

1. On your computer: `device-access add raspberry`. It prints one line and waits.
2. On the device, in a terminal, as a user who may `sudo`: paste that line once. It downloads the binary, checks
   its sha256 and installs it.
3. Back on your computer, `add` says `raspberry is ready`.

For a Mac, add `--os macos`. For a Windows PC, add `--os windows` and paste the line in PowerShell run as
Administrator.

## Set it up

You own the devices. No server is needed:

1. `device-access add raspberry`, as above. The first `add` makes the owner key on your computer.
2. `device-access pass claude --devices raspberry --days 1` prints a bundle for one person or agent: a secret like an
   API key, which does not renew. They run `DEVICE_ACCESS_BUNDLE=<bundle> device-access exec raspberry -- uname -a`.
3. `device-access revoke <pass id>`, with the id `pass` printed: devices refuse the pass within 5 minutes.

For a group that signs in with Google, as in "Use it", set up [an issuer](docs/issuer.md): one Supabase project.

## More

1. [How it works](docs/how-it-works.md)
2. [Reference](docs/reference.md): the tested quick start, configuration, updating a device,
   [when something fails](docs/reference.md#when-something-fails), known limits
3. [A group with an issuer](docs/issuer.md)
4. [For AI agents](.claude/skills/agent-to-device/SKILL.md)
5. [Security](SECURITY.md)
6. [Releases](https://github.com/litvak-daniil/agent-device-access/releases) and
   [which file to download](docs/release.md)
7. [Contributing](CONTRIBUTING.md), [changelog](CHANGELOG.md), [license](LICENSE), [notices](NOTICE)
