# agent-device-access

Run shell commands on your own computers from anywhere, yourself or through an AI agent, without a VPN, an open port
or a server of ours in between.

<!-- video: howto.mp4 with poster -->

## Why

A computer at home or in a lab usually sits behind a router: reaching it means opening a port, setting up a VPN or
renting a server in the middle. Here the computer connects out to public relays and waits. A command reaches it
sealed, with a pass the owner signed that names the computers and the kinds of command it allows; the computer checks
the pass, runs the command and sends back the signed output. The relays cannot read either. Each person or agent gets
a pass of its own, which can be short and revoked alone.

## Use it

The owner of the devices adds you and sends you a sign-in link.

1. Download `device-access` on macOS or Linux (Windows: the
   [Quick start](reference.md#quick-start-one-device-two-users)):
   ```sh
   f=device-access-$(uname -s | tr A-Z a-z)-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/; s/armv[78]l/armv7/; s/armv6l/armv6/'); u=https://github.com/litvak-daniil/agent-device-access/releases/latest/download/$f; curl -fsSLO "$u" -O "$u.sha256" && if [ "$(uname -s)" = Darwin ]; then shasum -a 256 -c "$f.sha256"; else sha256sum -c "$f.sha256"; fi && chmod +x "$f" && mv "$f" device-access && ./device-access version
   sudo mv device-access /usr/local/bin/
   ```
2. Sign in. A browser opens: use the Google account the owner added.
   ```sh
   device-access login '<link from the owner>'
   ```
3. Run a command on a device. `device-access devices` lists their names.
   ```sh
   device-access exec raspberry -- uname -a
   ```
   The first command gets you a pass by the owner's rule, and the pass renews itself.

**A pass that allows `exec` is root on that device.** Run only what you would type in a root shell there.

`device-access logout` forgets this computer's passes, keys and session. The passes stay valid until they expire:
only the owner can revoke them.

## Add a device

If your rule allows it (`device-access status` says "may add devices"), add a device under a new name of your choice:

1. On your computer: `device-access add raspberry`. It prints one line and waits.
2. On the device, in a terminal, as a user who may `sudo`: paste that line once. No copy-paste there? Type the two
   short lines printed under it.
3. Back on your computer, `add` says `raspberry is ready`.

For a Mac, add `--os macos`. For a Windows PC, add `--os windows` and paste the line in PowerShell run as
Administrator.

## Own the devices

One device and a few passes need no server: the [Quick start](reference.md#quick-start-one-device-two-users). A group
whose members sign in with Google needs [an issuer](issuer.md), one Supabase project.

## More

1. [How it works](how-it-works.md)
2. [Reference](reference.md): configuration, updating a device, known limits
3. [Which file to download](release.md)
4. [Security](https://github.com/litvak-daniil/agent-device-access/blob/main/SECURITY.md)
5. [For AI agents](https://github.com/litvak-daniil/agent-device-access/blob/main/.claude/skills/agent-to-device/SKILL.md)
6. [Source on GitHub](https://github.com/litvak-daniil/agent-device-access)
