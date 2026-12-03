# agent-device-access

An agent's hand on your devices: a person or an AI agent runs a shell command on a Linux, macOS or Windows computer
you own, from anywhere, without a VPN or an open port.

<video controls playsinline preload="none" poster="howto-poster.png" src="howto.mp4" style="width:100%;max-width:960px"></video>

## Why

A computer at home or in a lab usually sits behind a router: reaching it means opening a port, setting up a VPN or
renting a server in the middle. Here the computer connects out to a hub and waits. The hub is one Supabase project of
the owner's: it logs people and agents in, checks the owner's rule for each command, and signs the command with the
owner key. The computer runs only commands that key signed, and signs its answer with a key of its own. Each person or
agent has a login of its own, with a rule of its own, which the owner can take away alone.

## Start

1. The owner sets up [the hub](hub.md), then follows the
   [Quick start](https://github.com/litvak-daniil/agent-device-access#quick-start-the-owner): add a device, run a
   command, add a member.
2. A member or an agent follows
   [its Quick start](https://github.com/litvak-daniil/agent-device-access#quick-start-a-member-or-an-agent): a login,
   then `device-access exec <device> -- <command>`.

**A rule that allows `exec` is root on the device.**

## More

1. [How it works](how-it-works.md): an order's life, and what the hub can and cannot do
2. [Reference](reference.md): every command, the exit codes, the environment, the files, when something fails
3. [Which file to download](release.md)
4. [Security](https://github.com/litvak-daniil/agent-device-access/blob/main/SECURITY.md)
5. [For AI agents](https://github.com/litvak-daniil/agent-device-access/blob/main/.claude/skills/agent-to-device/SKILL.md)
6. [Source on GitHub](https://github.com/litvak-daniil/agent-device-access)
