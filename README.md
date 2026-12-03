# agent-device-access

An agent's hand on your devices. A person or an AI agent runs a shell command, or reads the system facts, on a Linux,
macOS or Windows computer you own, from anywhere, without a VPN or an open port. Each device keeps one connection out
to your hub, a Supabase project of your own, and runs only orders signed by your owner key.

[![A 46-second video: install, sign in, add a Raspberry, run a command](docs/howto-poster.png)](https://litvak-daniil.github.io/agent-device-access/)

1. The **hub** logs everyone in, keeps who may use which device, and signs each order with the owner key, which lives
   only in its function's secrets.
2. A **device** runs the node, a service that connects out to the hub over HTTPS and waits. It checks the owner key's
   signature on every order and signs every answer with a key of its own.
3. A **member**, a person or an AI agent, has a login to the hub and holds no key. The owner's rule names the devices
   and the kinds of command (`info`, `exec`) each member may use.

**A rule that allows `exec` is root on the device.** Give it only to someone you would give a root shell there.

## Quick start: the owner

You need a Supabase account with the Supabase CLI, and a device: Linux with systemd, a Mac or a Windows PC.

1. Set up the hub as [docs/hub.md](docs/hub.md) says: a project, its migration, the function `hub` and two secrets.
   You end with your login and the hub link `https://<ref>.supabase.co#<publishable key>`.
2. Download `device-access` ([which file](docs/release.md#which-file)) and log in. `--password` reads the email and
   the password from stdin, one line each:
   ```sh
   device-access login --password 'https://<ref>.supabase.co#<publishable key>'
   device-access mfa enroll
   ```
3. Add a device. `add` prints one line; paste it on the device in a terminal, as a user who may `sudo`. It downloads
   the binary, checks its sha256 and installs the node as a service. Add `--os macos` for a Mac, or `--os windows`
   for a PC and paste the line in PowerShell run as Administrator.
   ```sh
   device-access add raspberry
   device-access devices
   ```
4. Run a command on it:
   ```sh
   device-access exec raspberry -- uname -a
   ```
5. Add a member, a person or an agent, and give them the hub link:
   ```sh
   device-access member add anna@example.invalid --devices raspberry --kinds info,exec
   device-access link
   ```
   For a new login, `member add` prints its password once, as the two lines `DEVICE_ACCESS_EMAIL=...` and
   `DEVICE_ACCESS_PASSWORD=...`.

## Quick start: a member or an agent

1. Download `device-access` ([which file](docs/release.md#which-file)).
2. A person logs in with the hub link from the owner; a browser opens for Google (`--password` for email and
   password):
   ```sh
   device-access login 'https://<ref>.supabase.co#<publishable key>'
   ```
   An agent gets three secrets in its environment instead: `DEVICE_ACCESS_HUB` (the hub link) and the two lines of
   `member add`.
3. See your devices, then run:
   ```sh
   device-access status
   device-access exec raspberry -- uname -a
   ```

## More

1. [How it works](docs/how-it-works.md): an order's life, and what the hub can and cannot do
2. [Reference](docs/reference.md): every command, the exit codes, the environment, the files, when something fails
3. [The hub](docs/hub.md): setting it up and running it
4. [For AI agents](.claude/skills/agent-to-device/SKILL.md)
5. [Security](SECURITY.md)
6. [Releases](https://github.com/litvak-daniil/agent-device-access/releases) and
   [which file to download](docs/release.md)
7. [Architecture](ARCHITECTURE.md), [the contract](CONTRACT.md), [contributing](CONTRIBUTING.md),
   [changelog](CHANGELOG.md), [license](LICENSE), [notices](NOTICE)
