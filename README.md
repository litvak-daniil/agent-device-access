# agent-device-access

Run commands on your own computers from anywhere, for you and your AI agents.
No VPN, no open ports, no server of ours in between.

<!-- demo video: added after review -->

## Use it

The owner sent you a sign-in link.

1. **Download** `device-access`:
   ```sh
   # macOS
   f=device-access-darwin-$(uname -m | sed s/x86_64/amd64/); u=https://github.com/litvak-daniil/agent-device-access/releases/latest/download/$f; curl -fsSLO $u -O $u.sha256 && shasum -a 256 -c $f.sha256 && chmod +x $f && mv $f device-access && ./device-access version
   ```
   ```sh
   # Linux
   f=device-access-linux-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/; s/armv[78]l/armv7/; s/armv6l/armv6/'); u=https://github.com/litvak-daniil/agent-device-access/releases/latest/download/$f; curl -fsSLO $u -O $u.sha256 && sha256sum -c $f.sha256 && chmod +x $f && mv $f device-access && ./device-access version
   ```
   ```powershell
   # Windows, in PowerShell
   $f="device-access-windows-$($env:PROCESSOR_ARCHITECTURE.ToLower()).exe"; $u="https://github.com/litvak-daniil/agent-device-access/releases/latest/download/$f"; curl.exe -fsSLO $u -O "$u.sha256"; if ($LASTEXITCODE -eq 0 -and (Get-FileHash $f).Hash -eq (Get-Content "$f.sha256").Split(' ')[0]) { Move-Item -Force $f device-access.exe; .\device-access.exe version } else { "not kept: no download, or its sha256 differs" }
   ```
   Then put it on your PATH: `sudo mv device-access /usr/local/bin/` (macOS, Linux). On Windows run `.\device-access.exe`
   wherever this document says `device-access`.
2. **Sign in.** A browser opens: use the Google account the owner added.
   ```sh
   device-access login '<link from the owner>'
   ```
3. **Run** a command on one of the owner's computers. `device-access devices` lists their names.
   ```sh
   device-access exec jetson-1 -- uname -a
   ```

`device-access logout` signs you out and forgets this computer's passes and keys.

## Set it up

The owner downloads `device-access` as in "Use it" step 1.

1. **Add a computer.** On your computer, `add` prints one line; paste it in a terminal on the new device, as a user who may `sudo`.
   `jetson-1` is a name you choose.
   A Mac needs `--os macos`. A Windows PC needs `--os windows` and PowerShell run as Administrator.
   ```sh
   device-access add jetson-1
   ```
2. **Let someone in.** `pass` prints a bundle for one person or agent: a secret like an API key.
   **A pass with `exec` is root on that computer.** Keep `--days` short.
   ```sh
   device-access pass claude --devices jetson-1 --days 1
   # they run: DEVICE_ACCESS_BUNDLE=<bundle> device-access exec jetson-1 -- uname -a
   ```
   Give an agent the bundle as `DEVICE_ACCESS_BUNDLE` and tell it: "Install agent-device-access and use the bundle
   in DEVICE_ACCESS_BUNDLE to run `uname -a` on jetson-1."
   For a group with Google sign-in, set up an [issuer](docs/issuer.md) once, then:
   ```sh
   device-access member add anna@example.com
   device-access link   # the sign-in link to send them
   ```
3. **Take it back.** Computers refuse the pass within 5 minutes.
   ```sh
   device-access revoke <pass id>   # pass printed this line
   device-access member remove anna@example.com
   ```

## How it works

```mermaid
flowchart LR
    C["The device: checks the pass, runs the command"] -->|"1 signs its entry: my relays"| B[("Board: a public phone book")]
    C -->|"2 connects out, waits"| R(("Public relays"))
    Y["You or your agent, with a pass the owner signed"] -->|"3 looks up the relays"| B
    Y -->|"4 sealed command in, sealed answer back"| R
```

Every arrow is an outgoing connection: nobody connects to the device. [Step by step](docs/how-it-works.md).

## More

1. [How it works](docs/how-it-works.md)
2. [Reference](docs/reference.md): every command, updating a device
3. [A group with an issuer](docs/issuer.md)
4. [For AI agents](.claude/skills/agent-to-device/SKILL.md)
5. [Security](SECURITY.md)
6. [Releases](https://github.com/litvak-daniil/agent-device-access/releases) and [checking a binary](docs/release.md)
7. [Contributing](CONTRIBUTING.md), [changelog](CHANGELOG.md), [license](LICENSE), [notices](NOTICE)
