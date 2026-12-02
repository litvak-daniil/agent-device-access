# Releases

A release is a tag `v<version>` of this repository; `add` names it by default through one constant, `ReleaseTag` in
`cli/release.go`. Pushing the tag runs
[release.yml](https://github.com/litvak-daniil/agent-device-access/blob/main/.github/workflows/release.yml): it
refuses a tag other than `ReleaseTag`, builds the eight binaries below with Go 1.27.4 on GitHub's runner, writes each
one's `.sha256` in the format of `sha256sum` (`<64 hex>  <file>`; `shasum -a 256` on macOS writes the same) and
publishes the release with the third-party notices.

## Which file

Every binary plays every role (the owner, a user, a device). The newest release's are at
`https://github.com/litvak-daniil/agent-device-access/releases/latest/download/<file>`, each with its `.sha256`:

1. `device-access-darwin-arm64`: a Mac with Apple silicon.
2. `device-access-darwin-amd64`: an Intel Mac.
3. `device-access-windows-amd64.exe`: a Windows PC (x64).
4. `device-access-windows-arm64.exe`: Windows on Arm.
5. `device-access-linux-amd64`: Linux on x86-64.
6. `device-access-linux-arm64`: 64-bit ARM Linux, such as a Jetson or a Raspberry Pi with a 64-bit OS.
7. `device-access-linux-armv7`: a Raspberry Pi with a 32-bit OS.
8. `device-access-linux-armv6`: a Raspberry Pi 1 or Zero (ARMv6).

On Windows, the [Quick start](reference.md#quick-start-one-device-two-users) has a PowerShell line that downloads the
`.exe` and checks its sha256.

## Checking a download

To check a download against the sha256 the release serves, fetch the file and its `.sha256` under the release's name
and check before you rename it:

    f=device-access-darwin-arm64
    curl -fsSLO https://github.com/litvak-daniil/agent-device-access/releases/latest/download/$f
    curl -fsSLO https://github.com/litvak-daniil/agent-device-access/releases/latest/download/$f.sha256
    shasum -a 256 -c $f.sha256

On Linux the last line is `sha256sum -c $f.sha256`. On Windows, `(Get-FileHash <file>).Hash` is the same sha256 in
capitals (PowerShell's `-eq` ignores the case). `OK` means the file is the one the release serves: it catches a broken
or swapped download, not a release that is not your build.

The release serves its files as assets, at
`https://github.com/litvak-daniil/agent-device-access/releases/download/v0.11.0/<file>`, and the newest release's at
`https://github.com/litvak-daniil/agent-device-access/releases/latest/download/<file>`; GitHub answers these URLs with
a 302 to its asset host, which `curl -L` and `add` follow. `add` names `device-access-<os>-<arch>` of its own release
there and reads each `.sha256` for the one line, which checks that sha256 on the device before anything runs. To pin
your own build, give `add --sha256` of the binary you built. The two short lines trust the HTTPS server alone.

## Without a binary from the release

`go install github.com/litvak-daniil/agent-device-access/cmd/device-access@v0.11.0`
on any machine with Go 1.27.4 (it reports its version as `dev`: the release build sets it with `-X`), or
`go build ./cmd/device-access` in a clone; `add --download-url` and `--sha256` then
point a device at a binary you serve yourself.
