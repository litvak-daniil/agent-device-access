# Releases

A release is a tag `v<version>` of this repository. Pushing the tag runs
[release.yml](https://github.com/litvak-daniil/agent-device-access/blob/main/.github/workflows/release.yml): it
refuses a tag other than `ReleaseTag` in `cli/release.go` (the release `add` and `update` name by default), builds the
eight binaries below with Go 1.27.4, writes each one's `.sha256` in the format of `sha256sum`, attests their build
provenance, and publishes them with the third-party notices.

## Which file

Every binary plays every role: the owner, a member or agent, and the device. The newest release's are at
`https://github.com/litvak-daniil/agent-device-access/releases/latest/download/<file>`, each with its `.sha256`:

1. `device-access-darwin-arm64`: a Mac with Apple silicon.
2. `device-access-darwin-amd64`: an Intel Mac.
3. `device-access-windows-amd64.exe`: a Windows PC (x64).
4. `device-access-windows-arm64.exe`: Windows on Arm.
5. `device-access-linux-amd64`: Linux on x86-64.
6. `device-access-linux-arm64`: 64-bit ARM Linux, such as a Jetson or a Raspberry Pi with a 64-bit OS.
7. `device-access-linux-armv7`: a Raspberry Pi with a 32-bit OS.
8. `device-access-linux-armv6`: a Raspberry Pi 1 or Zero.

On a Mac with Apple silicon, for example:

    curl -fsSLo device-access https://github.com/litvak-daniil/agent-device-access/releases/latest/download/device-access-darwin-arm64
    chmod +x device-access && sudo mv device-access /usr/local/bin/

A device needs no download by hand: the line `add` prints fetches the right file and checks its sha256.

## Checking a download

Fetch the file and its `.sha256` under the release's name, and check before you rename it:

    f=device-access-darwin-arm64
    curl -fsSLO https://github.com/litvak-daniil/agent-device-access/releases/latest/download/$f
    curl -fsSLO https://github.com/litvak-daniil/agent-device-access/releases/latest/download/$f.sha256
    shasum -a 256 -c $f.sha256

On Linux the last line is `sha256sum -c $f.sha256`; on Windows, `(Get-FileHash <file>).Hash` is the same sha256 in
capitals. `OK` means the file is the one the release serves: it catches a broken or swapped download, not a release
that is not the project's build. `gh attestation verify $f -R litvak-daniil/agent-device-access` checks that GitHub's
release workflow built it.

## Without a binary from the release

`go build -o bin/device-access ./cmd/device-access` in a clone, with Go 1.27, reports its version as `dev` (the release
build sets it with `-X`). `add --download-url <URL> --sha256 <hex>` then points a device at a binary you serve
yourself.
