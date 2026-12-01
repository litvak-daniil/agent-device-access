# Release build

A release is a tag `v<version>` of this repository; `add` names it by default through one constant, `ReleaseTag` in
`cli/release.go`, which a new release changes together with the version in the commands below. Pushing the tag runs
[`.github/workflows/release.yml`](../.github/workflows/release.yml): it refuses a tag other than `ReleaseTag`, runs the
commands below on GitHub's runner, attests the build provenance of each file and publishes the release. The build uses
`GOTOOLCHAIN=go1.27.4` (the `toolchain` line of `go.mod` is only a minimum: a newer local Go would build with itself),
`CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false` and the tag as the version,
`-X github.com/litvak-daniil/agent-device-access/node.Version=v0.9.0`, so the same commit gives the same bytes on any
machine: run the commands yourself and compare the sha256 with the release's. Eight binaries, each of which plays
every role (the owner, a user, a device): four for Linux (`armv7` and `armv6` are 32-bit ARM, `GOARM=7` and
`GOARM=6`, the latter for a Raspberry Pi Zero or 1), two for macOS (Apple silicon and Intel) and two for Windows;
each with its `.sha256` in the format of `sha256sum` (`<64 hex>  <file>`; `shasum -a 256` on macOS writes the same),
and the third-party notices:

    GOTOOLCHAIN=go1.27.4 CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "-s -w -X github.com/litvak-daniil/agent-device-access/node.Version=v0.9.0" -o dist/device-access-linux-amd64 ./cmd/device-access
    GOTOOLCHAIN=go1.27.4 CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags "-s -w -X github.com/litvak-daniil/agent-device-access/node.Version=v0.9.0" -o dist/device-access-linux-arm64 ./cmd/device-access
    GOTOOLCHAIN=go1.27.4 CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -buildvcs=false -ldflags "-s -w -X github.com/litvak-daniil/agent-device-access/node.Version=v0.9.0" -o dist/device-access-linux-armv7 ./cmd/device-access
    GOTOOLCHAIN=go1.27.4 CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=6 go build -trimpath -buildvcs=false -ldflags "-s -w -X github.com/litvak-daniil/agent-device-access/node.Version=v0.9.0" -o dist/device-access-linux-armv6 ./cmd/device-access
    GOTOOLCHAIN=go1.27.4 CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags "-s -w -X github.com/litvak-daniil/agent-device-access/node.Version=v0.9.0" -o dist/device-access-darwin-arm64 ./cmd/device-access
    GOTOOLCHAIN=go1.27.4 CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "-s -w -X github.com/litvak-daniil/agent-device-access/node.Version=v0.9.0" -o dist/device-access-darwin-amd64 ./cmd/device-access
    GOTOOLCHAIN=go1.27.4 CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "-s -w -X github.com/litvak-daniil/agent-device-access/node.Version=v0.9.0" -o dist/device-access-windows-amd64.exe ./cmd/device-access
    GOTOOLCHAIN=go1.27.4 CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags "-s -w -X github.com/litvak-daniil/agent-device-access/node.Version=v0.9.0" -o dist/device-access-windows-arm64.exe ./cmd/device-access
    (cd dist && for f in device-access-linux-amd64 device-access-linux-arm64 device-access-linux-armv7 device-access-linux-armv6 device-access-darwin-arm64 device-access-darwin-amd64 device-access-windows-amd64.exe device-access-windows-arm64.exe; do shasum -a 256 "$f" > "$f.sha256"; done) && cp NOTICE dist/THIRD_PARTY_NOTICES.txt

## Which file

Every binary plays every role. The newest release's are at
`https://github.com/litvak-daniil/agent-device-access/releases/latest/download/<file>`, each with its `.sha256`:

1. `device-access-darwin-arm64`: a Mac with Apple silicon.
2. `device-access-darwin-amd64`: an Intel Mac.
3. `device-access-windows-amd64.exe`: a Windows PC (x64).
4. `device-access-windows-arm64.exe`: Windows on Arm.
5. `device-access-linux-amd64`: Linux on x86-64.
6. `device-access-linux-arm64`: 64-bit ARM Linux, such as a Jetson or a Raspberry Pi with a 64-bit OS.
7. `device-access-linux-armv7`: a Raspberry Pi with a 32-bit OS.
8. `device-access-linux-armv6`: a Raspberry Pi 1 or Zero (ARMv6).

## Checking a downloaded binary

On Windows, `(Get-FileHash <file>).Hash` is the same sha256 in capitals (PowerShell's `-eq` ignores the case), and
`gh attestation verify` works there as below.

The release serves the seventeen files and the provenance bundle `device-access-v0.9.0.intoto.jsonl` as its assets, at
`https://github.com/litvak-daniil/agent-device-access/releases/download/v0.9.0/<file>`, and the newest release's at
`https://github.com/litvak-daniil/agent-device-access/releases/latest/download/<file>` (the README's download
lines); GitHub answers these URLs with a 302 to its asset host, which `curl -L` and `add` follow. `add` names
`device-access-<os>-<arch>` of its own release there and reads each `.sha256` for the one line, which checks that
sha256 on the device before anything runs. That sha256 is the one the release serves: it catches a download other
than the file `add` was told about, not a release that is not your build; to pin your own build, give
`add --sha256` of the binary you built. The two short lines trust the HTTPS server alone. To check that a downloaded
file was built by this repository's workflow from the tagged commit:
`gh attestation verify device-access-linux-arm64 -R litvak-daniil/agent-device-access` (online), or with the bundle
from the release, `--bundle device-access-v0.9.0.intoto.jsonl`.

## Without a binary from the release

`go install github.com/litvak-daniil/agent-device-access/cmd/device-access@v0.9.0`
on any machine with Go 1.27.4 (it reports its version as `dev`: the release build sets it with `-X`), or
`go build ./cmd/device-access` in a clone; `add --download-url` and `--sha256` then
point a device at a binary you serve yourself.
