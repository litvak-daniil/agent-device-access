# Contributing

Issues and pull requests are welcome. A security problem goes to [`SECURITY.md`](SECURITY.md), never to a public
issue. Everyone here follows the [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## Before you start

1. Read [`README.md`](README.md), [`ARCHITECTURE.md`](ARCHITECTURE.md) (which code does each step) and
   [`CONTRACT.md`](CONTRACT.md). The contract is the wire format and the files on the device; the code follows it.
2. For anything larger than a fix, open an issue first and say what changes for the owner, the users and the device.
3. A change to the wire or to the state on disk starts in `CONTRACT.md`: the new text, marked as such, and a decision
   entry with its reason (the list "Decisions" at the end). A device installed from an older build must keep working,
   or the change says that it does not.

## Pull requests

1. One concern per pull request: one fix or one feature, with its tests and its docs. Unrelated clean-ups go in their
   own pull request.
2. Tests first: a test that fails without the change (the bug, or the new behaviour), then the change that makes it
   pass. A pull request without a test says why none is possible.
3. Errors name what failed and stop; nothing is skipped or worked around silently. Configuration is explicit (see
   [`docs/reference.md`](docs/reference.md), "Configuration, all explicit").
4. By submitting a contribution you agree that it is licensed under the Apache License 2.0, as section 5 of
   [`LICENSE`](LICENSE) says; there is no CLA.

## Build

With Go 1.27 (README "Quick start"):

    go build -o bin/device-access ./cmd/device-access

A release build is described in [`docs/release.md`](docs/release.md).

## Tests

    go vet ./... && GOOS=linux GOARCH=arm64 go vet ./... && go test -race ./...   # unit, contract, process, CLI; ~3 min
    uv run ruff check tests && uv run ruff format --check tests && uv run mypy
    uv run pytest -m flow tests/flow/test_flow.py --flow-run 1            # F1-F10 on the Lima VM, local fakes
    uv run pytest -m live tests/flow/test_flow.py --flow-run 1            # the same against the public infrastructure
    uv run pytest -m quickstart tests/flow/test_quick_start.py --flow-run 1   # README's Quick start, two users

The Go tests need no Keychain and no VM (they run on Linux too): the contract suite runs the node built from this tree
next to in-process fakes of the gateways and relays (`internal/fakes`); `DEVICE_ACCESS_TEST_NODE=<binary>` runs the
same suite against another node build. The VM tests need the Lima VM `device-access-test` (the create command is in
`tests/flow/test_flow.py`); they use a Keychain service `device-access-test-<random>`, delete it at the end, and
stop the VM. The live test publishes test records with random keys to the public gateways and relays.

The issuer function, as [`supabase/README.md`](supabase/README.md) gives it (Node 26):

    node --test supabase/functions/issuer/*.test.ts
    go test ./internal/issuervectors

`go test ./internal/issuervectors -update` rewrites `supabase/functions/issuer/testdata/vectors.json` after a
deliberate format change; the TypeScript must then match it.

1. Every pull request must pass the Go commands and `node --test`; CI runs them
   ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)), plus `gofmt -l .`, which must print nothing.
2. The Python commands check the VM tests themselves (`tests/`); run them when you change `tests/`.
3. The VM tests (`flow`, `live`, `quickstart`, and `issuer` from `pyproject.toml`) need the Lima VM
   `device-access-test` (above); the `issuer` test also needs a Supabase test project of your own (its
   variables are in `tests/flow/test_issuer.py`). They are not run in CI. The `live` test publishes test records to
   the public gateways and relays: run it only when a change touches the board, the channel or the clock, and say
   in the pull request which VM tests you ran.
