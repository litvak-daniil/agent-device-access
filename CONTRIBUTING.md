# Contributing

Issues and pull requests are welcome. A security problem goes to [`SECURITY.md`](SECURITY.md), never to a public
issue. Everyone here follows the [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## Before you start

1. Read the [README](README.md), [`ARCHITECTURE.md`](ARCHITECTURE.md) (the modules and the code of each step) and
   [`CONTRACT.md`](CONTRACT.md) (the wire, the hub's tables and the files on the device; the code follows it).
2. For anything larger than a fix, open an issue first and say what changes for the owner, the members, the hub and
   the device.
3. A change to the wire, the hub's tables or the state on disk starts in `CONTRACT.md`. A device installed from an
   older release must keep working, or the change says that it does not.

## Pull requests

1. One concern per pull request, with its tests and its docs.
2. A test that fails without the change. If no test is possible, say why.
3. Errors name what failed and stop; configuration is explicit ([`docs/reference.md`](docs/reference.md),
   "Environment").
4. Contributions are licensed under the Apache License 2.0 ([`LICENSE`](LICENSE), section 5); there is no CLA.

## Build

With Go 1.27: `go build -o bin/device-access ./cmd/device-access`. A release build:
[`docs/release.md`](docs/release.md).

## Tests

CI ([`ci.yml`](.github/workflows/ci.yml)) runs these on every pull request; the Go tests also on macOS and Windows:

    gofmt -l .                                   # must print nothing
    go vet ./... && GOOS=linux GOARCH=arm64 go vet ./... && go test -race ./...
    node --test supabase/functions/hub/*.test.ts                                  # Node 26
    uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest -q

The Go tests need no Supabase and no VM: the CLI and the node run against fake hubs in-process. On macOS one test
writes and deletes items of a Keychain service of its own. `go test ./internal/archdoc` checks that every link and
function `ARCHITECTURE.md` names exists.

### The hub on a local Supabase

With the Supabase CLI 3.4 or later and Docker, from the repository root. `config.toml` reads a Google client from the
environment; any value serves a local stack.

    export SUPABASE_AUTH_EXTERNAL_GOOGLE_CLIENT_ID=local SUPABASE_AUTH_EXTERNAL_GOOGLE_SECRET=local
    supabase start
    supabase db reset
    supabase test db                                                  # pgTAP: supabase/tests/hub_test.sql
    uv run python supabase/tests/hub_live.py <state dir outside the repository>

`hub_live.py` calls every route, RPC and the Realtime doorbell as the owner, a member and a device; its docstring
says what it keeps in the state dir and how it starts `supabase functions serve`. Run both when a change touches
`supabase/`; they are not in CI.

### Tests on a VM and on real devices

The tests in `tests/flow` drive a Lima VM as a Linux device and are deselected by default: `pyproject.toml` lists
their markers, each with the command that runs it. The device smoke
([`device-smoke.yml`](.github/workflows/device-smoke.yml), its steps in
[`tests/smoke/device_smoke.py`](tests/smoke/device_smoke.py)) installs the node as a real service on a GitHub runner of
each OS. Say in the pull request which of these you ran.
