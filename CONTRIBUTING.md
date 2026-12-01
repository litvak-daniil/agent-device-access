# Contributing

Issues and pull requests are welcome. A security problem goes to [`SECURITY.md`](SECURITY.md), never to a public
issue. Everyone here follows the [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## Before you start

1. Read the [README](README.md), [`ARCHITECTURE.md`](ARCHITECTURE.md) (which code does each step) and
   [`CONTRACT.md`](CONTRACT.md) (the wire and the files on the device; the code follows it).
2. For anything larger than a fix, open an issue first and say what changes for the owner, the users and the device.
3. A change to the wire or to the state on disk starts in `CONTRACT.md`, with a decision entry and its reason. A
   device installed from an older release must keep working, or the change says that it does not.

## Pull requests

1. One concern per pull request, with its tests and its docs.
2. A test that fails without the change. If no test is possible, say why.
3. Errors name what failed and stop; configuration is explicit ([`docs/reference.md`](docs/reference.md),
   "Configuration, all explicit").
4. Contributions are licensed under the Apache License 2.0 ([`LICENSE`](LICENSE), section 5); there is no CLA.

## Build

With Go 1.27:

    go build -o bin/device-access ./cmd/device-access

A release build: [`docs/release.md`](docs/release.md).

## Tests

CI ([`ci.yml`](.github/workflows/ci.yml)) runs these on every pull request; the Go tests also on macOS and Windows:

    gofmt -l .                                   # must print nothing
    go vet ./... && GOOS=linux GOARCH=arm64 go vet ./... && go test -race ./...   # ~3 min
    node --test supabase/functions/issuer/*.test.ts                              # Node 26
    uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest -q

The Go tests need no Keychain and no VM: the contract suite runs the node built from this tree against in-process
fakes of the gateways and relays (`internal/fakes`); `DEVICE_ACCESS_TEST_NODE=<binary> go test ./contract` runs it
against another build. `go test ./internal/issuervectors -update` rewrites
`supabase/functions/issuer/testdata/vectors.json` after a deliberate format change; the TypeScript must then match.

The VM tests are not in CI. They need the Lima VM `device-access-test` (the create command is in
`tests/flow/test_flow.py`), drive it as a Linux arm64 device, and stop it at the end. Say in the pull request which
ones you ran.

    uv run pytest -m flow tests/flow/test_flow.py --flow-run 1               # F1-F10, local fakes
    uv run pytest -m live tests/flow/test_flow.py --flow-run 1               # F1-F10, public gateways and relays
    uv run pytest -m quickstart tests/flow/test_quick_start.py --flow-run 1  # docs/reference.md's Quick start
    uv run pytest -m update tests/flow/test_update.py::test_update_from_release --flow-run 1   # U1-U6 from v0.7.0
    uv run pytest -m issuer tests/flow/test_issuer.py --flow-run 1           # I1-I9, see below

1. `--flow-run N` names the run's transcripts in `tests/flow/transcripts/<UTC date>/` (git ignores them); a rerun needs
   a new number. Every bundle is masked in them.
2. `live` publishes test records to the public gateways and relays: run it only when a change touches the board, the
   channel or the clock.
3. `test_update_from_old_layout` needs `--old-node`, a node of commit 16b7710, which is not in the public history:
   without it that test fails, so run the release variant above.

### The issuer test on a local Supabase

The issuer test runs against a project set up as [`supabase/README.md`](supabase/README.md) says, or against a local
stack: Supabase CLI 3.4 or later and Docker, from the repository root, in one shell. The variables the test reads are
in the docstring of `tests/flow/test_issuer.py`.

```sh
export SUPABASE_AUTH_EXTERNAL_GOOGLE_CLIENT_ID=local SUPABASE_AUTH_EXTERNAL_GOOGLE_SECRET=local  # any value
supabase start -x studio,realtime,storage-api,imgproxy,logflare,vector,supavisor,postgres-meta,mailpit
d=$(mktemp -d) && umask 077 && supabase status -o json > "$d/status.json"
python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["SECRET_KEY"])' "$d/status.json" > "$d/secret"
python3 -c 'import secrets; print(secrets.token_urlsafe(24))' > "$d/password"
email="owner-$(python3 -c 'import secrets; print(secrets.token_hex(4))')@example.com"
python3 -c 'import json,sys; print(json.dumps({"email": sys.argv[2], "password": open(sys.argv[1]).read().strip(), "email_confirm": True}))' "$d/password" "$email" | curl -fsS http://127.0.0.1:54321/auth/v1/admin/users -H "apikey: $(cat "$d/secret")" -H 'Content-Type: application/json' -d @- | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' > "$d/admin_id"
{ printf 'OWNER_SEED=%s\n' "$(python3 -c 'import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode())')"; printf 'ISSUER_ADMINS=%s\n' "$(cat "$d/admin_id")"; printf 'PKARR_GATEWAYS=%s\n' 'https://pkarr.pubky.app,https://relay.pkarr.org'; } > "$d/functions.env"
supabase functions serve --env-file "$d/functions.env" > "$d/serve.log" 2>&1 & serve=$!
until grep -q 'Serving functions' "$d/serve.log"; do sleep 1; done
DEVICE_ACCESS_ISSUER=http://127.0.0.1:54321 DEVICE_ACCESS_ISSUER_KEY="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["PUBLISHABLE_KEY"])' "$d/status.json")" DEVICE_ACCESS_TEST_SUPABASE_SECRET_FILE="$d/secret" DEVICE_ACCESS_TEST_ADMIN_EMAIL="$email" DEVICE_ACCESS_TEST_ADMIN_PASSWORD_FILE="$d/password" uv run pytest -m issuer tests/flow/test_issuer.py --flow-run 1
kill "$serve"; supabase stop
```

Each run makes an owner of its own with a fresh owner key; the function's log is `$d/serve.log`.

### The issuer's SQL on a local Supabase

With the local stack started, `supabase test db` runs the pgTAP scenarios of
[`supabase/tests/issuer_rules_test.sql`](supabase/tests/issuer_rules_test.sql) in one transaction and rolls it back.
Run `supabase db reset` first. Run it when a change touches `supabase/migrations/` or the function's calls to them; it is not in CI.

## What is tested where

1. **Go**, on Linux, macOS and Windows: every command in one process or as a child, against in-process fakes of the
   gateways, the relays and the issuer; nothing is installed.
2. **Smoke**, [`device-smoke.yml`](.github/workflows/device-smoke.yml): on a GitHub runner of each OS the machine is
   owner, user and device, the node installed as a real service, against the public gateways and relays. Its steps
   S1-S13 are in [`tests/smoke/device_smoke.py`](tests/smoke/device_smoke.py). It runs by hand and on a push to main
   that changes the Go code or `tests/smoke/`.
3. **VM**, `tests/flow`, by hand, Linux arm64 only (above). The [README](README.md)'s steps run in the smoke; the
   Quick start of `docs/reference.md` and [`docs/issuer.md`](docs/issuer.md) against a real Supabase run only here.

Not covered: the real issuer on any runner (it needs Docker and the VM); the macOS Keychain store and Windows'
`%AppData%` config dir in the smoke, which uses a file store; a device offline for over 2 hours
([`docs/reference.md`](docs/reference.md), "Known limits" 2); the browser's sign-in page.
