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

With Go 1.27 ([`docs/reference.md`](docs/reference.md), "Quick start"):

    go build -o bin/device-access ./cmd/device-access

A release build is described in [`docs/release.md`](docs/release.md).

## Tests

    go vet ./... && GOOS=linux GOARCH=arm64 go vet ./... && go test -race ./...   # unit, contract, process, CLI; ~3 min
    uv run ruff check tests && uv run ruff format --check tests && uv run mypy
    uv run pytest -m flow tests/flow/test_flow.py --flow-run 1            # F1-F10 on the Lima VM, local fakes
    uv run pytest -m live tests/flow/test_flow.py --flow-run 1            # the same against the public infrastructure
    uv run pytest -m quickstart tests/flow/test_quick_start.py --flow-run 1   # docs/reference.md's Quick start, two users
    uv run pytest -m update tests/flow/test_update.py --flow-run 1 --old-node <binary>   # U1-U6: update, rollback

The Go tests need no Keychain and no VM (they run on Linux too): the contract suite runs the node built from this tree
next to in-process fakes of the gateways and relays (`internal/fakes`); `DEVICE_ACCESS_TEST_NODE=<binary>` runs the
same suite against another node build. The VM tests need the Lima VM `device-access-test` (the create command is in
`tests/flow/test_flow.py`); they use a Keychain service `device-access-test-<random>`, delete it at the end, and
stop the VM. The live test publishes test records with random keys to the public gateways and relays.

The update test (`-m update`) updates the VM to a candidate built from this tree, rolls it back, updates it again and
tries a broken candidate, from two devices: one in the layout of the node of commit 16b7710
(`/usr/local/bin/device-access-node` and its unit) and one with the node of release v0.7.0. `--old-node` names that
old node: built for linux/arm64 from commit 16b7710 with `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath
-ldflags "-s -w -X main.nodeVersion=16b7710"`, so that `info` reports `16b7710` as on a device installed from that
commit. Without `--old-node` the old-layout test fails. Its owner's store is files in a config dir of its own
(`DEVICE_ACCESS_STORE=file`), never the Keychain.

The issuer function, as [`supabase/README.md`](supabase/README.md) gives it (Node 26):

    node --test supabase/functions/issuer/*.test.ts
    go test ./internal/issuervectors

`go test ./internal/issuervectors -update` rewrites `supabase/functions/issuer/testdata/vectors.json` after a
deliberate format change; the TypeScript must then match it.

1. Every pull request must pass the Go commands and `node --test`; CI runs them
   ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)), plus `gofmt -l .`, which must print nothing.
2. The Python commands check the VM tests themselves (`tests/`); run them when you change `tests/`.
3. The VM tests (`flow`, `live`, `quickstart`, `update`, and `issuer` from `pyproject.toml`) need the Lima VM
   `device-access-test` (above); the `issuer` test also needs a Supabase test project of your own, or the local
   stack below (its variables are in `tests/flow/test_issuer.py`). They are not run in CI. The `live` test publishes
   test records to the public gateways and relays: run it only when a change touches the board, the channel or the
   clock, and say in the pull request which VM tests you ran.

### The issuer test on a local Supabase

Supabase CLI 3.4 or later and Docker; from the repository root, in one shell. The stack runs only what the issuer
uses (Postgres, Auth, PostgREST, the gateway, the Edge Runtime) and applies `supabase/migrations/`. The local Edge
Runtime gives the function `SUPABASE_URL` and `SUPABASE_SECRET_KEYS` (`{"default": <the stack's secret key>}`)
itself, so the env file holds only the three secrets of `supabase/README.md`. `config.toml` reads the Google client
from the shell: any value starts the stack, and Google sign-in itself does not work locally (`login --password` does).

```sh
export SUPABASE_AUTH_EXTERNAL_GOOGLE_CLIENT_ID=local SUPABASE_AUTH_EXTERNAL_GOOGLE_SECRET=local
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

`supabase stop` keeps the database for the next `supabase start` (`supabase db reset` empties it), so each run makes
an owner of its own, with a fresh owner key. The function's log (one line per call, with the caller's `aal`) is
`$d/serve.log`.
