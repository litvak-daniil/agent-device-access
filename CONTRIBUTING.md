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
stop the VM. The live test publishes test records with random keys to the public gateways and relays. A run's
transcript is never overwritten: a rerun needs a new `--flow-run` number, and a failed run's files stay as evidence.
Every bundle a VM test prints is masked in its transcript by its exact value, and the files are read back for it.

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

Each step is one command; run them in order in one shell.

1. Google's client for `config.toml` (any value):

   ```sh
   export SUPABASE_AUTH_EXTERNAL_GOOGLE_CLIENT_ID=local SUPABASE_AUTH_EXTERNAL_GOOGLE_SECRET=local
   ```

2. Start the stack:

   ```sh
   supabase start -x studio,realtime,storage-api,imgproxy,logflare,vector,supavisor,postgres-meta,mailpit
   ```

3. Make a private folder for this run and put the stack's keys in it (`$d` stays set in this shell until the last step):

   ```sh
   d=$(mktemp -d) && umask 077 && supabase status -o json > "$d/status.json"
   ```

4. The stack's secret key:

   ```sh
   python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["SECRET_KEY"])' "$d/status.json" > "$d/secret"
   ```

5. A password for the test owner:

   ```sh
   python3 -c 'import secrets; print(secrets.token_urlsafe(24))' > "$d/password"
   ```

6. The test owner's email:

   ```sh
   email="owner-$(python3 -c 'import secrets; print(secrets.token_hex(4))')@example.com"
   ```

7. Create the owner in Auth and keep its id:

   ```sh
   python3 -c 'import json,sys; print(json.dumps({"email": sys.argv[2], "password": open(sys.argv[1]).read().strip(), "email_confirm": True}))' "$d/password" "$email" | curl -fsS http://127.0.0.1:54321/auth/v1/admin/users -H "apikey: $(cat "$d/secret")" -H 'Content-Type: application/json' -d @- | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' > "$d/admin_id"
   ```

8. The function's env file (owner seed, admins, gateways):

   ```sh
   { printf 'OWNER_SEED=%s\n' "$(python3 -c 'import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode())')"; printf 'ISSUER_ADMINS=%s\n' "$(cat "$d/admin_id")"; printf 'PKARR_GATEWAYS=%s\n' 'https://pkarr.pubky.app,https://relay.pkarr.org'; } > "$d/functions.env"
   ```

9. Serve the function in the background:

   ```sh
   supabase functions serve --env-file "$d/functions.env" > "$d/serve.log" 2>&1 & serve=$!
   ```

10. Wait until it serves:

   ```sh
   until grep -q 'Serving functions' "$d/serve.log"; do sleep 1; done
   ```

11. Run the test:

   ```sh
   DEVICE_ACCESS_ISSUER=http://127.0.0.1:54321 DEVICE_ACCESS_ISSUER_KEY="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["PUBLISHABLE_KEY"])' "$d/status.json")" DEVICE_ACCESS_TEST_SUPABASE_SECRET_FILE="$d/secret" DEVICE_ACCESS_TEST_ADMIN_EMAIL="$email" DEVICE_ACCESS_TEST_ADMIN_PASSWORD_FILE="$d/password" uv run pytest -m issuer tests/flow/test_issuer.py --flow-run 1
   ```

12. Stop the function and the stack:

   ```sh
   kill "$serve"; supabase stop
   ```

`supabase stop` keeps the database for the next `supabase start` (`supabase db reset` empties it), so each run makes
an owner of its own, with a fresh owner key. The function's log (one line per call, with the caller's `aal`) is
`$d/serve.log`.

### The issuer's SQL on a local Supabase

The function's tests run against an in-memory fake of the SQL functions; their real semantics (the grant against the
rule and at the cap, the revoke limits, member remove and its room in the owner record, a narrowed rule, a member whose
Auth user was deleted, the devices' keys and count) are pgTAP scenarios in
[`supabase/tests/issuer_rules_test.sql`](supabase/tests/issuer_rules_test.sql). With the local stack of the section
above started (`supabase start ...`; `supabase db reset` first applies every migration to an empty database):

    supabase test db

It runs the file in one transaction and rolls it back, so the database keeps what it held. Run it when a change
touches `supabase/migrations/` or the function's calls to it. Not in CI (the Docker stack, see "Not covered" 23).

## What is tested where

Three kinds of test, and a scenario counts as tested on an OS only by the kind that runs on that OS:

1. **Go**: `go test ./...` on Linux (with `-race`), macOS and Windows ([`ci.yml`](.github/workflows/ci.yml)). The
   owner's, the user's and the device's commands run in one process or as a child, against in-process fakes of the
   gateways, the relays and the issuer; nothing is installed.
2. **Smoke**: [`device-smoke.yml`](.github/workflows/device-smoke.yml) runs
   [`tests/smoke/device_smoke.py`](tests/smoke/device_smoke.py) on a GitHub runner of each OS, where the machine is
   owner, user and device at once and the device is installed as a real service (systemd, launchd, Windows service).
   It talks to the public gateways and relays. Steps S1-S13 are in that file's docstring. It runs by hand and on a
   push to main that changes `node/`, `cli/`, `cmd/`, a package they import (`wire/`, `pkarr/`, `records/`, `nostr/`,
   `envelope/`, `keys/`, `channel/`, `shortcode/`, `clock/`, `internal/`), `go.mod`, `go.sum` or `tests/smoke/`. Its parsing of the CLI's output is tested
   without a device in [`tests/smoke/test_device_smoke.py`](tests/smoke/test_device_smoke.py) (`uv run pytest`).
3. **VM**: `tests/flow`, Linux arm64 only, by hand (above). F1-F10 and the quick start are `test_flow.py` and
   `test_quick_start.py`, I1-I9 `test_issuer.py` (a real Supabase), U1-U6 `test_update.py` (the layout of 16b7710).

Each command, by the side it runs on. "Go" means all three OS, "smoke" all three runners, unless the line says
otherwise; "gap" means no test on that OS.

Owner, local mode:

1. `init`: Go [`contract/cli_test.go:268`](contract/cli_test.go); smoke S9.
2. `add` (one line, short lines, the join): Go `contract/cli_test.go:235`, `:314`, [`cli/lines_test.go:67`](cli/lines_test.go)
   (the line of each OS), [`cli/release_test.go:75`](cli/release_test.go); smoke S1, S2 (the line run as a person runs
   it: sh, PowerShell as Administrator); VM F1, F2.
3. `enroll`: Go `contract/cli_test.go:436`; smoke gap (`add` always sees the join there); VM gap.
4. `pass` with `--kinds` and `--days`: Go `contract/cli_test.go:268`; smoke S4 reads the kinds and the expiry from the
   bundle, S11 uses a pass of kind info.
5. `devices`: Go `contract/cli_test.go:235`; smoke S10, S13; VM F2.
6. `revoke`: Go `contract/cli_test.go:475` (a fake device, seconds), [`cli/import_test.go:77`](cli/import_test.go); smoke
   S12 (a real device refuses the pass within 6 minutes, the documented 5 and a minute of the gateways); VM F8, I6.
7. `remove`: Go gap for the local mode (`cli/member_flow_test.go:329` is the issuer mode); smoke S13 and
   `tests/smoke/test_device_smoke.py` (the device keeps running, a pass granted before still works).

Owner and member, issuer mode (`member`, `link`, `import`, and `add`, `pass`, `revoke`, `remove` through the issuer):

8. Go against a fake issuer: [`cli/member_flow_test.go:248`](cli/member_flow_test.go) (`member`), `:311` (what member
   remove says), `:41` (`link`), `cli/import_test.go:22` (`import`), `cli/member_flow_test.go:369` (`remove`). The
   issuer's SQL functions on a real Postgres: `supabase/tests/issuer_rules_test.sql` (below). Against a real Supabase:
   VM I1-I9 only, so on Linux only. Smoke: none, see "Not covered".

User:

9. `use`, `status`, `info`, `exec`: Go `contract/cli_test.go:235`, `:390` (a refused kind, a timeout, a long answer,
   relays down); smoke S4 and S11, where the user has a config dir of its own, no owner key and no known device; VM
   F3-F5.
10. `exec`'s output, stderr merged in, exit code and refusal (255): Go `contract/cli_test.go:235`, `:390` (the shell of
    each OS, `shell_unix_test.go`, `shell_windows_test.go`); smoke S11 (exit 3, both streams, "kind not in token").
11. `update` and `rollback`: Go [`cli/update_test.go:148`](cli/update_test.go), `:245`; smoke S6, S7 on all three; VM
    U2-U5, also from 16b7710 and v0.7.0.
12. `login`, `mfa enroll`, `logout`, `request`, the renewal and the check before an order: Go against a fake issuer
    ([`cli/login_test.go:143`](cli/login_test.go), `:192`, [`cli/logout_test.go:53`](cli/logout_test.go),
    `cli/issuer_test.go:950`, [`cli/renewal_test.go:328`](cli/renewal_test.go), `:514` (a revoked pass replaced by the
    narrowed rule), `:550` (a device paired again)); real Supabase: VM I2-I8. The browser's Google or GitHub page is
    tested nowhere (the callback is: `cli/login_test.go:69`).

Device (as root or Administrator):

13. `join`: Go [`node/install_test.go:56`](node/install_test.go) and the service definition of each OS
    (`node/install_linux_test.go:12`, `install_darwin_test.go:17`, `install_windows_test.go:37`); smoke S2 installs it.
14. `check`: Go gap (it needs an installed service); smoke S3, and after each of S6, S7, S8; VM F2.
15. `run` (the node): Go [`contract/contract_test.go:48`](contract/contract_test.go) and `contract/process_test.go`
    (the built binary's `run`, killed and restarted); smoke: the service runs it in every step; VM F4-F7, F10.
16. `upgrade` and `upgrade --rollback`, from `update` and `rollback`: Go
    [`node/upgrade_test.go:36`](node/upgrade_test.go), [`node/snapshot_test.go:137`](node/snapshot_test.go); smoke S6,
    S7, and S8 (a broken candidate rolls back by itself) on all three, the candidate being
    [`tests/smoke/broken_candidate`](tests/smoke/broken_candidate) for each OS; VM U5, Linux only.
17. `uninstall --purge`: Go `node/install_test.go:169` (the paths); smoke S5 (the service manager and every path);
    VM F9, U6.
18. `version`: Go [`cli/dispatch_test.go:41`](cli/dispatch_test.go); smoke S6, S7, S8 compare it with `info`.

Scenarios of the docs:

19. README "Owner" 1-4 (add, pass, use it, revoke) and "Agent" (`DEVICE_ACCESS_BUNDLE`): the smoke's S9-S13 are these
    steps on each OS; the quick start (`docs/reference.md`) is read and run by the VM test only.
20. README "Lab member" and `docs/issuer.md`: Go with a fake issuer; the real one in the VM only.
21. README "Update a device" and `docs/reference.md` "Updating and rolling back": smoke S6-S8; the layout
    of 16b7710 (item 7 there) is VM only.
22. The README's Download lines fetch a published release, so no test runs them before a release exists.

Not covered:

23. The issuer on a runner. Rejected for now: `supabase start` runs a Docker stack of several images and `test_issuer.py` is built
    on the VM and the public gateways, so it needs a rewrite to run without a device; the client against a fake issuer
    runs on all three OS (item 8, 12), and the real Supabase runs by hand on Linux. Revisit when a change to
    `supabase/migrations/` or the function ships without a VM run of I1-I9.
24. A smoke run uses a file store and sets `XDG_CONFIG_HOME`, so the macOS Keychain store
    (`cli/keychain_darwin_test.go`, Go on macOS) and Windows' default `%AppData%` config dir are not exercised by it.
25. The device record of a node offline for 2 hours (`docs/reference.md`, "Known limits" 2): a smoke would wait 2 hours.
