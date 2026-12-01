---
module: cli
serves: [add-device, grant-pass-locally, request-pass, run-command, revoke-pass, import-owner-key, hand-colleague-kit]
external: [supabase]
probes: [supabase-capability, supabase-data, wire-contract-seam]
---
# cli

Status: draft of 2026-11-29, code at 5922864. Package `cli/`: the owner's and the users' commands of the one binary
(CONTRACT.md D9) and their secret store. Contracts C1, C3, C4 of [`SYSTEM.md`](../SYSTEM.md).

> Signs or obtains passes for the owner, keeps each user's key and pass, and sends one order and checks its answer.

## Business rules

1. In local mode the owner key signs only on the owner's machine; in issuer mode it is never read there.
   Kind: policy. Example: `grant-pass-locally` 3, `import-owner-key` 7.
   Check: `go test ./cli -run 'TestTheLocalModeKeepsTheOwnerKey|TestImportSendsTheMacsLedgerAndNeverReadsTheOwnerKey'`.
2. In issuer mode a user's key is made on her machine and only its public key leaves it.
   Kind: invariant. Example: `request-pass` 2, `request-pass` 3.
   Check: `go test ./cli -run TestARequestInsideTheRuleIsKeptAsTheDefaultUser`; live I2 (no seed in any row).
3. An answer counts only when the node key the pass names signed it for this order and this device.
   Kind: invariant. Example: `run-command` 10, `run-command` 10a.
   Check: `go test ./contract -run TestOrdersAndTheirRefusals`.
4. A revocation is stored before it is published, and the same revoke run again publishes it once more.
   Kind: eventual. Example: `revoke-pass` 4, `revoke-pass` 5a. Check: `go test ./contract -run TestRevokeAndTheBoard`.
5. The owner's machine writes no owner record over one it did not publish. Kind: policy. Example: `revoke-pass` 3c.
   Check: `go test ./cli -run TestTheLocalRevokeRefusesAnOwnerRecordItDidNotPublish`; the case where no gateway
   answers the read is not checked and lets the write go ([`OPEN.md`](../OPEN.md) item 2).
6. A device is pinned only from enrollment records that agree, under an invite that has not expired.
   Kind: invariant. Example: `add-device` 7, `add-device` 7a.
   Check: `go test ./contract -run TestEnrollRefusesWhatItCannotTrust`.
7. Text from the issuer and the gateways reaches the terminal without control characters. Kind: policy.
   Example: `revoke-pass` 1a. Check: `go test ./cli -run TestAnIssuerErrorReachesTheTerminalWithoutItsEscapes`;
   four fields still print unfiltered ([`OPEN.md`](../OPEN.md) item 6).

## Today and target

1. Today: two modes chosen by `DEVICE_ACCESS_ISSUER` alone (`cli/issuer.go:51`): local (owner key in the store) and
   issuer (every owner signing through the issuer). Both at 5922864.
2. Target: the rules above, with items 2, 4 and 6 of [`OPEN.md`](../OPEN.md) closed.

## Contracts

1. Out: order messages (C1); owner and short-invite records (C2, through [`board`](board.md)); issuer calls (C3).
2. In: answers (C1); bundles and the store's items (C4); passes from the issuer (C3).

## Reads and writes

1. The store: the macOS login Keychain, or 0600 files under `$XDG_CONFIG_HOME/device-access/secrets/`; items
   `owner-key`, `passes`, `revocations`, `sender:<name>`, `invite:<device>`, `issuer-session`, request keys
   (`cli/store.go:15-36`). Values reach `security` on stdin.
2. Files: `known_devices` (the owner's pinned devices) and `board-timestamps.json` (the highest timestamp verified
   per key) under `$XDG_CONFIG_HOME/device-access/` (README, "Configuration" 3).
3. Values: [`data/pass.md`](../data/pass.md), [`data/owner-record.md`](../data/owner-record.md),
   [`data/device-record.md`](../data/device-record.md).

## Limits

Its calls to Supabase: [`load/supabase.md`](../load/supabase.md). Its gateway and relay calls go through
[`board`](board.md) and [`channel`](channel.md). The room in the owner record: [`load/board.md`](../load/board.md).

## Failure handling

1. The issuer answers non-2xx: its one sentence is printed without control characters and the command exits 1
   (`cli/issuer.go:240`); a timeout after 160 s (`cli/issuer.go:33`).
2. An expired access token is refreshed once before a call; the rotated refresh token is stored first
   (`cli/issuer.go:89`).
3. No gateway takes the owner record: the state is stored and the error says to revoke again (`cli/owner.go:448`).

## Call tree: `exec`

```
runExec — cli/cli.go:359                  flags, patience = timeout + 30 s
  ask — cli/user.go:202                   the user, the node key from the pass
    loadIdentity — cli/user.go:94         DEVICE_ACCESS_BUNDLE, else the store
    board.newest — cli/board.go:82        the device record, never below the floor
    orderMessage — cli/user.go:247        random id, issued_at, reply key, signed
    channel.Open — channel/channel.go:58  subscribes on the device's relays
    Channel.Deliver — channel/channel.go:137  publish, resubmit every 10 s
    checkedAnswer — cli/user.go:270       node key, order id, host, sender not null
```

## Checks

1. `go test -race ./cli ./contract` (the CLI tests with two users, the short code, issuer mode against a fake
   issuer in `cli/issuer_test.go`); the live runs I1 to I9 of `tests/flow/test_issuer.py`.

## Scenarios and probes

1. Serves every scenario of [`FLOW.md`](../FLOW.md); its steps carry `→ cli`.
2. Probes: [`supabase-capability`](../probes/supabase-capability.md), [`supabase-data`](../probes/supabase-data.md),
   [`wire-contract-seam`](../probes/wire-contract-seam.md).
