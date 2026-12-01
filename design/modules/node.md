---
module: node
serves: [add-device, run-command, revoke-pass, hand-colleague-kit]
external: [release-host]
probes: [wire-contract-seam, issuer-node-seam]
missing_probes: [release-host-capability, release-host-data]
missing_load: [release-host]
---
# node

Status: draft of 2026-11-29, code at 5922864. Package `node/`: the device's program (`device-access join`, `check`,
`run`, `uninstall`). Contracts C1 and C2 of [`SYSTEM.md`](../SYSTEM.md). Its board loop uses [`board`](board.md),
its relay loop the formats of [`channel`](channel.md). The call trees are on [`node/inside.md`](node/inside.md).

> Runs an order only when the owner's pass and the sender's signature say so, at most once, and answers it signed.

## Business rules

1. The device runs an order only under a pass the owner signed, unexpired, not revoked, naming this device by name
   and key and the order's kind, and only when the pass's key signed the order inside its time window.
   Kind: invariant. Example: `run-command` 6, `run-command` 6a, `run-command` 6b, `run-command` 6c.
   Check: `go test ./node -run 'TestOrderChecks|TestRevokedTokenIsRefused'`, `go test ./contract`.
2. An order id runs at most once; a byte-identical copy gets the first answer, sealed to the first reply key.
   Kind: invariant. Example: `run-command` 6d, `run-command` 7b.
   Check: `go test ./node -run 'TestDuplicateOrderIsNotExecutedTwice|TestARepeatMustBeTheSameSignedOrder'`.
3. A refusal that needs no sender's signature leaves nothing on the device's disk.
   Kind: policy. Example: `run-command` 6a.
   Check: `go test ./node -run TestRefusalsBeforeTheOrderSignatureAreNotStored`, `go test ./contract -run TestAFlood`.
4. An answer is on disk before it is sent, and a node that cannot write it stops. Kind: invariant.
   Example: `run-command` 8, `run-command` 8a. Check: `go test ./contract -run TestAFailedAnswerWriteStopsTheNode`.
5. The device takes only an owner record the owner key signed and newer than the one it holds, and keeps it across
   restarts. Kind: invariant. Example: `revoke-pass` 6.
   Check: `go test ./node -run 'TestOwnerRecordSurvivesARestart|TestAKeptOwnerRecordThatDoesNotCheckStopsTheNode'`.
6. No order runs before two time sources agree on the time. Kind: policy. Example: `run-command` 6.
   Check: `go test ./node -run TestTheDirectPortRunsNoOrderBeforeTheClockSettles`, `go test ./clock`.
7. A join installs nothing unless the board took its enrollment record. Kind: invariant. Example: `add-device` 6a.
   Check: `go test ./node -run TestJoinPublishesTheEnrollmentRecordThroughEveryGatewayAndNeedsOne`.
8. The device opens no port to the network and follows no redirect: it only calls out on TCP 443.
   Kind: policy. Example: `add-device` 6. Check: `go test ./node -run TestTheNodeFollowsNoRedirectOfAGateway`.

## Today and target

1. Today: all of the above at 5922864; the real device still runs the node of 16b7710, which keeps the same wire
   and state (README, "Compatibility with 16b7710").
2. Target: the same rules, with the pass checked before the queue and a queue per sender ([`OPEN.md`](../OPEN.md)
   item 9).

## Contracts

1. In: order messages over the channel and `POST /orders` on `127.0.0.1:7701` (CONTRACT.md, "Direct port").
2. Out: signed answers; the device record; the owner record re-announced unchanged (CONTRACT.md, "Board" 5).
3. Install: the two typed lines and `/etc/device-access/node.env` (CONTRACT.md, "Install on a device").

## Reads and writes

1. Writes `node-key.txt`, `answers.jsonl`, `journal.jsonl`, `running.json`, `owner-record.txt`, `published.txt`
   in `/var/lib/device-access` (CONTRACT.md, "State on disk"); `answers.jsonl` is never pruned (README, limits 5).
2. Reads the owner record, its own device record and the corrected time:
   [`data/owner-record.md`](../data/owner-record.md), [`data/device-record.md`](../data/device-record.md),
   [`data/clock.md`](../data/clock.md).

## Limits

Its gateway and relay calls are counted on [`load/pkarr-gateways.md`](../load/pkarr-gateways.md) and
[`load/nostr-relays.md`](../load/nostr-relays.md), through `board` and `channel`. The release host it is downloaded
from has no load page and no probe: declared above, [`OPEN.md`](../OPEN.md) item 7.

## Failure handling

1. Disk write of an answer fails: the node exits; systemd restarts it after 1 s (`node/link.go:317`).
2. A relay drops: reconnect after 1 s doubling to 60 s with jitter (`node/link.go:167`).
3. No gateway takes the device record: tried again after 60 s, not an hour (`node/board.go:72`).
4. A restart while running: the order is answered `interrupted` and never runs again (`node/node.go:238`).

## Checks

1. `go test -race ./node ./clock ./contract` (unit, process, contract; the contract package about 190 s on
   2026-11-20, [v3 probe](../../docs/probes/v3.md) result 1); `uv run pytest -m flow tests/flow/test_flow.py`.

## Scenarios and probes

1. Serves [`add-device`](../flows/add-device.md) 4 to 6, 9; [`run-command`](../flows/run-command.md) 5 to 8;
   [`revoke-pass`](../flows/revoke-pass.md) 6, 7; [`hand-colleague-kit`](../flows/hand-colleague-kit.md) 5.
2. Probes: [`wire-contract-seam`](../probes/wire-contract-seam.md), [`issuer-node-seam`](../probes/issuer-node-seam.md).
