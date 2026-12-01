---
scenario: add-device
users: [lab-device-owner]
modules: [cli, board, node, issuer]
---
# Add a device

Status: draft of 2026-11-29. A scenario of [`FLOW.md`](../FLOW.md): the owner connects a new device by typing two
short lines on it. Sources: CONTRACT.md D2, D11, "Short code", "Install on a device"; `cli/owner.go` `add` (:98);
`node/install.go` `Join` (:95).

## Actors

1. The owner ([`lab-device-owner`](../users/lab-device-owner.md)), at his Mac and once at the device's keyboard.
2. The device: Linux with systemd, `curl` and `sudo`, outbound TCP 443.
3. The public Pkarr gateways and the release host (external systems, [`SYSTEM.md`](../SYSTEM.md)).

## Steps

1. The owner runs `add <device>`; the CLI makes a one-time invite key and an invite signed by the owner key,
   valid 24 h (`cli/owner.go:187`) → `cli`
2. The CLI draws a 12-character code and publishes the invite sealed under it through every gateway
   (`cli/code.go:38`) → `board`
3. The CLI reads the release asset's `.sha256`, prints the one line to paste on the device (and the two short lines
   to type by hand), and waits, reading the code's record back every 15 s (`cli/owner.go`, `cli/release.go`) → `cli`
4. The owner pastes the line on the device; `curl` downloads the release binary and `sha256sum -c` checks it
   before anything runs → `node`
5. `join <code>` reads the record through the gateways, opens and checks the invite, and sets the clock from the
   gateways' answers (`node/install.go:196`) → `node`
6. `join` makes the node key, publishes the enrollment record, installs the binary, the env file and the unit,
   starts the service and prints the owner key it joined (`node/install.go:154`) → `node`
7. The CLI finds the enrollment record, pins `<name> <node key>` and writes the used-up code record
   (`cli/owner.go:328`) → `cli`
8. The CLI waits for the device record on the board and says the device is ready (`cli/owner.go:308`) → `cli`
9. On the device, `sudo device-access check` prints one PASS line per part (`node/check.go:24`) → `node`

## Extensions

1a. Issuer mode: the issuer signs the invite with the owner key it holds; the owner needs a second factor
   (`POST /sign-invite`, `supabase/functions/issuer/handlers.ts:630`) → `issuer`
3a. Someone else who knows the code wrote under it: `add` stops and says so; both sides printed the owner key to
   compare (`cli/code.go:77`) → `cli`
4a. The download URL answers 404, as the default does on 2026-11-29: nothing is installed ([`OPEN.md`](../OPEN.md)
   item 7) → `node`
5a. A wrong code, a record that left the board 2 h after its last put, the used-up record, or no gateway answering:
   `join` says which and installs nothing (`node/join_code_test.go`) → `node`
5b. The invite expired: `join` refuses it against the corrected time → `node`
6a. No gateway takes the enrollment record: `join` fails and installs nothing (CONTRACT.md, Install 1.2) → `node`
7a. The gateways serve enrollment records of two devices under the invite: `add` pins nothing (E20) → `cli`
7b. Issuer mode: `add` registers the pinned node key in the issuer (`POST /devices`) → `issuer`
8a. `add` stopped waiting (`--wait`, 10 min by default): `enroll <device>` finishes while the invite lives → `cli`
9a. A FAIL line names the part (service, key, direct port, board, relays) and points at the journal → `node`

## Frequency and target

1. Once per device, and again only to change its owner, relays or kinds; a second join keeps the node key
   (CONTRACT.md, Install 1, last line).
2. Target: `add` says ready within its `--wait`. The calls it costs to the gateways are on
   [`load/pkarr-gateways.md`](../load/pkarr-gateways.md); the times seen are on the probe pages.

## Live test on a stand

1. Given a fresh VM under a 443-only firewall, when the two printed lines are typed, then both exit 0 and `check`
   prints five PASS lines (`tests/flow/test_flow.py` F1, `tests/flow/test_quick_start.py`).
2. Given step 6, when `add` waits, then it says ready with the node key `join` printed (F2).
3a. Given a record someone else wrote under the code, when `add` reads it back, then it stops (`contract/cli_test.go`
   `TestTheShortCode`, fakes only).
7b. Given issuer mode, when the device joined, then the issuer's `devices` row holds its node key (live I1).
4a. Not on any stand: the tests serve the binary from a file server of their own
   ([v3 probe](../../docs/probes/v3.md), Not checked 2).

## Only production shows

1. A lab network with a proxy, a captive portal or blocked websocket upgrades.
2. The release host's availability and what it serves.
