---
scenario: run-command
users: [agent-with-a-pass, colleague-with-a-kit]
modules: [cli, board, channel, node]
---
# Run a command

Status: draft of 2026-11-29. The main flow of [`FLOW.md`](../FLOW.md), the step that runs most: one signed order
to one device and its signed answer. Sources: CONTRACT.md "Node checks", "Channel", "Senders"; `cli/user.go` `ask`
(:202), `channel/channel.go` `Deliver` (:137), `node/link.go`, `node/node.go` `Handle` (:145).

## Actors

1. The agent ([`agent-with-a-pass`](../users/agent-with-a-pass.md)) or the colleague's agent.
2. The device, running the node as root under systemd.
3. The public gateways and relays: they carry bytes and are trusted for nothing (CONTRACT.md, "Parties and keys" 4).

## Steps

1. The agent runs `exec <device> -- '<command>'`; the CLI takes the user from `DEVICE_ACCESS_BUNDLE` or the store
   (`cli/user.go:94`) → `cli`
2. The CLI takes the node key from its pass and reads the device record from every gateway: the newest verified
   one, never older than one seen before (`cli/board.go:82`) → `board`
3. The CLI builds the order (a random id, the device, the kind, the arguments, the time, its reply key) and signs it
   with the sender key (`cli/user.go:247`) → `cli`
4. The CLI seals pass and order to the device's key, subscribes for answers and publishes the order event on the
   device's relays, again every 10 s until an answer comes → `channel`
5. The node checks each event, opens the envelope, drops copies and queues the order (`node/link.go:236`) → `node`
6. Once two time sources agree, the node runs the checks 0 to 10 in order and the first failure refuses
   (`node/node.go:260`) → `node`
7. `exec` runs `/bin/sh -c` as root in its own process group with a timeout, keeping the last 64 KiB of output
   (`node/exec.go:47`) → `node`
8. The node signs the answer, writes it to disk before sending, seals it to the reply key and publishes it in
   pieces of 40 KiB; one relay that takes it is enough (`node/node.go:214`, `node/link.go:466`) → `node`
9. The CLI takes answer events only from the device's Nostr key for this order, joins the pieces and opens them
   (`channel/channel.go:251`) → `channel`
10. The CLI checks the node key's signature, the order id and the host, prints the output and exits with the
   command's exit code (`cli/user.go:270`) → `cli`

## Extensions

2a. No gateway serves a device record: "it has not been online since its install, or its record expired" → `board`
2b. The newest record is older than one seen before: refused as a rollback (CONTRACT.md E21) → `board`
4a. No relay takes the subscription or the first copy: the command fails loud → `channel`
5a. 64 orders already wait: the new one is dropped and logged; the sender's next copy may get in → `node`
5b. A copy of an order still queued or running is dropped, so a long command is answered once (E17) → `node`
6a. The pass expired or is revoked: refused `token expired` or `token revoked`, answered and not stored → `node`
6b. The pass lacks the kind: `kind not in token`; the CLI exits 255 with the reason → `node`
6c. The order is older than 600 s or more than 60 s ahead of the corrected time: refused and remembered → `node`
6d. The same order again, a resubmission: the first answer, the command never runs twice → `node`
7a. The timeout kills the group: `interrupted`, `timed out`, the output so far → `node`
7b. The node restarted while running: at start the order is answered `interrupted` and never runs again → `node`
8a. No relay took the answer: it waits in memory and goes out again every 5 s for 10 minutes; the sender's next
   copy gets it as a repeat → `node`
8b. A relay answers `rate-limited` or `banned`: the node skips it for 10 s or 5 minutes (D5) → `node`
9a. No answer within the patience (30 s for `info`, the timeout plus 30 s for `exec`): fails with the counts of
   what it dropped and why → `channel`
10a. An answer with no sender (the device could not check the pass): an error naming both causes, never taken as
   a refusal (CONTRACT.md, "Senders" 3) → `cli`

## Frequency and target

1. Every order of every agent; one at a time per device. Today's count is not measured (the device's journal
   holds it: `journalctl -u device-access-node | grep -c ' via nostr: '`, not run).
2. Target: `info` within 30 s, `exec` within its timeout plus 30 s. Calls per order:
   [`load/nostr-relays.md`](../load/nostr-relays.md) and [`load/pkarr-gateways.md`](../load/pkarr-gateways.md).

## Live test on a stand

1. Given an installed VM under a 443-only firewall, when `info` and `exec` run, then the facts are the VM's and the
   exit code is the command's (`tests/flow/test_flow.py` F3, F4, `-m live` against the public relays).
6b. Given an info-only pass, when `exec` runs, then exit 255 `kind not in token` (F5).
7b. Given a `kill -9` of the node during an `exec`, when the CLI resubmits, then `interrupted` (F7).

## Only production shows

1. How often a relay bans the device's address, and the real round trip from a lab network.
