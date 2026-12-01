---
module: channel
serves: [run-command, hand-colleague-kit]
external: [nostr-relays]
probes: [nostr-relays-capability, wire-contract-seam]
---
# channel

Status: draft of 2026-11-29, code at 5922864. Packages `nostr/` (events, BIP340 signatures, the websocket
connection), `envelope/` (sealing to one X25519 key) and `channel/` (the user's side: deliver one order, take its
answer); [`node`](node.md) holds the device's side in `node/link.go`. Contract C1 of [`SYSTEM.md`](../SYSTEM.md);
the wire is CONTRACT.md, "Channel".

> Carries one sealed order to a device and its sealed answer back through public relays that are trusted for nothing.

## Business rules

1. A relay never sees a pass, a command or an output in the clear: each message is sealed to its one recipient.
   Kind: invariant. Example: `run-command` 4, `hand-colleague-kit` 4.
   Check: `go test ./envelope -run TestEnvelopeRoundTripAndRefusals`.
2. An event counts only after its id and signature check, so an altered copy cannot take the id of the real one.
   Kind: invariant. Example: `run-command` 5.
   Check: `go test ./nostr -run TestSignVerifyAndEveryChangeIsCaught`, `go test ./node -run TestAnAlteredCopy`.
3. One relay that takes a message is enough; a relay that stays silent slows nothing. Kind: policy.
   Example: `run-command` 4, `run-command` 8.
   Check: `go test ./contract -run TestOneRelayThatNeverAnswersOKSlowsNothing`.
4. The sender takes an answer only from the device record's Nostr key, addressed to it, for an order event it sent.
   Kind: invariant. Example: `run-command` 9. Check: not checked by a test of its own (`channel/` has none); read
   in the v3 review, "Checked and found fine" 6 (`.worktrees/agent-device-access-v3-review.md`, outside the repo).
5. An answer longer than one event goes in pieces of 40 KiB, at most 64, joined in order. Kind: invariant.
   Example: `run-command` 8. Check: `go test ./node -run TestALongAnswerGoesOutInChunksThatReassemble`.
6. A relay that says it rate-limits or bans is left alone for a while instead of being pushed harder.
   Kind: policy. Example: `run-command` 8b. Check: not checked by a test; `node/link.go:534`.

## Today and target

1. Today: three relays by default, `wss://relay.primal.net`, `wss://nos.lol`, `wss://relay.damus.io`
   (`wire/public.go:9`); kinds 25801 and 25802, ephemeral (`wire/payloads.go:17-18`).
2. Target: unchanged; more relays configured than needed (transport probe, "What it means" 5).

## Contracts

1. Event: NIP-01 id and BIP340 signature by the party's derived Nostr key; tag `p` the recipient, `e` the order
   event on an answer, `chunk` on a piece (CONTRACT.md, "Channel" 1 to 4).
2. Envelope v1: `0x01 || E || nonce || ChaCha20-Poly1305`, 61 bytes of overhead, no sender authenticity: that is
   the pass and the order inside (CONTRACT.md, "Channel" 5).

## Reads and writes

1. No disk. Keeps the last 4096 event ids seen (node) and each distinct event once (sender).

## Limits

Events per order and the relays' limits: [`load/nostr-relays.md`](../load/nostr-relays.md).

## Failure handling

1. No relay takes the subscription or the first copy: fail loud; later copies that no relay takes leave the wait
   running (`channel/channel.go:179`).
2. A lost connection: subscribe again before the next copy, every 10 s (`channel/channel.go:228`).
3. End of patience: the error names the relays and counts each kind of event dropped (`channel/channel.go:137`).

## Call tree: `Deliver`

```
Channel.Deliver — channel/channel.go:137  at most 40,960 bytes, patience, resubmit
  Channel.publish — channel/channel.go:179  a fresh envelope, so a fresh event id
    envelope.Seal — envelope/envelope.go:37  to the device's X25519 key
  Channel.take — channel/channel.go:251   verify, device key, p and e tags, open, join
  Channel.reconnectLost — channel/channel.go:228  relays without a live subscription
```

## Checks

1. `go test ./nostr ./envelope ./keys`: the BIP340 vectors 0 and 1, NIP-01 serialization, the key derivation
   vector of CONTRACT.md "Parties and keys" 5, the envelope's refusals.

## Scenarios and probes

1. Serves [`run-command`](../flows/run-command.md) 4, 4a, 9, 9a and
   [`hand-colleague-kit`](../flows/hand-colleague-kit.md) 4, 3a.
2. Probes: [`nostr-relays-capability`](../probes/nostr-relays-capability.md) (it says `data: none`: the relays carry
   only our own signed, sealed events), [`wire-contract-seam`](../probes/wire-contract-seam.md).
