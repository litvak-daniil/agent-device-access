# 0005. The board on Pkarr: two gateways, write to all, read from all, newest verified wins

Status: accepted by the owner, contract v3 of 2026-11-20 (CONTRACT.md, D4; E8, E19, E21).

## Context

1. Gateways answered 204 to older writes, and `dns.iroh.link` served only its own records; `pkarr.pubky.org` is the
   same host as `pkarr.pubky.app` ([gateways probes](../probes/pkarr-gateways-data.md)).
2. A BEP44 item may expire about 2 hours after its last put; anyone may put a signed item again (CONTRACT.md,
   "Board" 5.2).
3. UDP is dropped under the target firewall, so the DHT itself is out of reach of the device (transport probe, C6).

## Options

1. The Mainline DHT directly over UDP.
2. Pkarr records through public HTTPS gateways: write through every gateway, read from every one, keep the highest
   verified timestamp per key; devices re-announce the owner record.
3. A board on another network (TON's DHT), or a file of our own on a web host.

## Decision

Option 2, with `https://pkarr.pubky.app` and `https://relay.pkarr.org` by default (`wire/public.go:8`).

## Consequences

1. Every reader keeps a floor per key and refuses a lower timestamp (D4, E21); a 409 is the normal answer to a
   stale write (E8).
2. The owner record lives while any device is online to re-announce it; a revocation may be missed after every
   device was offline for hours (README, "Known limits" 2).
3. A record holds at most 1000 bytes: 24 revoked passes ([`load/board.md`](../load/board.md)).

## Rejected alternatives

1. Option 1: UDP only, records live 2 hours; revisit if a probe shows UDP open on the target network and the re-put
   stable for a week (`research/decentralized-boards-2026-11-20.md` §10 item 6).
2. TON: 768-byte values, UDP only, NAT not described; revisit as written there (§10 item 1).
3. `dns.iroh.link` as a gateway: revisit if its operator documents DHT publishing (transport probe, "What it means" 2).

## Confirmation

The transport probe's C2 and C3, 3 of 3 runs; `go test ./pkarr`.
