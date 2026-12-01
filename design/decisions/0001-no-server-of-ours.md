# 0001. No server of ours: public infrastructure carries the bytes

Status: accepted by the owner, contract v3 of 2026-11-20 (CONTRACT.md, D7); replaces the HTTP relay of contract v2.

## Context

1. The owner wanted the small relay of ours replaced by public infrastructure, and a lab network may allow only
   HTTPS ([transport probe](../../docs/probes/public-transport.md), opening paragraph).
2. The probe showed a firewalled device writing its record, reading the owner's, and answering orders through public
   gateways and relays at about 0.3 s per round trip (result 5, "What it means" 1).
3. Trust never sat in the relay: the pass, the order and the answer are signed and checked at the ends (CONTRACT.md,
   Status).

## Options

1. Keep our HTTP relay on a host the owner runs.
2. Public Pkarr gateways for the board and public Nostr relays for the channel, everything over TCP 443.
3. A peer-to-peer transport (iroh, libp2p, Holesail), Tor onion services, or a hosted mesh (Tailscale).

## Decision

Option 2. Nothing to run, patch or pay for; the device needs only outbound TCP 443 and DNS.

## Consequences

1. Board and channel are trusted for nothing; every reader verifies (decisions 0005, 0006).
2. The relays see who talks to whom and when (README, "Known limits" 4); a relay may ban the device's address.
3. The issuer later had to be hosted too, not run (decision 0012).

## Rejected alternatives

1. Option 1: a server to run is what the owner does not want. Revisit when (proposed here) the public relays and
   gateways all refuse the device for a day.
2. iroh as a sidecar: a second Rust process and a "hobby only" relay; libp2p: public relays of 2 minutes and 128 KB;
   Holesail: Node.js and AGPL; public MQTT: "not for production"; tsnet: needs an account or a Headscale
   (`research/public-transports-2026-11-20.md` §5, §6). Revisit triggers as written there, e.g. a Go HyperDHT with a
   TCP fallback, or public relays with documented terms fit for orders.
3. Tor onion services: no measurement of tor's memory on the device and revocation would need another path
   (`research/decentralized-boards-2026-11-20.md` §9.3, §9.5). Revisit after that measurement.

## Confirmation

The live flow F1 to F10 under a 443-only firewall, 3 of 3 runs ([v3 probe](../../docs/probes/v3.md), result 3).
