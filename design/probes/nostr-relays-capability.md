---
data: none
---
# Probe: what the public Nostr relays can and cannot do

Status: draft of 2026-11-29. Kind: capability, compiled: nothing ran for this page. Module:
[`channel`](../modules/channel.md). `data: none`: the relays carry only our own events, signed and sealed, which the
receiver verifies one by one (CONTRACT.md, "Channel" 7.1, 8); there is no data of theirs to check.

## Question

Can orders and answers up to about 64 KiB go through public relays over wss from a 443-only device, how fast, and
what makes a relay refuse us?

## Contract under test

C1 of [`SYSTEM.md`](../SYSTEM.md) on the channel: ephemeral kinds 25801 and 25802, `p` and `e` tags, envelope v1,
pieces of 40 KiB (CONTRACT.md, "Channel").

## What ran

1. Kind of run: compiled from docs/probes/public-transport.md and docs/probes/v3.md (2026-11-20)
2. Who ran it, how much was re-checked: an agent, 2026-11-20; none re-checked for this page.
3. Commands: `uv run probes/public-transport/run.py --runs 3 --out docs/probes/evidence-2026-11-20`;
   `uv run pytest -m live tests/flow/test_flow.py --flow-run N`.
4. Cases: 3 of 3 transport runs with 5 round trips each through 3 relays; 3 counted live flow runs (F1 to F10).

## Result

1. Authentication: none asked; no NIP-42 AUTH in any run ([transport probe](../../docs/probes/public-transport.md),
   result 5).
2. Rate limits: `relay.damus.io` answered `rate-limited` and then `banned` after about 5 events within 7 s from one
   public address; its CDN also answered 503 to the websocket upgrade in two runs. The other two took every event.
3. Size: an 82,495-byte event was taken by `relay.primal.net` and refused by `nos.lol` (`event too large`), whose
   NIP-11 says 131072 for a message (result 6). A piece of 40 KiB makes an event of about 55 KB (CONTRACT.md,
   "Channel" 4).
4. Speed: round trip 198 to 395 ms in the transport runs (result 5); median 2.4 to 2.6 s and longest 32 to 33 s in
   the live flow, the longest after a relay dropped an order and the sender resubmitted
   ([v3 probe](../../docs/probes/v3.md), result 3).
5. One relay was always enough in every run (transport probe, "What it means" 5).
6. A real lab network: the node came up on all three relays after DNS worked, one relay with 503 for six minutes
   (`docs/probes/jetson-2026-11-28.md`, item 6).

## What it means for the design

1. Three relays, publish to all, one is enough, back off on `rate-limited` and `banned`, answers in pieces:
   decision [0006](../decisions/0006-channel-on-nostr-ephemeral-events.md).
2. A device and its users behind one address share one relay's per-address limit:
   [`load/nostr-relays.md`](../load/nostr-relays.md).

## Not checked

1. Whether `relay.damus.io` limits per address or per key, and how long a ban lasts (at least 3 minutes).
2. `nos.lol`'s exact event size limit; written terms of any relay; relays beyond these three.
3. Many devices, or spam to a device's transport key.
