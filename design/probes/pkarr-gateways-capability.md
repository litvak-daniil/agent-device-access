# Probe: what the public Pkarr gateways can and cannot do

Status: draft of 2026-11-29. Kind: capability, compiled: nothing ran for this page. Modules:
[`board`](../modules/board.md), [`issuer`](../modules/issuer.md). The transcripts stay where they are; this page
names what they showed.

## Question

Can a device behind a 443-only firewall, its owner and the issuer write and read signed records through public
gateways, how fast, and how much may each of them ask?

## Contract under test

C2 of [`SYSTEM.md`](../SYSTEM.md): `PUT` and `GET <gateway>/<z-base-32 key>`, 2xx taken, 409 a newer one held,
413 too large, 429 a rate limit (CONTRACT.md, "Board" 2).

## What ran

1. Kind of run: compiled from docs/probes/public-transport.md, v3.md and the issuer runs, 2026-11-20 to 2026-11-29
2. Who ran it, how much was re-checked: an agent on 2026-11-20
   ([transport probe](../../docs/probes/public-transport.md), What ran 6) and the live tests; nothing re-run for
   this page.
3. Commands: `uv run probes/public-transport/run.py --runs 3 --out docs/probes/evidence-2026-11-20`;
   `uv run pytest -m live tests/flow/test_flow.py --flow-run N`; `uv run pytest -m issuer tests/flow --flow-run N`.
4. Cases: 3 of 3 counted transport runs against 4 gateways; 3 counted live flow runs
   ([v3 probe](../../docs/probes/v3.md), result 3); 4 issuer runs, each with one or two revokes through the two
   default gateways.

## Result

1. Authentication: none; a record is authorised by its own Ed25519 signature.
2. Rate limits: headers seen, no 429 in any run. `relay.pkarr.org` limit 10 (lowest remaining 6), `pkarr.pubky.org`
   50, `pkarr.pubky.app` 1000; the window was not recorded (transport probe, result 8).
3. Terms: not read; no page of a gateway's terms is on record. Not checked.
4. Write time: PUT 3.0 to 4.7 s at `pkarr.pubky.app`, 3.2 to 24.0 s at `relay.pkarr.org`; reads of a known record
   0.2 to 0.7 s; a missing record costs 1.6 to 19.8 s (transport probe, results 2 and 3).
5. Formats: a 990-byte DNS packet, payload 1062 bytes, was taken everywhere (result 2); the limit of 1000 bytes is
   BEP44's and ours.
6. Stale writes: an older timestamp got 409 at three gateways and 204 at `dns.iroh.link`, which still served the
   newer record (result 4). So a 2xx is not "stored as newest".
7. Hosts: `pkarr.pubky.app` and `pkarr.pubky.org` are one host; `relay.pkarr.org` a second (result 8). Two
   independent hosts, likely one team (an inference of that probe).
8. Issuer: in runs 1 to 4 both default gateways answered 204 to every revoke, and both served the new timestamp
   back in runs 3 and 4 (`docs/probes/evidence-2026-11-28/issuer-run{3,4}.json`, I6 and I9).

## What it means for the design

1. Write through every gateway, read from every gateway, keep the highest verified timestamp: decision
   [0005](../decisions/0005-board-on-pkarr-through-two-gateways.md).
2. Board writes run in the background, never on the order path (transport probe, "What it means" 4).
3. The rate-limit windows are the missing number of [`load/pkarr-gateways.md`](../load/pkarr-gateways.md).

## Not checked

1. The window of each advertised limit, and what a 429 looks like.
2. Record lifetime: BEP44 items may expire about 2 hours after the last put; the hourly re-put and the device
   re-putting the owner record were not run for hours.
3. How fast an update reaches a reader through a gateway that did not take the write (`max-age=300` was served).
4. A real lab network's proxy; IPv6; many devices behind one address.
