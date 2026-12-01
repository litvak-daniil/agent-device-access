# Probe: do the gateways serve the records others wrote, and the newest one

Status: draft of 2026-11-29. Kind: data, compiled: nothing ran for this page. Modules: [`board`](../modules/board.md),
[`issuer`](../modules/issuer.md). The gateways hold no data of their own for us: the question is whether what one
gateway took is what another serves.

## Question

Is a record written through one gateway served, verified and newest, by the others, and never an older one?

## Contract under test

C2 of [`SYSTEM.md`](../SYSTEM.md): every reader reads from every gateway, checks the signature against the key it
asked for, and takes the highest timestamp (CONTRACT.md, "Board" 3, D4).

## What ran

1. Kind of run: compiled from docs/probes/public-transport.md (2026-11-20), criteria C2 and C3
2. Who ran it, how much was re-checked: an agent, 2026-11-20; none re-checked for this page.
3. Command: `uv run probes/public-transport/run.py --runs 3 --out docs/probes/evidence-2026-11-20`.
4. Population: 3 of 3 counted runs; per run one device record and one owner list, each read across every pair of
   4 gateways, 6 reads over 120 s for a pair that stayed 404.

## Result

1. Cross-operator reads: the records written via `pkarr.pubky.app`, `pkarr.pubky.org` and `relay.pkarr.org` were
   read through each of the other two at the first try, 0.2 to 0.7 s after the write, signature valid, timestamp
   equal ([transport probe](../../docs/probes/public-transport.md), result 3).
2. An island: `dns.iroh.link` served only its own record; all 6 pairs with it stayed 404 for 120 s in every run.
3. Newest wins: after a newer owner list, no gateway served the older one, though one had answered 204 to it
   (result 4).
4. Units: the timestamp is BEP44's `seq` in Unix microseconds, the same on every gateway read.
5. Hand-checked sample: none beyond the criteria of that probe.
6. Known defect reproduced: a 204 to a stale write (`dns.iroh.link`), the reason for the client's floor (E21).

## What it means for the design

1. `dns.iroh.link` is not a board gateway; `pkarr.pubky.org` is not a second host (CONTRACT.md, "Board" 4).
2. Readers keep a floor per key and refuse a lower timestamp; a 409 is the normal answer to a stale write.

## Not checked

1. Propagation to a gateway that did not take the write, beyond the first try.
2. What a gateway serves after the DHT dropped a record (2 hours without a put).
