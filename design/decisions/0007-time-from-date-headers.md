# 0007. The device's time comes from the HTTPS `Date` headers

Status: accepted by the owner, contract v3 of 2026-11-20 (CONTRACT.md, D6; E18, E22, E28).

## Context

1. Under a firewall that passes only TCP 443, NTP and NTS were dropped (transport probe, result 7); a Jetson has no
   real-time clock (D6's reason).
2. The pass's expiry, the order window and the board timestamps all need a clock (transport probe, "What it means" 7).

## Options

1. NTP, and trust the local clock.
2. The `Date` headers of the gateways' answers and the relays' websocket upgrades, moved only by a majority of at
   least two sources within 5 s, on the monotonic clock.
3. An HTTPS time service of its own (a server to run, decision 0001).

## Decision

Option 2 ([`data/clock.md`](../data/clock.md)); orders wait until the sources first agree, on the channel and the
direct port (E18, E28).

## Consequences

1. One lying source of five moves nothing; most of them together can (README, "Known limits" 3).
2. A device whose clock is so far behind that certificates are not yet valid reaches no source.
3. A step of the local clock after the samples moves nothing; an old sample stops counting after an hour (E22).

## Rejected alternatives

1. Option 1: dropped on the target network. Revisit when (proposed here) a device's network passes UDP 123.
2. Option 3: a server of ours. Revisit with decision 0001.

## Confirmation

`go test ./clock` (`TestOneLyingSourceOfTwoMovesNothing`, `TestAStepOfTheLocalClockAfterTheSamplesMovesNothing`);
`go test ./node -run TestTheDirectPortRunsNoOrderBeforeTheClockSettles`.
