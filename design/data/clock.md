---
data: clock
sources: [pkarr-gateways, nostr-relays]
used_by: [node]
---
# Data: the device's corrected time

Status: draft of 2026-11-29, code at 5922864. A device behind a 443-only firewall gets no NTP and may have no
real-time clock, so it takes time from the `Date` headers of the HTTPS answers it already gets (CONTRACT.md,
"Clock", D6). Listed in [`SYSTEM.md`](../SYSTEM.md).

## Value 1: the corrected time

1. Source: the `Date` header of every gateway answer and of every relay's websocket upgrade, one sample per answer
   (`clock/clock.go:87`, fed by `pkarr/client.go` and `nostr/conn.go:59`).
2. How obtained: a sample is `Date + 0.5 s` minus the steady clock at arrival; the steady clock is the local time
   of the first sample carried forward on the monotonic clock, so a step of the wall clock moves nothing (E22).
3. Derivation (`clock/clock.go:110`):
   1. per source, the median of its last 5 samples younger than an hour (`SamplesPerSource`, `SampleLifetime`);
   2. the largest group of sources within 5 s of each other (`clock/clock.go:169`);
   3. its median is applied only when the group holds most of the sources heard from and at least two; otherwise the
      offset stays and the node logs that the sources disagree;
   4. before the first agreement the corrected time is the local clock, and no order runs (`clock/clock.go:200`).
4. Where used: the pass's `exp` (check 2), the order window of 600 s back and 60 s ahead (check 8), the device
   record's timestamp, the invite's expiry at `join`.
5. Fallback when missing: orders wait in the queue until two sources agree; `join` uses the local clock when the
   gateways do not agree, and `add` checks the expiry again on the Mac.
6. Known hardcodes: 5 samples, 1 hour, 5 s agreement, warn at 30 s (`clock/clock.go:20-31`). One lying source of
   five moves nothing; most of them together can (README, "Known limits" 3).

## Not covered here

1. A suspend: the monotonic clock does not count it, so the corrected time is behind by the time suspended for up to
   an hour (CONTRACT.md, "Clock", last sentence).
