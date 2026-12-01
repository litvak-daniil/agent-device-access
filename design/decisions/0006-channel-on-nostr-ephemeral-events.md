# 0006. The channel on Nostr ephemeral events through three relays

Status: accepted by the owner, contract v3 of 2026-11-20 (CONTRACT.md, D5; E3, E4, E16, E17, E24, E25).

## Context

1. In the probe each relay failed in its own way: a CDN 503, an address ban after about 5 events in 7 s, an event
   size limit below 82,495 bytes; one relay was always enough ([relays probe](../probes/nostr-relays-capability.md)).
2. Ephemeral kinds (20000 to 29999) are not stored by relays, so a late answer needs a resubmission, not a queue
   (CONTRACT.md, E4).

## Options

1. One relay.
2. Three relays: publish to all, subscribe on all, answers in pieces of 40 KiB, back off on `rate-limited` and
   `banned`; one relay's OK is enough (E25).
3. A broker with a queue (public MQTT).

## Decision

Option 2, with `wss://relay.primal.net`, `wss://nos.lol`, `wss://relay.damus.io` by default (`wire/public.go:9`).

## Consequences

1. Events are sealed to one recipient and carry no sender authenticity: the pass and the order inside do (envelope
   v1, CONTRACT.md "Channel" 5).
2. Anyone who reads the public device record can send events to the node; the node checks before it counts an
   event (E3), answers nothing to an order no owner-signed pass vouches for (E16), and answers a repeat rarely (E24).
3. One relay that never answers OK slows nothing (E25).

## Rejected alternatives

1. Option 1: each relay failed alone in some run. Revisit never (proposed here).
2. Option 3: every public broker says not to rely on it (`research/public-transports-2026-11-20.md` §6 item 5);
   revisit if an operator publishes terms for steady use.

## Confirmation

`go test ./contract -run TestOneRelayThatNeverAnswersOKSlowsNothing`; `go test ./node -run TestALongAnswer`;
the transport probe's C4 and C5.
