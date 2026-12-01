# 0003. Enrollment through a one-time invite key

Status: accepted by the owner, contract v3 of 2026-11-20 (CONTRACT.md, D2; E10, E20).

## Context

1. The device makes its own node key on first start; the owner's Mac must learn it without a person copying it
   (CONTRACT.md, "Parties and keys" 3, 6).
2. The invite carries the private key of a one-time invite key; `join` publishes the device key under it, `add`
   (or `enroll`) pins it and deletes the invite key (CONTRACT.md, "Board" 5.3).

## Options

1. The owner copies the node key from the device by hand.
2. The device publishes its key under a key the invite carries; the Mac reads it from the board.

## Decision

Option 2. No key is copied by hand; an expired invite is never accepted, checked by `join` against the corrected
time and by `add` against the Mac's (D2's reason).

## Consequences

1. The invite is a secret until the device is pinned (E10); records of two different devices under one invite
   fail the pin, since someone else used it (E20).
2. A join that no gateway takes installs nothing (E10).

## Rejected alternatives

1. Option 1: a typing error pins the wrong key, and the owner must be at both machines. Revisit when (proposed
   here) devices come with a key printed by a vendor.

## Confirmation

`go test ./contract -run TestEnrollRefusesWhatItCannotTrust`; flow F1, F2.
