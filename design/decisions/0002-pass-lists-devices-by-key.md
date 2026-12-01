# 0002. The pass lists each device by name and node key

Status: accepted by the owner, contract v3 of 2026-11-20 (CONTRACT.md, D1).

## Context

1. A node takes a pass only if one entry of `hosts` has both its own name and its own key (CONTRACT.md, "Payloads"
   1; check 6, `node/node.go:301`).
2. A cloud agent has nothing but its seed and its pass, so the pass must tell it whom it may talk to (CONTRACT.md,
   "Senders" 1, E6).

## Options

1. `hosts` as names only.
2. `hosts` as name and node key.

## Decision

Option 2. The pass is the agent's whole list of whom it may talk to, and a name alone could be claimed by another
device (D1's reason).

## Consequences

1. The owner needs each device's node key before he can grant: it comes from the enrollment record at `add`
   (decision 0003), and in issuer mode from the `devices` table.
2. A device that is joined again keeps its node key, so its passes keep working (CONTRACT.md, Install 1, last line);
   a purge makes a new key and every pass that names the device must be issued again.

## Rejected alternatives

1. Option 1: any device that takes the name would take the pass. Revisit never while names are chosen by people
   (proposed here).

## Confirmation

`go test ./node -run TestOrderChecks` (the case of a pass for another key with the same name).
