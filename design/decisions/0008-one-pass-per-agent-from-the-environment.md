# 0008. One pass per agent; a cloud agent reads it from its environment

Status: accepted by the owner, contract v3 of 2026-11-20 (CONTRACT.md, D8; since D10 one variable).

## Context

1. A cloud agent has no Keychain (D8's reason); it needs nothing but its seed and its pass (CONTRACT.md,
   "Senders" 1).
2. A bundle is a secret like an API key: whoever holds it runs the granted kinds until it expires (README, "Cloud
   mode and agents").

## Options

1. One shared pass for every agent of the owner.
2. One narrow, short pass per agent (claude, codex, claude-cloud), from `DEVICE_ACCESS_BUNDLE`.

## Decision

Option 2: each agent's pass can be revoked alone.

## Consequences

1. Every revoke takes a place in the owner record ([`load/board.md`](../load/board.md)): many short passes are
   cheaper there than long ones revoked early.
2. `--sender` must name the bundle's user or none (CONTRACT.md, "Senders" 2).

## Rejected alternatives

1. Option 1: revoking one agent cuts off all of them, and a leak of one secret is a leak of all. Revisit never
   (proposed here).

## Confirmation

The CLI tests with two users (`go test ./contract -run TestTheOwnerAddsADeviceAndTwoUsersReachIt`); the README's
Quick start with two users on a fresh VM (`tests/flow/test_quick_start.py`).
