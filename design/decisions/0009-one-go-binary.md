# 0009. One Go binary plays the owner, the users and the device

Status: accepted by the owner, contract v3 of 2026-11-20 (CONTRACT.md, D9; E12 withdrawn with it).

## Context

1. The first v3 had a Python CLI and a Go node (commit 16b7710); each side had its own BIP340 code (CONTRACT.md, E12).
2. BIP340 calls its reference code not for production (D9's reason).

## Options

1. Keep the Python CLI next to the Go node.
2. One Go binary, `device-access`, for all three roles, the protocol code shared by both sides, BIP340 from btcec.

## Decision

Option 2: an open-source tool in miniature, one artifact (D9's reason).

## Consequences

1. The contract suite drives the node built from the same tree; a device installed from 16b7710 keeps working
   (README, "Compatibility with 16b7710").
2. The issuer could not share the Go code and reproduces the formats in TypeScript, tied by vectors (decision 0012).
3. Users without Go have no build to download yet ([`OPEN.md`](../OPEN.md) item 7).

## Rejected alternatives

1. Option 1: two implementations of the wire, one with a hand-written BIP340. Revisit never (proposed here).

## Confirmation

`go test -race ./...`; `DEVICE_ACCESS_TEST_NODE=<the 16b7710 node> go test ./contract` (last run 2026-11-28).
