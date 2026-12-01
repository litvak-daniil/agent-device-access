# 0004. One secret per party; the transport keys are derived from it

Status: accepted by the owner, contract v3 of 2026-11-20 (CONTRACT.md, D3).

## Context

1. The channel needs a secp256k1 key (Nostr signatures) and an X25519 key (sealing) besides each party's Ed25519 key
   (CONTRACT.md, "Parties and keys" 5).

## Options

1. Three independent keys per party, each stored and backed up.
2. One Ed25519 seed; the Nostr and X25519 keys derived by HKDF-SHA256 with distinct info strings.

## Decision

Option 2: one seed to keep, back up and revoke; the derived keys cannot be traced back to the seed (D3's reason).

## Consequences

1. A bundle carries one seed (C4); the node keeps one `node-key.txt` and derives the rest at start.
2. The derivation is part of the wire: a vector pins it (CONTRACT.md, "Parties and keys" 5, `keys/keys_test.go`).

## Rejected alternatives

1. Option 1: three secrets to lose or leak, and a pass that names one key while the channel uses others. Revisit
   when (proposed here) a hardware key store holds the Ed25519 key and cannot derive.

## Confirmation

`go test ./keys`: the vector of CONTRACT.md.
