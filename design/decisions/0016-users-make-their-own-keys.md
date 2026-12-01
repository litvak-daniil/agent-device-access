# 0016. In issuer mode each user makes her own key; only the public key leaves her machine

Status: accepted by the owner on 2026-11-28 (issuer design §2, goal 1); answers the first half of the owner's open
decision 1 of `docs/status.md`; the second half, a key that cannot leave the machine, stays [`OPEN.md`](../OPEN.md)
item 8.

## Context

1. In local mode a kit carries the sender's seed next to its pass, so whoever copies the kit is that sender until
   the pass expires (`docs/status.md`, "Security now", does not hold 1).
2. The pass already names the holder's key, and every order must be signed by it (check 4); standards call this
   proof of possession (RFC 7800 `cnf`; `research/standards-key-binding-and-queue-2026-11-28.md`).

## Options

1. The owner makes the key and ships the seed (local mode, kept).
2. The user's CLI makes the key on first `request`, keeps it in her store, and sends only the public key.
3. A key that cannot leave the machine (Secure Enclave, TPM).

## Decision

Option 2 in issuer mode (`cli/request.go:61`); local mode keeps option 1 for cloud agents without an issuer.

## Consequences

1. The pass the issuer returns is not a secret; the store holding the key is.
2. A request the owner approved is granted to the same key when it is sent again, one key per agent name.

## Rejected alternatives

1. Option 3 now: Secure Enclave keys are P-256 only (Apple's page, quoted in the research above), the pass is
   Ed25519; a TPM key with `fixedTPM` needs work per platform. Revisit when a stolen store is seen, or the contract
   takes a second signature scheme.

## Confirmation

Live I2: the `passes` row holds the public key of the user's store item, and no row holds her seed.
