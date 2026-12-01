---
data: device-record
sources: [pkarr-gateways]
used_by: [node, cli, board, channel]
---
# Data: the device record, the enrollment record and the code's record

Status: draft of 2026-11-29, code at 5922864. Three board records of CONTRACT.md, "Board" 5.1, 5.3, 5.4. Listed in
[`SYSTEM.md`](../SYSTEM.md).

## Value 1: the device record

1. Source: the node, under its node key: `nostr=<hex>`, `x25519=<b64>`, `relay=<url>` per relay, `node=<version>`;
   no device name (E11) (`records/records.go:38`).
2. How obtained: published at start and every hour (`node/board.go:103`); read by the sender from every gateway,
   the newest verified, never below the floor in `board-timestamps.json` (`cli/board.go:82`).
3. Derivation: the Nostr and X25519 keys are derived from the node's one seed by HKDF-SHA256 with distinct info
   strings (CONTRACT.md, "Parties and keys" 5; `keys/keys.go:30`).
4. Where used: the sender seals to `x25519`, takes answers only from `nostr`, sends through `relay`s
   (`run-command` 2, 4, 9); `status` and `devices` show a device online when its record is under 70 minutes old.
5. Fallback when missing: "no gateway serves a device record ... it has not been online since its install, or its
   record expired" (`cli/user.go:202`); nothing is sent.
6. Known hardcodes: 70 minutes online (`cli/user.go:31`), from the hourly publish.

## Value 2: the enrollment record

1. Source: `join`, under the invite key: `name=<device>`, `device=<b64 node key>` (`records/records.go:130`).
2. Where used: `add` and `enroll` pin it as the node key of the pass's `hosts` ([`data/pass.md`](pass.md), Value 1).
3. Fallback: none; two different records under one invite fail the pin (E20).

## Value 3: the code's record

1. Source: `add`, under the key a 12-character code derives: `invite=<b64 piece>` entries, together the invite
   sealed with ChaCha20-Poly1305 under a key the code derives (CONTRACT.md, "Short code").
2. Derivation: HKDF-SHA256 of the canonical code, salt `agent-device-access/short-invite/v1`
   (`shortcode/shortcode.go:96`).
3. Where used: `join <code>` reads and opens it (`node/install.go:223`); after the pin it is the used-up record.
4. Fallback: a code older than 2 hours without a rewrite may be gone; `add` writes it hourly while it waits.
5. Known hardcodes: the code is 60 bits; it is a secret until the device joined (README, "Known limits" 8).

## Value 4: the node's own timestamp

1. Source: the node, `max(corrected now, last written + 1)` in µs, the last one in `published.txt` (E19).
2. Where used: every reader's floor for the device record; a lower one is a rollback.
