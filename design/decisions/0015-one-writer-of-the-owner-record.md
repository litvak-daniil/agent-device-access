# 0015. One writer of the owner record at a time

Status: accepted on 2026-11-28 after the first review (issuer design §3.8.2, "binding"); a gap is open:
[`OPEN.md`](../OPEN.md) items 2 and 3.

## Context

1. After the move, the Mac and the issuer hold the same owner key. A record built from one writer's state alone, with
   a higher timestamp, drops every pass the other one revoked (issuer design §3.8.2, "finding 2").
2. A device keeps only the newest record by timestamp (`node/revocations.go:60`).

## Options

1. Trust the owner to use one writer.
2. Every writer reads the newest owner record from every gateway before it writes, checks it with the owner key,
   and publishes nothing when a verified one is newer than its own last state; the Mac's state is imported before
   any rule exists.

## Decision

Option 2: the issuer answers 409 "import the state of the Mac" (`supabase/functions/issuer/handlers.ts:493-504`);
the Mac refuses with "revoke through the issuer" (`cli/owner.go:525`).

## Consequences

1. The move needs `import` before the first rule ([`import-owner-key`](../flows/import-owner-key.md) step 4).
2. A writer that cannot read the board must not write. The issuer holds to this (502, nothing stored); the Mac's
   check takes "no gateway answered" as "nothing newer" (`cli/board.go:103`), a bypass found by review round 2, B2.
3. The issuer's read-back accepts its own timestamp on one gateway even when another serves a newer record (B3).

## Rejected alternatives

1. Option 1: one forgotten shell without `DEVICE_ACCESS_ISSUER` un-revokes passes. Revisit never.
2. Two owner keys trusted by each device (a backup key): needs a contract change (research, "Vault-like issuers",
   inference 3). Revisit with [`OPEN.md`](../OPEN.md) item 10.

## Confirmation

`handlers.test.ts:624`, `:674`; `go test ./cli -run TestTheLocalRevokeRefusesAnOwnerRecordItDidNotPublish` (the
board up). The board-down case: not checked.
