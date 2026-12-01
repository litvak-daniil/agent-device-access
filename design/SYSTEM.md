# agent-device-access: system

Status: draft of 2026-11-29, code at 5922864. [`FLOW.md`](FLOW.md) says who uses it and for what; this page names
the modules as black boxes, how they meet, and the outside systems by their channels and limits. What each module
guarantees: its page, `## Business rules`.

## Modules (black boxes)

1. [`node`](modules/node.md): the device's program. In: order messages; out: signed answers, the device record.
   Serves `add-device`, `run-command`, `revoke-pass`, `hand-colleague-kit`.
2. [`cli`](modules/cli.md): the owner's and users' commands and their store. In: bundles, answers, passes from the
   issuer; out: passes, orders, owner records. Serves every scenario.
3. [`issuer`](modules/issuer.md): a Supabase project holding the owner key. In: requests from logged-in users; out:
   passes, invites, owner records. Serves `request-pass`, `revoke-pass`, `import-owner-key` and issuer-mode steps.
4. [`board`](modules/board.md): signed records through public gateways. Serves `add-device`, `run-command`,
   `revoke-pass`.
5. [`channel`](modules/channel.md): sealed events through public relays. Serves `run-command`, `hand-colleague-kit`.

## How they meet (contracts)

**C1. cli ↔ node over channel: the pass, the order, the answer.** Signed blobs, payloads and the node checks 0 to 10
of [CONTRACT.md](../CONTRACT.md) ("Encoding", "Payloads", "Node checks", "Channel", "Senders"). Seam probe:
[`wire-contract-seam`](probes/wire-contract-seam.md).

**C2. node, cli, issuer ↔ board: the records.** Device, owner, enrollment and short-invite records (CONTRACT.md,
"Board", "Short code"). The issuer writes the owner record in TypeScript; `vectors.json` ties it to Go. Seam probe:
[`issuer-node-seam`](probes/issuer-node-seam.md).

**C3. cli → issuer: the HTTP contract.** `${DEVICE_ACCESS_ISSUER}/functions/v1/issuer`, eight routes, errors as
`{"error": "<one sentence>"}` ([issuer design](../docs/design/supabase-issuer.md) §3.3, §3.8.4 for aal2).

**C4. owner → user: the bundle.** b64 of `{"v":3,"typ":"bundle","sender","seed","pass"}`, a secret like an API key
(CONTRACT.md, "Parties and keys" 2); in issuer mode no bundle travels: the user's store makes the key.

## External systems

1. **Pkarr gateways on the Mainline DHT.** We use: `PUT` and `GET <gateway>/<z-base-32 key>`. Two independent
   hosts by default. Limits: PUT 3 to 24 s; advertised request limits 10, 50 and 1000 with no window recorded:
   [`probes/pkarr-gateways-capability.md`](probes/pkarr-gateways-capability.md); data:
   [`probes/pkarr-gateways-data.md`](probes/pkarr-gateways-data.md);
   load: [`load/pkarr-gateways.md`](load/pkarr-gateways.md).
2. **Nostr relays.** We use: `REQ`, `EVENT`, `OK` of NIP-01 over wss, kinds 25801 and 25802. Limits: one relay
   bans an address after about 5 events in 7 s, another refuses an 82,495-byte event:
   [`probes/nostr-relays-capability.md`](probes/nostr-relays-capability.md);
   load: [`load/nostr-relays.md`](load/nostr-relays.md).
3. **Supabase (Auth with TOTP, Postgres through PostgREST, Edge Functions).** Free plan: 500,000 function
   invocations a month, paused after a week without activity:
   [`probes/supabase-capability.md`](probes/supabase-capability.md),
   [`probes/supabase-data.md`](probes/supabase-data.md);
   load: [`load/supabase.md`](load/supabase.md).
   GitHub or Google sign-in reaches us only through Supabase Auth.
4. **The release host.** The device's pasted line downloads the binary from a versioned GitHub release of a
   separate builds repository (`cli/release.go`), and the owner's `add` reads the asset's `.sha256` from the same
   release first. No probe, no load page yet: holes of [`node`](modules/node.md).

## Load

1. [`pkarr-gateways`](load/pkarr-gateways.md): 336 calls a day per gateway per device in the background, plus one
   per order and three per revoke, per gateway.
2. [`nostr-relays`](load/nostr-relays.md): per order, one event or more from the sender and 1 to 13 from the node.
3. [`supabase`](load/supabase.md): one to four function invocations per issuer command.
4. [`board`](load/board.md): the owner record's 24 places for revoked passes, 16 of them for users.

## Data map

1. [`pass`](data/pass.md): the pass and the bundle, each field's source.
2. [`owner-record`](data/owner-record.md): the revocation list, its sequence and timestamp.
3. [`device-record`](data/device-record.md): the device's keys and relays, the enrollment and code records.
4. [`clock`](data/clock.md): the device's corrected time from HTTPS `Date` headers.
5. [`issuer-tables`](data/issuer-tables.md): the issuer's tables and what each column holds.

## Technical constraints

1. Device: Linux with systemd, arm64 or amd64, one static Go binary, root, outbound TCP 443 only (README, "What
   runs where" 1).
2. Owner and users: macOS (Keychain) or any OS with 0600 files; Go 1.27 to build (README, Quick start).
3. Issuer: Supabase free plan, Deno Edge Runtime; nothing to run (issuer design §2, goal 6).

## Rules across modules and what checks each

1. The issuer writes the bytes Go writes (signed blobs, owner entries, the packet and its URL):
   `go test ./internal/issuervectors` makes `vectors.json`, `lib.test.ts` compares every vector.
2. A device sees the same pass, order, answer and owner record in both modes: the contract suite, and live I6 (a
   device refused a pass the issuer revoked).
3. One writer per owner key at a time: each writer reads the board first (cli rule 5, issuer rule 4); bypassed by
   the Mac when no gateway answers ([`OPEN.md`](OPEN.md) item 2).
4. Constants agree across Go, TypeScript and SQL (kinds, name and id patterns, 24, 30 days):
   `lib.test.ts:168`, `migrations.test.ts`.
5. No gateway or relay is trusted: every record, event and answer is verified by its reader (each module's rules).
6. No call follows an HTTP redirect, on the device, the CLI or the issuer: `TestTheNodeFollowsNoRedirectOfAGateway`,
   `TestTheCLIFollowsNoRedirectOfAGatewayOrTheIssuer`; the issuer's gateway calls use `redirect: "manual"`
   (`supabase/functions/issuer/handlers.ts:572`), not tested.
7. A device installed from 16b7710 keeps working: `DEVICE_ACCESS_TEST_NODE=<that binary> go test ./contract`, last
   run 2026-11-28 (README, "Compatibility with 16b7710").

## Open

[`OPEN.md`](OPEN.md), every item; holes: the release host's two probes and its load page.
