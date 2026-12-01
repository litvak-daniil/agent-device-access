# agent-device-access: what its users do

Status: draft of 2026-11-29, top level, describing the code at commit 5922864. Sources: [README](../README.md),
[CONTRACT.md](../CONTRACT.md) (wire contract v3), [the issuer design](../docs/design/supabase-issuer.md), the probes
in `docs/probes/`, the owner's notes in `docs/status.md`. Below this page: [`SYSTEM.md`](SYSTEM.md) and `flows/`.
No module names on this page. Inference is marked as such; a number with no source is marked assumed.

## What it is for

1. An owner lends an AI agent, or a colleague, a hand on a lab device for a few days: the agent runs commands on
   it and reads the answers, and the owner takes the hand back when the work is done (README, first paragraph).
2. The device needs only outbound TCP 443; nobody runs a server and no inbound port opens (CONTRACT.md, Status).
3. Today the owner signs passes on his own Mac; since this branch an issuer the owner controls can sign them, and
   each user makes a key of their own (README, "Passes from an issuer").

## Who it is for: portraits

1. [The owner of a lab device behind a restricted network](users/lab-device-owner.md): **the main portrait**,
   stated by the owner. He must get an agent working on the device without being in the lab.
2. [A colleague handed a one-week kit](users/colleague-with-a-kit.md): stated; two such kits were handed out.
3. [The agent holding a pass](users/agent-with-a-pass.md): inferred from two runs of a fresh agent session.

The public gateways and relays and the hosting provider are actors on scenario pages, not portraits.

## The main flow

Give an agent a hand on a device for N days and take it back: [grant a pass](flows/grant-pass-locally.md), the
agent [runs commands](flows/run-command.md) under it, the owner [revokes it](flows/revoke-pass.md) or lets it
expire. It is the main portrait's main job, and running a command is the step that runs most often; every other
scenario prepares it (a device, a pass) or ends it. A failure here is a root shell left open or an agent that
cannot reach the device while nobody is in the lab.

## Non-goals

1. A server of ours: nothing to run, patch or pay for; public infrastructure carries bytes only (decision
   [0001](decisions/0001-no-server-of-ours.md)).
2. An interactive terminal or a screen: an order is one command with its output; stdin is `/dev/null`
   (CONTRACT.md, "Kinds of command" 4). A window on the device's desktop is a command of its own.
3. Several owners of one device: a node trusts one owner key; a join with another owner's invite replaces it
   (CONTRACT.md, "Install on a device" 1.5).
4. File transfer and long streams: an order is at most 40,960 bytes, an output its last 64 KiB (CONTRACT.md,
   "Channel" 3, "Kinds of command" 4.2). Streams would need a direct link through NAT, which no public service
   gives without a relay (`research/decentralized-boards-2026-11-20.md` §10 item 5).
5. A web interface: rules are edited in the hosting dashboard, approvals given on the command line (design §2).
6. Keys that cannot leave the user's machine, for now: the platform key stores take P-256, the pass is Ed25519
   (issuer design §2, non-goal 1; [`OPEN.md`](OPEN.md) item 8).
7. Keeping a free issuer project awake: a paused one issues and revokes nothing until woken (design §2).
8. Hiding who talks to whom: the relays see keys, times and sizes, never contents (README, "Known limits" 4).
9. Devices without systemd: install supports Linux with systemd only (README, "Known limits" 10).

## Scenarios

1. [Add a device](flows/add-device.md): two typed lines on the device; the owner.
2. [Grant a pass locally](flows/grant-pass-locally.md): the main flow, first part; the owner, the agent.
3. [Request a pass from the issuer](flows/request-pass.md): the colleague, the owner approving.
4. [Run a command](flows/run-command.md): the main flow, the step that runs most; the agent, the colleague.
5. [Revoke a pass](flows/revoke-pass.md): the main flow, last part; local and through the issuer.
6. [Move the owner key to the issuer](flows/import-owner-key.md): once per owner key; the owner.
7. [Hand a colleague a kit](flows/hand-colleague-kit.md): a week's pass for someone else's agent.
8. Rotate the owner key and join every device again: no page yet ([`OPEN.md`](OPEN.md) item 13).
9. Update the node on a device remotely: no page yet ([`OPEN.md`](OPEN.md) item 14).

## What every result carries

1. A pass: who, whose key, which devices by key, which kinds, until when, its id ([`data/pass.md`](data/pass.md)).
2. An answer, signed by the device: the order, the decision and reason, the sender, the output, the exit code.
3. A revocation: the owner record's sequence and timestamp, each gateway's answer ([data](data/owner-record.md)).

## Constraints that shape the system

1. Outbound TCP 443 only, UDP and NTP dropped ([transport probe](../docs/probes/public-transport.md), result 7):
   the board, the channel and the clock all ride on HTTPS and websockets.
2. A lab device has no real-time clock and may boot with a stale time (CONTRACT.md, "Clock").
3. A pass that grants `exec` is root on the device (README, Quick start, the bold paragraph).
4. The repository is being prepared for open source: no names, addresses or project refs on these pages.

## Questions the owner decides

1. Cap each user's live passes at 8, so the owner can always revoke them all? Proposed: yes ([`OPEN.md`](OPEN.md) 1).
2. Publish versioned release assets and point the default download at them? Proposed: yes (item 7).
3. Bind passes to a machine key, check passes before the queue, keep an offline owner key: items 8 to 10.
4. Items 2 to 6 are the other open findings of the second review; items 13 and 14 are missing scenarios.

## Potential contracts and future benefit

1. **Supabase (outside).** We give: tables, one function. It gives: login with a second factor, a database, a
   function runtime, a free plan. Benefit: no secret changes hands. Missing: a live check of token refresh and the
   browser login ([`OPEN.md`](OPEN.md) item 5). Trigger: taken. Status: probed (four live runs).
2. **Pkarr gateways on the Mainline DHT (outside).** Status: probed. Missing: their rate-limit windows, a third
   independent gateway. Trigger to look again: a 429 from a gateway, or one gateway gone.
3. **Nostr relays (outside).** Status: probed. Missing: written terms of each relay. Trigger: two relays refuse us.
4. **GitHub release assets for the binaries (outside).** We give: versioned builds with their sha256. It gives:
   hosting. Benefit: the Quick start's first line works. Missing: everything; the default URL answers 404 today.
   Trigger: before the first public release. Status: idea ([`OPEN.md`](OPEN.md) item 7).
5. **OpenBao or Vault as the issuer (outside).** A server to run ([0012](decisions/0012-issuer-on-supabase.md)).
   Trigger: the owner runs such a server for other reasons, or the free hosted plan ends. Status: rejected.
6. **A pass bound to a machine key (TPM, platform key store).** Benefit: a copied store is useless elsewhere.
   Missing: an Ed25519 key that cannot leave the machine, or a contract change. Trigger: a leaked store. Status: idea.
7. **The shared agent configuration (own project).** We give: the agent skill. Benefit: every agent session knows
   the rules of a root shell. Missing: the skill there. Trigger: a second machine runs agents. Status: idea.
