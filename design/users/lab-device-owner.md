---
portrait: lab-device-owner
status: stated
---
# Portrait: the owner of a lab device behind a restricted network

Status: draft of 2026-11-29. The main portrait of [`FLOW.md`](../FLOW.md). One person, generic on purpose: this tree
goes public.

## Who

A dev lead who keeps a single-board computer (an NVIDIA Jetson; a Raspberry Pi next) plugged into a university lab
network. He is in the lab rarely. He works with AI agents on his Mac and in the cloud, and wants them to look at
and change things on the device.

## Situation and what is at stake, in his words

The goal as recorded on 2026-11-28: an agent or a person gets a hand on a lab device for a limited time and a
limited set of commands, without remote desktop, without an open port on the device and without a server of ours;
the owner decides who gets in; a lab visit is only for connecting a device (`docs/status.md`, "How it works, by
layer" 1). Source of the words: the owner's notes in the repository, paraphrased, not an interview.
At stake: a pass with `exec` is a root shell (README, Quick start). A leaked pass is root until it expires or is
revoked; a pass that cannot reach the device means a trip to the lab.

## What he wants to do, and by when

1. When a device is plugged in at the lab, he wants to connect it by typing two short lines on it, so that he never
   has to come back to give access.
2. When he starts a task with an agent, he wants to give it a pass for these devices, these kinds of command and
   N days, so that the agent works alone while he does something else.
3. When the work is done or a pass leaks, he wants to take it back within minutes, so that a root shell does not
   outlive its purpose.
4. When a colleague needs the device for a week, he wants to hand over access without sharing his own.

## The most important benefit

An agent works on the lab device for days with nobody in the lab, no inbound port and no server, and the owner can
take the hand back.

## Main steps

1. Connect a device once: [`add-device`](../flows/add-device.md) steps 1 to 9.
2. Give an agent a pass: [`grant-pass-locally`](../flows/grant-pass-locally.md) steps 1 to 5.
3. Take it back: [`revoke-pass`](../flows/revoke-pass.md) steps 1 to 6.

## Secondary steps

1. Approve a colleague's request: [`request-pass`](../flows/request-pass.md) 4b.
2. Move his owner key into the issuer once: [`import-owner-key`](../flows/import-owner-key.md).
3. Hand a colleague a kit: [`hand-colleague-kit`](../flows/hand-colleague-kit.md).
4. Rotate the owner key after a compromise: no scenario yet ([`OPEN.md`](../OPEN.md) item 13).

## Data each step needs, and whether it exists today

1. The owner key (main 1, 2, 3): exists, in the Mac's login Keychain, or in the issuer's function secrets after the
   move (README, "What runs where" 2; [`supabase/README.md`](../../supabase/README.md) step 8).
2. The device's node key, pinned at join (main 2): exists, `known_devices` or the issuer's `devices` table
   ([`data/device-record.md`](../data/device-record.md)).
3. A release binary at a URL the device can fetch (main 1): missing; the default URL answers 404 on 2026-11-29
   ([`OPEN.md`](../OPEN.md) item 7).
4. The network passes outbound TCP 443 to two gateways and three relays (main 1, 3): exists, measured under a
   firewall and on one real lab network (`docs/probes/jetson-2026-11-28.md`, "Shown" 2).
5. The ledger of passes he granted, with their ids (main 3): exists, Keychain item `passes` or the issuer's `passes`.

## How we know: status

Stated: the owner asked for this tool, ran it on a real device on 2026-11-20 and 2026-11-27/28, and asked for the
issuer on 2026-11-28 (issuer design, Status line). The runs: `docs/probes/jetson-2026-11-20.md` and
`docs/probes/jetson-2026-11-28.md` (private, not linked: they name the real network).
