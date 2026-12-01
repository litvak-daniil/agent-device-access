---
portrait: colleague-with-a-kit
status: stated
---
# Portrait: a colleague handed a one-week kit

Status: draft of 2026-11-29. A portrait of [`FLOW.md`](../FLOW.md): someone the owner lends the device to.

## Who

A colleague of the owner who works with the same lab device for about a week, through an agent session of her own.
She does not own the device, has no access to the owner's Mac and may never meet the device in person.

## Situation and what is at stake, in her words

None of her own words are recorded. What happened: on 2026-11-28 the owner asked for a week's pass and a minimal
guide for a colleague; a pass with `info,exec` for 7 days went into a kit, and a fresh agent session that had only
the kit used it; a second kit followed the same night (`docs/probes/jetson-2026-11-28.md`, items 10, 15, 16).
At stake: the kit carries a secret, the seed of her key next to her pass. Whoever copies the kit is her until the
pass expires (`docs/status.md`, "Security now", does not hold 1).

## What she wants to know or do, and by when

1. When she gets the kit, she wants her agent to reach the device with nothing else, so that she can start the same
   day without asking the owner again.
2. When her agent is refused, she wants a reason she can pass on to the owner.
3. When the week is over, she wants nothing to clean up.

## The most important benefit

Her agent works on the device from the first day with only what the owner handed over.

## Main steps

1. She receives the kit: [`hand-colleague-kit`](../flows/hand-colleague-kit.md) steps 1 and 2.
2. Her agent runs commands: [`run-command`](../flows/run-command.md) steps 1 to 10.
3. The week ends: [`hand-colleague-kit`](../flows/hand-colleague-kit.md) step 5.

## Secondary steps

1. With an issuer, she makes her own key and asks for a pass; no secret changes hands:
   [`request-pass`](../flows/request-pass.md) steps 1 to 5.
2. She revokes her own pass early through the issuer: [`revoke-pass`](../flows/revoke-pass.md) 1a.

## Data each step needs, and whether it exists today

1. The bundle (main 1, 2): exists; printed by the owner's `pass` (README, Quick start 3).
2. The binary for her machine (main 2): exists only by building from the repository with Go
   (`.claude/skills/agent-to-device/SKILL.md`, Install); no published build for users.
3. Network to the five public hosts over TCP 443 (main 2): an assumption about her machine, not checked.
4. Her own login on the issuer (secondary 1): exists only once the owner created her user and a rule
   ([`supabase/README.md`](../../supabase/README.md) steps 10, 11).

## How we know: status

Stated: the owner asked for the kits and two were handed out on 2026-11-28. Not known: whether a colleague used a
kit after that night; the two runs on record are agent sessions the owner started from a copy of each kit.
