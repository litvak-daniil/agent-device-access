---
scenario: hand-colleague-kit
users: [lab-device-owner, colleague-with-a-kit, agent-with-a-pass]
modules: [cli, channel, node, issuer]
---
# Hand a colleague a kit

Status: draft of 2026-11-29. A scenario of [`FLOW.md`](../FLOW.md): a week of access for someone else's agent.
Source: the night it was done, `docs/probes/jetson-2026-11-28.md` items 10 to 16 (with the Python CLI of 16b7710;
the one binary keeps the same pass and wire, README "Compatibility with 16b7710"); README, "Cloud mode and agents".

## Actors

1. The owner ([`lab-device-owner`](../users/lab-device-owner.md)).
2. The colleague ([`colleague-with-a-kit`](../users/colleague-with-a-kit.md)) and her agent
   ([`agent-with-a-pass`](../users/agent-with-a-pass.md)).

## Steps

1. The owner runs `pass <colleague> --devices <device> --kinds info,exec --days 7` → `cli`
2. The owner hands over the kit by a channel nobody else reads: the bundle, how to get the binary, one sentence for
   the agent and the agent skill → `cli`
3. The colleague's agent, with only the kit, runs `status`, then `info` and `exec` → `cli`
4. The orders and answers travel over the device's relays like any other (`run-command` 4 to 9) → `channel`
5. The device runs them until the pass expires, then refuses `token expired` → `node`

## Extensions

1a. Issuer mode: the owner creates her user and a rule with `max_days` 7, and she runs
   [`request-pass`](request-pass.md); no secret changes hands → `issuer`
2a. The kit leaks (a chat, a log, a commit): the owner revokes the pass by its id ([`revoke-pass`](revoke-pass.md))
   → `cli`
3a. Her agent's network blocks TCP 443 to the five public hosts: no answer within the patience → `channel`
5a. She wants something on the device's screen: `exec` has no terminal and no display; a command can open a window
   in the logged-in desktop session (item 14 of the source) → `node`

## Frequency and target

1. A few times a month, assumed; two kits on 2026-11-28.
2. Target: her agent's first order succeeds on the day she gets the kit; nothing to clean up after 7 days.

## Live test on a stand

1. Given a copy of the kit in an empty home with a bogus Keychain service, when a fresh agent session gets one
   sentence, then the device's journal shows its `info` and `exec` accepted under her pass (items 12 and 16, run on
   the real device, not on a stand).
5. Given a pass of 7 days, when it expires, then `token expired`: seen with an earlier pass (the same source, item 1).

## Only production shows

1. Whether a colleague keeps the kit to herself, and whether a week is the right length.
