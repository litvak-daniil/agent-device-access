---
portrait: agent-with-a-pass
status: inferred
---
# Portrait: the agent holding a pass

Status: draft of 2026-11-29. A portrait of [`FLOW.md`](../FLOW.md): not a person, but the user that sends almost
every order, so the design is checked against its steps too.

## Who

An AI agent session (Claude, Codex), on the owner's Mac or in a cloud sandbox, that holds one pass in the secret
`DEVICE_ACCESS_BUNDLE` and follows the skill [`agent-to-device`](../../.claude/skills/agent-to-device/SKILL.md).
One pass per agent, so that one can be revoked alone (CONTRACT.md, D8).

## Situation and what is at stake

The owner gives it one sentence and the bundle, for example to run `uname -a` on a device (README, Quick start).
It cannot ask the device anything outside its pass, has no terminal and no screen, and every `exec` is root. At
stake: a command whose effect it cannot state runs as root on a machine nobody watches (skill, Rules 2).

## What it wants to know or do, and by when

1. When the owner asks what a device is doing, it wants the device's facts and a command's output and exit code
   within the command's timeout, so that it can answer or go on diagnosing.
2. When the device refuses, it wants the reason in one line, so that it can tell the owner instead of guessing.
3. When the device or the network is not there, it wants to know that before it repeats a changing command.

## The most important benefit

One command line gives it a signed answer from the device, or a reason it can relay.

## Main steps

1. Check who it is and which device is online: [`grant-pass-locally`](../flows/grant-pass-locally.md) step 6.
2. Run a command: [`run-command`](../flows/run-command.md) steps 1 to 10.
3. Read a refusal: [`run-command`](../flows/run-command.md) 6a, 6b, 6c.

## Secondary steps

1. Work from a cloud sandbox with a narrow pass of one day: README, "Cloud mode and agents"; not tried from a cloud
   session yet (`docs/status.md`, "Reaching the Jetson from a cloud session" 3).

## Data each step needs, and whether it exists today

1. The bundle (main 1, 2): exists in its environment or the Mac's store.
2. The device record, found under the node key its pass names (main 2): exists on the board
   ([`data/device-record.md`](../data/device-record.md)).
3. A binary of `device-access`: built from the repository with Go; no download for agents (skill, Install 3).

## How we know: status

Inferred from two runs on 2026-11-28 in which a fresh agent session with only a kit reached a real device: 6 turns
in 46.0 s, then 3 turns in 14.2 s, every order accepted (`docs/probes/jetson-2026-11-28.md`, items 12 and 16;
counted by the session's JSON answer in `docs/probes/evidence-2026-11-28/claude-*.json`). Also there, item 4: an
agent's attempt to grant itself a root pass was stopped by its own permission classifier, which is why the skill
keeps the owner's commands away from agents (skill, Rules 3).
