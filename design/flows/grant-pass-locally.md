---
scenario: grant-pass-locally
users: [lab-device-owner, agent-with-a-pass]
modules: [cli, issuer]
---
# Grant a pass locally

Status: draft of 2026-11-29. The first part of the main flow of [`FLOW.md`](../FLOW.md): the owner signs a pass on
his Mac and gives it to one agent. Sources: README, Quick start 3 and 4; CONTRACT.md "Payloads" 1, D1, D8, D10;
`cli/owner.go` `pass` (:357), `cli/user.go`.

## Actors

1. The owner ([`lab-device-owner`](../users/lab-device-owner.md)), with the owner key in his Mac's Keychain.
2. The agent ([`agent-with-a-pass`](../users/agent-with-a-pass.md)), which gets the bundle as a secret.

## Steps

1. The owner runs `pass <user> --devices a,b --kinds info,exec --days N` on his Mac (defaults: `info,exec`, 7 days,
   `cli/cli.go:318`) → `cli`
2. The CLI takes each device's node key from the owner's enrolled devices (`cli/owner.go:374`) → `cli`
3. The CLI makes a fresh sender key and a random pass id, signs the pass with the owner key and records the id and
   its expiry in the ledger (`cli/owner.go:386`, `:430`) → `cli`
4. The CLI prints the bundle: the user's name, the sender seed and the pass, one secret like an API key → `cli`
5. The owner puts the bundle into the agent's secret `DEVICE_ACCESS_BUNDLE`, or the user keeps it with
   `use <bundle>` (`cli/user.go:125`) → `cli`
6. The agent's `status` says who it is, when the pass expires, its devices and kinds, and which device is online
   (`cli/user.go:153`) → `cli`

## Extensions

1a. Issuer mode: the CLI makes the sender key and the issuer signs the pass for the named user; no rule applies,
   and the owner needs a second factor (`cli/owner.go:408`) → `issuer`
2a. A device that was never added: "is not enrolled ... run device-access add" (`cli/owner.go:382`) → `cli`
3a. No owner key in the store: "run device-access init"; in issuer mode `init` refuses (`cli/owner.go:65`) → `cli`
5a. `--sender` or `DEVICE_ACCESS_SENDER` names another user than the bundle: fails before anything is sent
   (CONTRACT.md, "Senders" 2) → `cli`
6a. A device whose newest board record is older than 70 minutes is shown offline (`cli/user.go:31`) → `cli`

## Frequency and target

1. Once per agent and task; a pass lives N days, and the README asks for a short `--days` with `exec`.
2. Target: the bundle prints within seconds; local mode makes no network call before `status`.

## Live test on a stand

1. Given an added device, when `pass claude` and `pass reader --kinds info` run, then each bundle opens and the
   reader's `exec` is refused `kind not in token` (`tests/flow/test_flow.py` F3 to F5).
1a. Given issuer mode and the owner at aal2, when `pass ci-agent --kinds info --days 1` runs, then the issuer
   records the pass (live I5).

## Only production shows

1. Where the owner actually keeps bundles, and how often one is pasted where it should not be.
