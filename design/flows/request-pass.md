---
scenario: request-pass
users: [colleague-with-a-kit, lab-device-owner]
modules: [cli, issuer]
---
# Request a pass from the issuer

Status: draft of 2026-11-29. A scenario of [`FLOW.md`](../FLOW.md): a user makes her own key and gets a pass by the
owner's rule or his approval; only her public key leaves her machine. Sources: README, "Passes from an issuer";
[the issuer design](../../docs/design/supabase-issuer.md) §3.1 to §3.3, §3.8.4; `cli/request.go`,
`supabase/functions/issuer/handlers.ts` `passRoute` (:321).

## Actors

1. The user ([`colleague-with-a-kit`](../users/colleague-with-a-kit.md)), created in the issuer by the owner.
2. The owner ([`lab-device-owner`](../users/lab-device-owner.md)), who approves what the rule does not cover.
3. Supabase: Auth, the database, the function runtime (external system, [`SYSTEM.md`](../SYSTEM.md)).

## Steps

1. The user logs in once, with GitHub or Google in the browser or with `login --password`; the session is kept in
   her store (`cli/login.go:50`, `:119`) → `cli`
2. The user runs `request <devices> --kinds info,exec --days 3 [--agent claude]`; the CLI makes her key on first use
   and keeps it, one per agent name (`cli/request.go:61`) → `cli`
3. The CLI sends only the public key and the scope it asks for (`POST /pass`) → `issuer`
4. Inside her rule (its devices, its kinds, at most its `max_days`) the issuer signs the pass, records it with an
   audit row and returns it (`handlers.ts:410`) → `issuer`
5. The CLI checks that the pass names its own key and keeps key and pass as the default user, as `use` does
   (`cli/issuer.go:361`) → `cli`

## Extensions

1a. An account with a verified TOTP factor (the owner's): `login` asks the code and the session becomes aal2
   (`cli/mfa.go:161`) → `cli`
3a. A device the issuer does not know: 404 "the owner registers a device with device-access add" → `issuer`
3b. The project is paused (a week without calls) or down: `request` fails loud; passes already issued keep working
   (README, after "Passes from an issuer") → `cli`
4a. Outside the rule, or no rule: the request is stored as pending, one per user, a different one replacing it; the
   CLI prints the request id → `issuer`
4b. The owner runs `approve` to list and `approve <id>` to approve, at aal2 (`cli/request.go:82`) → `issuer`
4c. The user sends the same request again: the approval covers the same key, devices, kinds and agent and no more
   days, and gives exactly one pass (`handlers.ts:404`) → `issuer`
4d. The requester has no rule: `approve` is refused 409, the request stays pending → `issuer`
4e. The owner without a second factor: 403 "the owner's commands need a second factor" → `issuer`

## Frequency and target

1. Once per user, agent and task; again when a pass expires. A request inside the rule answers in one call.
2. Target: inside the rule, the pass in one command; outside it, the pass in the first `request` after `approve`.
   The calls it costs are on [`load/supabase.md`](../load/supabase.md).

## Live test on a stand

Run by `uv run pytest -m issuer tests/flow --flow-run N` against a test project (`tests/flow/test_issuer.py`).

1. Given user A with a rule, when she requests inside it, then the `passes` row has her key, her sub and the node
   key, no row holds her seed, and 10 of 10 `exec` print their marker (I2).
4a. Given a request over `max_days`, when the owner approves it, then the same request gets a pass of that length
   once, and a third time gets a new pending id (I3).
4d. Given user B with no rule, when the owner approves, then 409 and B holds no pass (I4).
4e. Given the owner at aal1, when he runs `approve`, then 403; after `mfa enroll` and a new login, it works (I8).

## Only production shows

1. The browser login (PKCE) and the token refresh against real Auth: the live runs used only `login --password`
   ([`OPEN.md`](../OPEN.md) item 5).
