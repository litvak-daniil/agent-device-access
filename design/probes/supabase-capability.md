# Probe: what the Supabase project can and cannot do for the issuer

Status: draft of 2026-11-29. Kind: capability, compiled: nothing ran for this page. Modules:
[`issuer`](../modules/issuer.md), [`cli`](../modules/cli.md).

## Question

Can one free Supabase project log users in with a second factor, run the issuer function with the owner key as a
secret, and keep its tables private, and what does the free plan allow?

## Contract under test

C3 of [`SYSTEM.md`](../SYSTEM.md) (issuer design §3.3, §3.8.4) and the setup of
[`supabase/README.md`](../../supabase/README.md).

## What ran

1. Kind of run: compiled from docs/probes/evidence-2026-11-28/issuer-* (2026-11-28/29) and research (2026-11-28)
2. Who ran it, how much was re-checked: the live test `tests/flow/test_issuer.py` and one hand smoke run, by an
   agent; the plan's limits were fetched by a research agent and grepped verbatim by the main session
   (`research/standards-key-binding-and-queue-2026-11-28.md`, "Hosted issuers" 1). None re-checked for this page.
3. Command: `uv run pytest -m issuer tests/flow --flow-run N`, N = 1 to 4, against a test project with a test
   owner key; transcripts `issuer-run{1,2,3,4}.txt` and `.json`, and `issuer-smoke.txt`.
4. Cases: 4 of 4 runs passed; I1 to I7 in runs 1 and 2, I1 to I9 in runs 3 and 4 (`criteria` in each `.json`).

## Result

1. Authentication: a password grant answers an access token with `expires_in` 3600
   (`grep -o '"expires_in": [0-9]*' issuer-run4.txt`: 3 of 3). With no token the function answers 401, before any
   route (`issuer-smoke.txt`, step 3).
2. Second factor: an aal1 owner gets 403 on `approve`; `mfa enroll` gives a TOTP factor (SHA1, 6 digits, 30 s);
   the next login with a code stores an aal2 session and `approve` works (I8, runs 3 and 4).
3. Free plan, as published: "500,000" Edge Function invocations, "50,000 monthly active users", "Limit of 2 active
   projects.", "Free projects are paused after 1 week of inactivity." (supabase.com/pricing, fetched 2026-11-28 by
   the research above). Both projects of the owner's organization were inactive that day.
4. Latency: one smoke call each: password login 0.60 s, `GET /owner-key` 0.87 s, `GET /requests` 0.27 s.
5. Function runtime: Ed25519 signing with the owner seed works: passes from the issuer were taken by a device in
   every run (I2: 10 of 10 `exec`); the runtime's WebCrypto Ed25519 was a question before (research, "Hosted
   issuers" 2).
6. Wall time of an issuer-mode `add`, from the command to "ready": 44.54, 28.36, 65.65 and 15.22 s in runs 1 to 4
   (`measured.add_wall_s` in each `.json`).
7. Token refresh and the browser login: 0 `grant_type=refresh` and 0 `grant_type=pkce` lines in the four
   transcripts (`grep -c 'grant_type=refresh' docs/probes/evidence-2026-11-28/issuer-run*.txt`); the CLI's own Auth
   calls are not transcribed, and no step waits for a token to expire (`tests/flow/test_issuer.py:67-74`).

## What it means for the design

1. The free project is enough by volume ([`load/supabase.md`](../load/supabase.md)); its weak point is the pause
   after a week, which stops new passes and revocations until it is woken (issuer design §3.7.1).
2. The owner key's protection is the Supabase account's login and second factor (research, "Hosted issuers",
   inference).

## Not checked

1. Refresh and PKCE against real Auth ([`OPEN.md`](../OPEN.md) item 5); GitHub sign-in end to end.
2. A paused project: how a call fails and how long waking takes. The function's CPU and wall-time limits.
3. `verify_jwt` with asymmetric JWT keys; what `config push` really sends (review round 2, "Not checked" 1).
