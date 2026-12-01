---
load: supabase
callers: [cli, issuer]
scenarios: [request-pass, revoke-pass, import-owner-key]
---
# Load: the Supabase project (free plan)

Status: draft of 2026-11-29, code at 5922864. How many function invocations and Auth calls the issuer costs, and
what of the free plan breaks first. The limits come from
[`probes/supabase-capability.md`](../probes/supabase-capability.md).

## Formula

U users; per day r requests, a approvals, k listings of what waits, v revokes, n devices added in issuer mode.

1. `request`, `request-pass` 3: one `POST /pass` (`cli/request.go:37`); the same request again after the approval:
   one more.
2. `approve`, `request-pass` 4b: one `GET /requests` to list, one `POST /approve` per approval (`cli/request.go:82`).
3. `revoke`, `revoke-pass` 1a: one `POST /revoke` (`cli/owner.go:575`); inside it the function makes its gateway
   calls ([`load/pkarr-gateways.md`](pkarr-gateways.md)) and two to four PostgREST calls, which are not invocations.
4. `add` in issuer mode: `GET /owner-key` twice, `POST /sign-invite`, `POST /devices`: four invocations
   (`cli/owner.go:176`, `:192`, `:213`, `:344`). `pass` in issuer mode: one `POST /pass` (`cli/owner.go:413`).
5. `import`, `import-owner-key` 4: one `POST /import`, once per owner key.
6. Every invocation: one Auth `GET /auth/v1/user` inside the function (`supabase/functions/issuer/handlers.ts:248`).
7. Auth from the CLI: a login is one token grant, then a read of the factors and, with a factor, a challenge and
   a verify (`cli/mfa.go:161`); an access token lives 3600 s and is refreshed once before a call when it is
   within 60 s of expiry (`cli/issuer.go:35`).
8. Total invocations a day: f = r + 2·a + k + v + 4·n (each approval: its `POST /approve` and the request sent
   again). Supabase meters invocations a month, and monthly active users.

## Volume

1. U today: the owner and two colleagues in the field, assumed; test runs add two users each (live test docstring).
2. r, a, v today: not counted on a real project; one live run makes 19 audit rows (I7, run 4), a fair proxy for its
   invocations. Assumed for use: f ≤ 50 a day.
3. Growth: each colleague adds a few requests a week. Horizon: 12 months.

## Limit

1. 500,000 Edge Function invocations a month and 50,000 monthly active users on the free plan; 2 active projects
   per organization (supabase.com/pricing, fetched 2026-11-28; `research/standards-key-binding-and-queue-2026-11-28.md`,
   "Hosted issuers" 1). Hard on the free plan.
2. "Free projects are paused after 1 week of inactivity" (the same source). The definition of inactivity was not
   read: not checked.
3. The CLI waits at most 160 s for an answer (`cli/issuer.go:33`). The function's own time limits: not checked.

## Break point

1. By volume: 500,000 / 30 ≈ 16,600 invocations a day, about 330 times the assumed 50. Not reached in the horizon.
2. By inactivity: seven days without a call pause the project. The owner then cannot revoke a pass or issue one
   until he restores it in the dashboard; passes already issued keep working until they expire (README, after
   "Passes from an issuer"). With passes of one day and use once a week, this is the likely break (inference).
3. On breach: every issuer command fails loud with the platform's error; nothing on the device changes.

## Check

1. Not checked: no test counts invocations at two volumes; a test against the fake issuer of `cli/issuer_test.go`
   could run 1 and 2 `request`s and assert one more `POST /pass`.
2. In production: the `audit` table, one row per grant, refusal, pending request, approval, revocation, publication,
   invite, device and import; the dashboard's usage page. A pause is seen only when a command fails.
