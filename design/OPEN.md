# Open questions

Status: draft of 2026-11-29, code at 5922864. Each item: the question, the checked facts, a proposed answer, and the
level it belongs to. Items 1 to 6 are the open findings of review round 2 of the issuer branch
(`.worktrees/agent-device-access-issuer-review-2.md`, outside the repository; its anchors are at 5e3bc2e, and the
code they point at is unchanged at 5922864). The pages follow the proposal only where an item says so. Numbers never
change; a decided item points to its decision.

## By level

1. FLOW: items 8, 10, 11, 13, 14. flows: items 13, 14. SYSTEM: items 2, 3. modules: items 1 to 6, 9.
   probes and load: items 5, 7, 12.

## Items

1. **Cap the live passes of each user?** Level: modules (`issuer`), load (`board`). Facts: a request inside the
   rule is granted with no count (`supabase/functions/issuer/handlers.ts:326-329`, `issuer_grant`); the owner
   can revoke at most 24, or 8 once users hold their 16; review B1 drew 30 passes and the owner revoked 24 (HIGH,
   by a probe). Proposed: in `issuer_grant`, refuse a pass when the user already holds K live, unrevoked,
   unexpired passes, counted under a per-user advisory lock as `issuer_request` does; K = 8, so the owner can always
   revoke every pass of one compromised user. **Decided 2026-11-30: K = 8** (design §3.9, migration
   `20261130120000_issuer_live_pass_cap.sql`).
2. **The Mac's local revoke writes when no gateway answers its board check.** **Closed 2026-11-29** (review round 2
   fixes, commit 6331c43). Level: modules (`cli`), SYSTEM rule 3.
   Facts: `highest` ignores gateway errors and returns the floor (`cli/board.go:103`); the state is stored before
   the publish (`cli/owner.go:493`); a failed revoke run again publishes the Mac's list without the issuer's
   revocations (review B2, HIGH, by a probe). Proposed: require one gateway's answer (a verified record or a 404)
   before writing, as the issuer's `answered` does, and compare with the timestamp read back after the last
   successful write. Pages follow ([`decisions/0015`](decisions/0015-one-writer-of-the-owner-record.md)).
3. **The issuer's read-back accepts a newer foreign record.** **Closed 2026-11-29** (review round 2 fixes, commit
   6331c43). Level: modules (`issuer`). Facts: success needs one
   gateway serving the new timestamp, even when another serves a newer one (`handlers.ts:545`); two revokes seconds
   apart give the first a false 502 (review B3 MEDIUM, B4 LOW). Proposed: take the newest of the read-back; above
   the stored state, read the state again: equal or above is a parallel revoke of its own (200), else 409.
4. **A local `pass` after the move cannot be revoked.** **Closed 2026-11-29** (review round 2 fixes, commit 6331c43).
   Level: modules (`cli`). Facts: the Mac still signs with the
   Keychain key (`cli/owner.go:357`); the issuer answers 404 to its revoke and the Mac's revoke refuses (review B5,
   LOW). Proposed: refuse a local `pass` once the board holds an owner record the Mac did not publish, naming
   `import`.
5. **No live check of the token refresh and the browser login.** **Closed 2026-11-29** (review round 2 fixes, commit
   6331c43). Level: probes (`supabase-capability`). Facts: 0
   refresh and 0 PKCE grants in the four transcripts; the design says the live test covers a refresh (issuer
   design §3.8.6; review B6, LOW). Proposed: add a step to I8 that refreshes, and one GitHub login by hand.
6. **Four issuer fields reach the terminal unfiltered.** **Closed 2026-11-29** (review round 2 fixes, commit 6331c43).
   Level: modules (`cli`). Facts: request ids, a jti in an
   error and the `approve` list (`cli/request.go:44-45`, `:105-106`, `cli/issuer.go:367`; review B7, LOW).
   Proposed: pass them through `withoutControls`, like the rest.
7. **The default download URL answers 404.** **Closed 2026-12-01:** the default is the versioned release asset
   `releases/download/<ReleaseTag>/device-access-linux-<arch>` (`cli/release.go`), and `add` prints one line to paste
   that checks the release's sha256; release v0.3.0 of this repository holds the files, built by
   `.github/workflows/release.yml`. Level: probes and load
   (holes `release-host-capability`,
   `release-host-data`, `release-host` of `node`). Facts: `add` defaults to the builds repository's GitHub Pages
   (`cli/owner.go:34`); on 2026-11-29 `gh api repos/<owner>/agent-device-access-builds --jq .has_pages` says false
   (`<owner>` as in that URL), the URL answers 404 (`curl -s -o /dev/null -w '%{http_code}' -L <url>`), and the
   repository's only release is `v0.0.0-test.16b7710`, with the old node's binaries. Proposed: versioned release
   assets (`releases/download/v<version>/device-access-linux-<arch>` with a `.sha256`), `add`'s default naming the
   version it was built as, the README's install line printing `--sha256`; then a capability probe (fetch, size,
   sha256) and a load page (one download per join). Pages do not follow yet.
8. **Bind a pass to a machine or an account?** Level: FLOW. Facts: issuer mode makes the user's key on her machine
   ([decision 0016](decisions/0016-users-make-their-own-keys.md)); a key that cannot leave the machine needs P-256 or
   a TPM (`research/standards-key-binding-and-queue-2026-11-28.md`). Proposed: nothing more now; revisit on a leaked
   store.
9. **Check the pass before the queue, and a queue per sender?** Level: modules (`node`). Facts: one queue of 64 for
   all senders, filled before any pass check (`node/link.go:236`); one long `exec` holds all others up to 600 s
   (`docs/status.md`, decision open 2). Proposed: check checks 1 to 4 before queueing, serve senders in turn
   (Kubernetes APF, RFC 8290, in the research above). Pages do not follow yet.
10. **A backup or an offline copy of the owner key?** Level: FLOW. Facts: the key is in the Mac's Keychain and, after
    the move, in the function's secrets; a node trusts one owner key (`docs/status.md`, decision open 3). Proposed:
    one offline copy of the seed, kept by the owner; two trusted keys only with a contract change.
11. **The lab device's own firewall and SSH settings.** Level: FLOW, outside the product. Facts: on the real device
    the firewall was off and SSH took passwords (`docs/probes/jetson-2026-11-28.md`, item 7); the owner declined a
    change on 2026-11-20 (`docs/status.md`, decision open 4). Proposed: the owner's decision; not this product's.
12. **The gateways' rate-limit windows, and repeated revokes.** Level: load (`pkarr-gateways`). Facts: limits 10, 50,
    1000 with no window recorded; a revoke of a pass revoked already publishes again, 3 requests per gateway, with no
    per-user limit (review NOTE 2); `add` polls 16 times a minute. Proposed: a capability probe that counts requests
    to the first 429 per gateway; answer a repeated revoke without publishing when the board serves the state.
13. **No scenario for a new owner key.** Level: flows. Facts: the only way out of item 1's case is a new owner key and
    a new join of every device (review B1). Proposed: a scenario page `rotate-owner-key`. Pages do not follow yet.
14. **No scenario for updating the node remotely.** Level: flows. Facts: asked on 2026-11-20, not started
    (`docs/status.md`, "Code" 3). Proposed: a scenario page with rollback. Pages do not follow yet.
