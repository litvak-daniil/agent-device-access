# Changelog

The version of the project; the wire contract has its own number (`CONTRACT.md`, the payload field `v`).

## Unreleased

1. README and docs shortened.
2. `logout` releases this machine's passes instead of revoking them: they leave the cap of 8 live passes, and nothing
   takes a place in the owner record. It also deletes this machine's keys: the next pass is for a new key.
3. A member's rule covers the devices the member added, with the rule's kinds and days. A node key the issuer held is
   re-registered only by the owner or by the member who added it.
4. `member remove` revokes released passes while the owner record has room, and exits 1 naming the rest.
5. Upgrade: `supabase/README.md`, "Updating a project of v0.9.0". A key that an older CLI made for an agent whose pass
   has expired is not found by `logout`: delete its `request-key:<agent>` by hand.

## 0.9.0 (2026-12-01)

1. Passes from the issuer come only from the member's current rule: `approve`, `GET /requests` and `POST /approve`
   are gone. A `request` outside the rule exits 1 with the `member add` that would widen it; `request` stays for a
   pass for an agent name, or narrower than the rule.
2. `member remove` deletes the rule and the member's devices first, then revokes the member's live passes into 8
   places of the owner record that every other revoke and `import` leave free. It names the owner's own passes for the
   member with their revoke command.
3. `member add` with a narrower rule revokes the member's live passes it no longer covers.
4. Before every `info` and `exec`, a pass from the issuer is checked (`GET /me`) and replaced by a pass by the rule
   when it was revoked, does not name the device, or names an old node key.
5. The issuer keeps one node key per device name and at most 64 devices. Upgrade a project as `supabase/README.md`,
   "Updating a project of v0.8.0 to passes by rule only", says.
6. `pass --days` is 1 to 30; `revoke` of a pass that expired over a day ago is refused; `add` through an issuer says
   which issuer and owner key the device will trust.

## 0.8.0 (2026-12-01)

1. `logout` revokes the passes this machine got from the issuer before it deletes them (redeploy the function; no
   migration).
2. `update <device>` and `rollback <device>` update the node on a device through `exec`; the device rolls back by
   itself when the new node is not healthy within 2 minutes (`docs/reference.md`, "Updating and rolling back").

## 0.7.0 (2026-12-01)

1. A Mac or a Windows PC can be a device: `add --os macos|windows` prints the line for Terminal or PowerShell, and
   `join` installs a launchd daemon or a Windows service. On Linux the one line picks amd64, arm64, armv7 or armv6.

## 0.6.0 (2026-12-01)

1. Release binaries for Linux (amd64, arm64, armv7, armv6), macOS (Apple silicon, Intel) and Windows (amd64, arm64),
   each with its `.sha256`. The owner's and the users' commands run on Windows, with their store
   and config in `%AppData%\device-access`.

## 0.5.0 (2026-12-01)

1. The member flow (`docs/issuer.md`): `login <sign-in link>` and `link`, Google sign-in by default, `member add`,
   `member list`, `member remove`, a pass by rule on the first `info` or `exec`, members who add devices, and
   `remove <device>`. The owner's second factor is optional until he enrolls one.
2. `devices` with an issuer lists the issuer's devices; `info` and `exec` warn when a device looks offline.
3. Upgrade: the migration `20261201120000_issuer_lab_members.sql`, then the function, then `supabase config push`
   with the Google client.

## 0.4.0 (2026-12-01)

1. The node stops at start, naming the value, when `ALLOWED_KINDS` names an unknown kind or `published.txt` is
   unreadable.
2. A pass that `request` got from the issuer by rule renews itself at half its life.
3. A relay that floods the node no longer delays orders that arrive through the other relays.
4. For Go importers: `pkarr` exports `HTTPClient`, `AnyOK` and `ResultsText`; `OrderKind`, `AnswerKind` and
   `ChunkBytes` moved from `wire` to `nostr`.

## 0.3.0 (2026-12-01)

1. The first public release. Wire contract v3: no server of ours. The board is signed records in the Mainline DHT
   through public Pkarr gateways, the channel encrypted events through public Nostr relays; a device needs only
   outbound TCP 443 and DNS.
2. One Go binary, `device-access`, for the owner, the users and the device; a user's name, key and pass travel as one
   bundle, `DEVICE_ACCESS_BUNDLE`. `add` prints one line to paste on the device, with the sha256 of the release
   binary, and two short lines to type.
3. The optional issuer: a Supabase project that holds the owner key and grants passes by the owner's rules.

## 0.2.0 (2026-11-20)

Wire contract v2: a one-line install on a device, an HTTP relay in the middle, and the owner's command line in Python.

## 0.1 (2026-11-20)

Wire contract v1: the signed entrance contract, a Go node and a Python reference node.
