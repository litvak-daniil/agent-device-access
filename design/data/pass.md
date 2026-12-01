---
data: pass
sources: [pkarr-gateways, supabase]
used_by: [cli, issuer, node]
---
# Data: the pass and the bundle

Status: draft of 2026-11-29, code at 5922864. The pass is the token of CONTRACT.md, "Payloads" 1, signed by the owner
key: `{"v":3,"typ":"token","sub","sender_key","hosts":[{"name","key"}],"kinds","exp","jti"}`. Listed in
[`SYSTEM.md`](../SYSTEM.md), Data map. Made by [`cli`](../modules/cli.md) or [`issuer`](../modules/issuer.md),
checked by [`node`](../modules/node.md).

## Value 1: `hosts`, each device by name and node key

1. Source: the device's enrollment record on the board, under the one-time invite key (CONTRACT.md, "Board" 5.3),
   read through the gateways at `add`.
2. How obtained: pinned as `<name> <node key>` in `known_devices` (`cli/owner.go:328`); in issuer mode also sent to
   the issuer's `devices` table (`POST /devices`, `cli/owner.go:344`).
3. Derivation: none; the name as typed at `add`, the key as the device published it.
4. Where used: the node takes a pass only with an entry of both its name and its key (check 6, D1); the sender
   takes the node key from here to find the device record (`run-command` 2).
5. Fallback when missing: none; `pass` refuses a device not enrolled, the issuer answers 404.
6. Known hardcodes: none found by `grep -rn '"hosts"' cli supabase/functions/issuer/*.ts`, outside tests.

## Value 2: `exp`, the expiry

1. Source: the clock of the machine that signs: the owner's Mac (`cli/owner.go:378`) or the function's runtime
   (`supabase/functions/issuer/handlers.ts:419`).
2. Derivation: now + days × 86,400 s, whole seconds. Days: `--days`, 7 by default for `pass` (`cli/cli.go:322`), 1
   for `request` (issuer design §6); at most 30 in the issuer (`supabase/functions/issuer/lib.ts:13`).
3. Where used: the node refuses at `exp <= now` against its corrected time ([`data/clock.md`](clock.md));
   `status` prints it; the ledger keeps it to drop old ids a day after.
4. Fallback: none; a pass has one expiry.
5. Known hardcodes: the defaults above; the local `pass` has no upper bound on `--days`.

## Value 3: `jti`, the pass id

1. Source: 16 random bytes as 32 lowercase hex (`cli/owner.go:391`; `handlers.ts` `grant`, `deps.randomBytes(16)`).
2. Where used: the ledger (Keychain item `passes`, table `passes`), `revoke <jti>`, the owner record's list.
3. Not a secret: ids are public in the owner record.

## Value 4: `sub` and `sender_key`, who holds the pass

1. Source of `sub`: local mode, the name the owner types; issuer mode, the rule's `sub`, or `<sub>_<agent>` with
   `--agent` (`supabase/functions/issuer/lib.ts:207`, `subFor`; a rule's sub has no `_`, so the name splits one way).
2. Source of `sender_key`: local mode, a key the owner's `pass` makes and puts in the bundle (`cli/owner.go:386`);
   issuer mode, the user's own key made on her machine (`cli/request.go:61`).
3. Where used: check 4 (the order must be signed by `sender_key`); the journal's `sender`; the CLI checks that `sub`
   is the user's name and `sender_key` the seed's public key (CONTRACT.md, "Senders" 2).

## Value 5: `kinds`

1. Source: `--kinds`, `info,exec` by default for `pass`, `info` for `request`; the issuer's rule lists the allowed.
2. Derivation: none; each must be one of `echo`, `sleep`, `info`, `exec` (`wire/payloads.go:23`).
3. Where used: checks 7; and the device's own `ALLOWED_KINDS`, from the invite.

## Value 6: the bundle (local mode only)

1. b64 of `{"v":3,"typ":"bundle","sender","seed","pass"}` (`cli/user.go:42`): a secret, the sender's seed travels
   with the pass. In issuer mode no bundle exists; the pass alone is not a secret.

## Not covered here

1. The invite and the short code: [`data/device-record.md`](device-record.md), Value 3.
