# Security

agent-device-access hands out root (SYSTEM on Windows) on devices by signature, so a flaw here is serious. Section
names in brackets point at [`CONTRACT.md`](CONTRACT.md) (the wire contract v3), [`README.md`](README.md),
[`docs/reference.md`](docs/reference.md) ("reference" below), [`docs/issuer.md`](docs/issuer.md) and
[`docs/design/supabase-issuer.md`](docs/design/supabase-issuer.md) (the issuer design, "design" below), where each
statement comes from.

## Reporting a vulnerability

1. Report it privately on GitHub: https://github.com/litvak-daniil/agent-device-access/security/advisories/new
   (this repository's Security tab, Report a vulnerability; GitHub private vulnerability reporting). Do not open
   a public issue, pull request or discussion for it.
2. Say what the attacker needs (a pass, an expired or revoked pass, a gateway or relay, a local account on the
   device, the Supabase project), the version or commit, the steps, and what happens.
3. You get a first answer within 14 days. A fix is released with an advisory that names the report, unless you ask
   not to be named.
4. There is no bug bounty.

## Supported versions

1. The project is pre-1.0. Only the newest release and `main` get security fixes.
2. A fix that changes the wire contract says so in [`CHANGELOG.md`](CHANGELOG.md) and in `CONTRACT.md`.

## Threat model

### What a device trusts

1. Only the owner public key and its own node key. The owner key comes from the invite at `join` and is written to
   node.env as `OWNER_KEY` (`/etc/device-access/node.env`, on Windows `%ProgramData%\device-access\node.env`)
   [CONTRACT "Install on a device" 1.4]; the node key is made on first start and kept in `node-key.txt` [CONTRACT
   "Parties and keys" 3, "State on disk" 1].
2. Everything else is checked: a pass must be signed by the owner key and list this device by name and node key; an
   order must be signed by the key the pass names; the owner record (the revocations) must be signed by the owner key
   and be newer than the one held [CONTRACT "Node checks" 1-8, "Board" 5.2].
3. So whoever holds the owner key controls every device that joined it. In local mode the key is in the owner's macOS
   login Keychain (on Linux and Windows, a 0600 file in `secrets/` of the config dir, `cli/store.go`), online whenever
   the computer is [reference "Known limits" 1]; in issuer mode it is a secret of the
   Supabase function (see The issuer).
4. The invite's signature does not prove who made it; that comes from the owner pasting the line from his own machine
   [CONTRACT "Payloads" 5]. The short code is a secret until the device joined: whoever learns it first can make the
   device join his own owner key; `add` watches the record and fails, and `join` and `add` print the owner key to
   compare [reference "Known limits" 8, CONTRACT D11].
5. The binary: the two short lines trust the HTTPS server of the download URL; the one line checks a sha256 before
   anything runs: the owner's (`add --sha256`), or else the one the release serves beside the binary, which `add`
   reads over https and which catches a download other than the release's file, not a release that is not the
   owner's build [CONTRACT "Install on a device", the one and the short lines, E29].

### What gateways and relays can and cannot do

The board runs on public Pkarr gateways and the channel on public Nostr relays, not run by this project; the defaults
are in [reference "Configuration, all explicit" 4]. They carry bytes: they may drop, delay, repeat, alter or forge
records and events, and serve old records; the node and the sender catch all of that [CONTRACT "Parties and keys" 4].

They can:

1. Drop or delay anything, which stops orders and answers. Withholding the newest owner record delays a revocation
   (inference: a node learns of a revocation only from a record a gateway serves [CONTRACT "Board" 5.2], so every
   gateway it uses would have to withhold it).
2. See who talks to whom: Nostr keys, times and sizes, not contents [reference "Known limits" 4]. The device record is
   public and names the device's keys and relays, not its name [CONTRACT E11].
3. Move a device's clock when most of them lie together [reference "Known limits" 3] (see The clock).
4. Rate-limit or ban: relay.damus.io bans an IP that sends more than about 5 events in 7 s; the other relays carry
   on [reference "Known limits" 4, CONTRACT "Channel" 7.2].

They cannot:

1. Read an order or an answer: each is sealed to its recipient's X25519 key [CONTRACT "Channel" 3-5].
2. Forge or alter a pass, an order, an answer or a board record: each is signed and checked by its reader [CONTRACT
   "Node checks", "Senders" 3, "Board" 3].
3. Make a device run an order twice: a repeat gets the first answer, another payload under a known id is refused
   [CONTRACT "Node checks" 9, E15].
4. Roll a reader back to an older record: the highest verified timestamp per key wins [CONTRACT "Board" 3, D4, E21].
5. Send a node or the command line elsewhere: no HTTP redirect of theirs is followed [CONTRACT E26]. (The one GET
   that follows redirects, `add`'s read of the release's `.sha256`, goes to the release host, carries no secret and
   follows https only [CONTRACT E29].)

### The issuer (optional, one Supabase project)

1. Whoever controls the Supabase project can sign any pass. Turn on a second factor for that account [design §5.1,
   [`supabase/README.md`](supabase/README.md) step 1].
2. The owner key is the function's secret `OWNER_SEED`, never logged or returned; whoever reads it can sign passes
   [design §3.4, supabase/README "Secrets and settings the function reads" 1]. It is not in Supabase Vault, which
   decrypts for any SQL session [design §4.2].
3. The admins (`ISSUER_ADMINS`) may name any user in `/pass` with no rule applied, add members, sign invites and
   register devices [design §3.3, supabase/README "Secrets and settings the function reads" 2], so an admin's login is
   worth as much as the owner key (inference).
4. The second factor is optional and enforced once enrolled [design §3.11]: an owner without a verified factor uses
   his commands from any session. So whoever steals that session (its refresh token on his machine, or his Google
   account) can sign a pass for any name, add members and devices, widen rules and revoke, and enroll a factor of his own,
   which locks the owner out of his commands until he deletes it in the dashboard. Once the owner has a verified
   factor, a session that did not use it is refused his commands; `device-access mfa enroll` adds one.
5. A member whose rule may add devices (`member add`'s default) signs invites and registers devices under new names
   only, and removes only devices he added: a name the issuer holds keeps its node key, so he cannot point the passes
   of another device at a node of his own [design §3.11]. Every such call is an audit row with his user id. A pass by
   rule names every device the rule covers, and `exec` is root on each (see `exec` is root): `member add --kinds info`
   or `--devices a,b` narrows it, and revokes the member's live passes wider than the narrowed rule [design §3.12.5].
   `member remove` deletes the rule and takes the member's devices off the list before anything else, whatever the
   owner record holds, then revokes the member's live passes into 8 places of the owner record that nothing else fills,
   a narrowed rule's revocation included
   [design §3.12.3, §3.12.4]. A pass comes only from a rule: there is no approval of a request outside it.
6. A member is the Auth user of his email: his Google or GitHub sign-in reaches it only through a verified email of
   that provider equal to the one added [docs/issuer.md "Why Google sign-in reaches the user the owner added"], so
   whoever controls that email at the provider is the member (inference).
7. A user's private key is made on the user's machine and never leaves it; the issuer sees only its public key
   [design §2, goal 1].
8. The issuer is not on the order path. When the project is paused (free plan, a week without calls) or down, passes
   already issued keep working; new passes and revocations wait until it is up [docs/issuer.md "When the project
   is paused or down", design §3.7.1]. Keep passes short.
9. Every grant, refusal, revocation, member and device change is a row of the table `audit` [design §2, goal 5].
   Taking a device off the issuer's list (`remove`) revokes nothing: a pass that names it works on it until it
   expires. Before every order the CLI checks a pass from the issuer (`GET /me`) and replaces a revoked one by a pass
   by the rule; the device itself refuses a revoked pass only once it has the owner record (up to 5 min, see
   Revocation).

### `exec` is root

1. A pass that grants `exec` is root on the device: `exec` runs `/bin/sh -c <cmd>` (`cmd.exe /S /C "<cmd>"` on
   Windows) as the node's user: root, or SYSTEM on Windows [README "Owner", CONTRACT "Kinds of command" 4.1].
   Give `exec` only to a user you would give a root shell, with a short `--days`, and revoke it when done.
2. A bundle (`DEVICE_ACCESS_BUNDLE`) is a secret like an API key: whoever holds it can run the granted kinds on the
   named devices until it expires [reference "Cloud mode and agents"].
3. Any local user of the device can reach the direct port on `127.0.0.1:7701` [reference "What runs where" 1]: send
   orders (they still need a valid pass and a signed order) and read `GET /journal`, which names order ids, senders,
   kinds and decisions, not commands or outputs [CONTRACT "Direct port", "Node checks" (the journal entry), E15].
4. The node key must stay the node's: on Linux and macOS its directory is root's alone (0700). On Windows,
   `%ProgramData%` lets every local user read and make directories, so `join` makes `%ProgramData%\device-access`
   with a DACL of its own (SYSTEM and the Administrators only) from its first moment; one that is there already must
   be a plain directory (no junction or link) owned by SYSTEM, the Administrators or the user running `join`, and
   then gets that DACL; otherwise `join` refuses it [reference "What runs where" 4].

### Revocation latency

1. An online device fetches the owner record every 5 minutes (`OWNER_RECORD_EVERY_S` 300) [CONTRACT "Board" 5.2,
   reference "Known limits" 2]; the issuer flow test measured 234.79 s [docs/issuer.md 5].
2. An offline device keeps the last list it took. A BEP44 record may leave the DHT about 2 hours after its last put;
   devices re-announce the owner record every hour, but when every device was offline longer than that, a device
   that comes back may not find the revocation: run the same `revoke` again [reference "Known limits" 2].
3. A revoked pass stays listed until a day after it expires; about 24 fit in one record, and beyond that `revoke`
   fails loud [CONTRACT E7]. With an issuer every revoke but `member remove` stops at 16, so one member remove always
   has room for a member's 8 live passes; a second member remove while the first one's passes are still listed may
   not, and then deletes the rule and says until when the passes stay valid [design §3.12.3].
4. In issuer mode a revocation also needs the project to be up (see The issuer, 8).

### The clock

1. A device takes its time from the `Date` headers of the gateways and relays, since a 443-only firewall drops NTP.
   The clock moves only when most sources, and at least two, agree within 5 s [CONTRACT "Clock", D6, E18; reference
   "Known limits" 3].
2. One lying source cannot move it; most of them together can, and the pass expiry and the order window are checked
   against that time [CONTRACT "Node checks" 2 and 8], so they could make an expired pass pass or a valid one fail
   (inference).
3. Until the sources first agree, orders wait on the channel and the direct port answers 503 [CONTRACT E18, E28].
4. A device whose clock is so far behind that TLS certificates are not yet valid reaches no source; a suspend leaves
   the device behind by the time suspended, for up to an hour [reference "Known limits" 3, CONTRACT "Clock"].

### Cryptography

1. Ed25519 for every signature; X25519, HKDF-SHA256 and ChaCha20-Poly1305 for the envelope; BIP340 Schnorr over
   secp256k1 for Nostr events, from btcec [CONTRACT "Parties and keys" 5, "Channel" 1 and 5, D9].
2. No forward secrecy against a party's own key: each envelope has a fresh sender key, but the recipient's X25519 key
   is derived from its long-lived seed [CONTRACT "Channel" 5, "Parties and keys" 5], so whoever later learns a
   device's node key can open the orders recorded to it, and a user's seed the answers (inference).

### Other known limits

From [reference "Known limits"]:

1. `answers.jsonl` on the device keeps every answer to an order its sender signed under a valid pass and is never
   pruned (5).
2. One order runs at a time on a device; a long `exec` holds the rest, at most 600 s (6).
3. The one line keeps the one-time invite key in the shell's history until `add` pinned the device (7).
4. The record under a short code may leave the board 2 hours after its last put (9).
5. A device is Linux with systemd, macOS or Windows (10).

### Not covered

1. No outside security audit has been done. The design went through three fresh-context reviews, whose fixes are
   the decisions E15-E28 [CONTRACT, the opening "Status" paragraph and "Decisions"].
2. A device that is already compromised, the owner's Mac, and the user's machine are out of scope: each holds keys
   this model trusts. Outside the macOS Keychain those keys are 0600 files in the config dir; on Windows the 0600 is
   no access list, and a file there is as private as its directory, `%AppData%\device-access` by default
   [CONTRACT "Parties and keys" 2].
