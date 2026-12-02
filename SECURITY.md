# Security

agent-device-access hands out root (SYSTEM on Windows) on devices by signature, so a flaw here is serious. References
in brackets point at [`CONTRACT.md`](CONTRACT.md), [`docs/reference.md`](docs/reference.md) ("reference"),
[`docs/issuer.md`](docs/issuer.md) and [`docs/design/supabase-issuer.md`](docs/design/supabase-issuer.md) ("design").

## Reporting a vulnerability

1. Report it privately on GitHub: https://github.com/litvak-daniil/agent-device-access/security/advisories/new
   (this repository's Security tab, Report a vulnerability). Do not open a public issue, pull request or discussion.
2. Say what the attacker needs (a pass, an expired or revoked pass, a gateway or relay, a local account on the
   device, the Supabase project), the version or commit, the steps, and what happens.
3. You get a first answer within 14 days. A fix is released with an advisory that names the report, unless you ask
   not to be named.
4. There is no bug bounty.

## Supported versions

Pre-1.0: only the newest release and `main` get security fixes. A fix that changes the wire contract says so in
[`CHANGELOG.md`](CHANGELOG.md) and in `CONTRACT.md`.

## Threat model

### What a device trusts

1. Only the owner public key, from the invite at `join` (`OWNER_KEY` in node.env), and its own node key
   [CONTRACT "Install on a device", "Parties and keys"]. Everything else is checked: a pass signed by the owner key
   that names this device by name and node key, an order signed by the key the pass names, an owner record signed by
   the owner key and newer than the one held [CONTRACT "Node checks", "Board"].
2. So whoever holds the owner key controls every device that joined it. It is in the owner's store in the local mode
   ([reference, Known limits 1](docs/reference.md#known-limits)) and a secret of the Supabase function with an issuer.
3. The invite's signature does not prove who made it; the owner pasting the line from his own machine does
   [reference, Known limits 7 and 8](docs/reference.md#known-limits).
4. The binary: the one line checks a sha256 before anything runs, the owner's (`add --sha256`) or the one the release
   serves beside the binary, which catches another download, not a release that is not the owner's build. The two
   short lines trust the HTTPS server alone [CONTRACT E29].

### Gateways and relays

The board and the channel run on public Pkarr gateways and Nostr relays, not run by this project. They can drop or
delay anything, a revocation too, rate-limit or ban, see who talks to whom, and, when most of them lie together, move
a device's clock [reference, Known limits 3 and 4](docs/reference.md#known-limits).

They cannot read an order or an answer (each is sealed to its recipient), forge or alter a pass, an order, an answer
or a board record (each is signed), make a device run an order twice unless most of them move its clock together,
roll a reader back to an older record, or send the node or the CLI elsewhere: no redirect of theirs is followed
[CONTRACT "Parties and keys" 4, E15, E21, E26, E30].

### The issuer

1. Whoever controls the Supabase project, or reads the function's secret `OWNER_SEED`, can sign any pass. Turn on a
   second factor for the Supabase account [`supabase/README.md`](supabase/README.md) step 1. The seed is not in
   Supabase Vault, which decrypts for any SQL session [design §4.2].
2. An admin (`ISSUER_ADMINS`) may sign a pass for any name with no rule, add members, sign invites and register
   devices: his login is worth the owner key.
3. The owner's second factor is optional and enforced once enrolled [design §3.11]. Without one, whoever steals his
   session (its refresh token, or his Google account) can do what he can, and enroll a factor that locks him out of
   his commands until he deletes it in the dashboard. `device-access mfa enroll` closes this.
4. A member who may add devices registers new names only, and removes only devices he added: he cannot point another
   device's passes at a node of his own. A pass by rule names every device the rule covers, and `exec` is root on
   each: narrow the rule with `member add --kinds info` or `--devices a,b`.
5. A member is the Auth user of his email; a Google or GitHub sign-in reaches it only through a verified email equal
   to the one added [design §3.11.2]. Whoever controls that email at the provider is the member.
6. The issuer is not on the order path: while the project is paused or down, issued passes keep working, and new
   passes and revocations wait. Every grant, refusal, revocation, member and device change is a row of `audit`.

### `exec` is root

1. A pass that grants `exec` is root on the device (SYSTEM on Windows) [CONTRACT "Kinds of command"]. Give it only to
   someone you would give a root shell, with a short `--days`, and revoke it when done.
2. A bundle (`DEVICE_ACCESS_BUNDLE`) is a secret like an API key: whoever holds it runs the granted kinds on the named
   devices until it expires.
3. Any local user of the device can reach the direct port on `127.0.0.1:7701`: send orders (they still need a valid
   pass and a signed order) and read `GET /journal` (the newest 1000 order ids, senders, kinds and decisions, not
   commands or output). A connection must send its request within 10 s for the header and 30 s in all
   [CONTRACT "Direct port"].
4. The node key stays the node's: its directory is root's alone (0700); on Windows `join` gives
   `%ProgramData%\device-access` a DACL of SYSTEM and the Administrators only; one already there must be a plain
   directory owned by SYSTEM, the Administrators or the user running `join` [reference "What runs where" 4].

### Revocation

1. An online device takes a revocation within 5 minutes; one that was offline may miss it
   ([reference, Known limits 2](docs/reference.md#known-limits)). With an issuer, a revocation also needs the project
   to be up.
2. One owner record lists about 24 revoked passes, each until a day after it expires; beyond that `revoke` fails loud
   [CONTRACT E7]. With an issuer, 8 of them are kept for `member remove` [docs/issuer.md "Revoke"].

### The clock

A device takes its time from the gateways and relays; until they first agree, orders wait [CONTRACT "Clock", E18,
E28]. Most sources lying together could make an expired pass pass or a valid one fail, and, by moving the time back
by more than about 630 s, run a recorded order again while its pass is valid [CONTRACT E30]
([reference, Known limits 3](docs/reference.md#known-limits)).

### Cryptography

1. Ed25519 for every signature; X25519, HKDF-SHA256 and ChaCha20-Poly1305 for the envelope; BIP340 Schnorr over
   secp256k1 for Nostr events, from btcec [CONTRACT "Parties and keys" 5, "Channel"].
2. No forward secrecy against a party's own key: the recipient's X25519 key is derived from its long-lived seed, so
   whoever later learns a device's node key can open the orders recorded to it, and a user's seed the answers.

### Not covered

1. No outside security audit has been done.
2. A device that is already compromised, the owner's computer, and the user's machine are out of scope: each holds
   keys this model trusts. On Windows a 0600 file is no access list: a key file there is as private as
   `%AppData%\device-access` [CONTRACT "Parties and keys" 2].
3. The other known limits: [reference, Known limits](docs/reference.md#known-limits).
