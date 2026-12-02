# How agent-device-access works

For someone who will read or change the code. This file follows each path from the command to its effect and names
the code of every step; [`CONTRACT.md`](CONTRACT.md) says what goes over the wire and onto disk. A code reference is a
link whose text is `package.Function` or `Type.Method` and whose target is the file that declares it, as
[`Node.Handle`](node/node.go); in the issuer's TypeScript, `module.function`, as
[`handlers.passRoute`](supabase/functions/issuer/handlers.ts). `internal/archdoc` fails when such a link names a file
or a declaration that is not there.

## The parties and what each holds

1. **Owner**: in the store (the login Keychain, or 0600 files) the owner key (`owner-key`), the open invites
   (`invite:<device>`, `short-code:<device>`), the ledger of passes (`passes`) and the revocations (`revocations`);
   the pinned devices in `known_devices`. In issuer mode the issuer holds the key, the ledger and the revocations.
2. **User**: its seed and the pass that names its public key, together the bundle (`DEVICE_ACCESS_BUNDLE`, or the
   store item `sender:<name>`). From the issuer also `renewal:<name>`, `request-key[:<agent>]`, `request-agents`,
   `issuer-passes` and `issuer-session`, and the file `<config dir>/sign-in-link`.
3. **Device**: the node, a service of the OS. `node.env` holds its name, the owner's key, the gateways, the relays and
   the allowed kinds; the state directory its key (`node-key.txt`), the answers (`answers.jsonl`), the journal and the
   newest owner record. Paths per OS: `node/paths_<os>.go`.
4. **Board**: two public Pkarr gateways in front of the Mainline DHT. **Channel**: three public Nostr relays. Both
   are trusted for nothing (CONTRACT "Parties and keys" 4).
5. **Issuer** (optional): one Supabase project with the owner seed as the function's secret, the rules, the
   registered devices, the passes, the revocations and the audit (`supabase/migrations`).

Each party keeps one secret, its Ed25519 seed; its Nostr and X25519 keys are derived from it
([`keys.Derive`](keys/keys.go)).

## From a command to its code

[`main.main`](cmd/device-access/main.go) calls [`cli.Main`](cli/cli.go), which maps an error to exit code 1 (255 for
`exec`). [`cli.dispatch`](cli/cli.go) finds the command in the table `commands` of [`cli/cli.go`](cli/cli.go). The
device's commands run without opening anything else; every other command first opens the store
([`cli.openStore`](cli/store.go)), the board ([`cli.openBoard`](cli/board.go)), the known devices and the issuer
([`cli.openIssuer`](cli/issuer.go), [`cli.storedSignInLink`](cli/signin_link.go)), so that a bad configuration is the
error ([`cli.openEnv`](cli/cli.go)). [`cli.openOwner`](cli/owner.go) is the one place that picks where the owner key
lives: `localMode` (cli/owner_local.go) or `issuerMode` (cli/owner_issuer.go), behind the interface `ownerMode`.

## Add a device

1. **`add jetson-1` on the owner's computer** checks its flags, picks the release binaries of the OS and reads their
   sha256, and makes the owner key when there is none. [`owner.add`](cli/owner.go),
   [`addOptions.downloads`](cli/owner.go), [`cli.readChecksums`](cli/owner.go), [`cli.fetchChecksum`](cli/release.go),
   [`localMode.ensureKey`](cli/owner_local.go).
2. **The invite**, with a one-time invite key, is signed by the owner key or by the issuer's `POST /sign-invite`.
   [`owner.invite`](cli/owner.go), [`issuer.signInvite`](cli/issuer.go),
   [`handlers.requireAdder`](supabase/functions/issuer/handlers.ts),
   [`handlers.signInviteRoute`](supabase/functions/issuer/handlers.ts); CONTRACT "Payloads" 5.
3. **The short code** seals the invite in a board record; `add` prints the one line and the two short lines, then
   waits. [`owner.publishCode`](cli/code.go), [`Code.Seal`](shortcode/shortcode.go), [`cli.oneLine`](cli/lines.go),
   [`cli.shellLine`](cli/lines.go), [`cli.powershellLine`](cli/lines.go), [`cli.shortLines`](cli/lines.go); CONTRACT
   "Short code".
4. **`join` on the device** requires root and opens and checks the invite.
   [`node.requireAdmin`](node/service_linux.go), [`cli.runJoin`](cli/device.go), [`node.Join`](node/install.go),
   [`node.readInvite`](node/install.go), [`node.inviteUnderCode`](node/install.go),
   [`wire.OpenInvite`](wire/payloads.go); CONTRACT "Install on a device".
5. **Enrollment, then install.** The node key is made in a directory only root can open
   ([`node.privateDir`](node/service_windows.go) on Windows), the enrollment record is published under the invite
   key, and only then the binary, `node.env` and the service are installed and started.
   [`node.enrollAndConfigure`](node/install.go), [`node.publishEnrollment`](node/install.go),
   [`node.replaceMovingAside`](node/install.go), [`node.startService`](node/service_linux.go),
   [`node.startService`](node/service_darwin.go), [`node.startService`](node/service_windows.go),
   [`node.waitForHealth`](node/install.go). `check` and `uninstall`: [`node.Check`](node/check.go),
   [`node.Uninstall`](node/install.go).
6. **Back on the owner's computer**, `add` polls the enrollment records and watches the code's record, pins the
   device, registers it with the issuer, and waits for its device record. [`owner.waitForEnrollment`](cli/owner.go),
   [`owner.enrollment`](cli/owner.go), [`owner.watchCode`](cli/code.go), [`owner.pinAndUseUp`](cli/owner.go),
   [`issuerMode.registerDevice`](cli/owner_issuer.go), [`handlers.devicesRoute`](supabase/functions/issuer/handlers.ts),
   [`owner.waitForDeviceRecord`](cli/owner.go). `enroll`: [`owner.enroll`](cli/owner.go); `remove`:
   [`owner.remove`](cli/owner.go), [`knownDevices.unpin`](cli/board.go),
   [`handlers.deviceRemoveRoute`](supabase/functions/issuer/handlers.ts).
7. **The node runs**: it reads `node.env`, settles an order cut by a restart, fetches the owner record, publishes its
   device record hourly, opens the relays and serves the direct port. [`node.Run`](node/run.go),
   [`node.runService`](node/service_windows.go), [`node.loadConfig`](node/config.go),
   [`Node.recoverRunning`](node/node.go), [`Board.run`](node/board.go), [`Board.publishOwn`](node/board.go),
   [`Link.start`](node/link.go); CONTRACT "Node behaviour".

## Give a pass locally

1. **`pass claude --devices jetson-1 --days 1`** makes the user's key pair. [`cli.runPass`](cli/owner.go),
   [`owner.pass`](cli/owner.go).
2. **Signing.** Every device must be pinned; the pass names each by name and node key, is signed with the owner key,
   and its jti goes to the ledger. [`localMode.signPass`](cli/owner_local.go), [`wire.Sign`](wire/blob.go); CONTRACT
   "Payloads" 1. In issuer mode the issuer signs it: [`issuerMode.signPass`](cli/owner_issuer.go),
   [`handlers.requireOwner`](supabase/functions/issuer/handlers.ts).
3. **The bundle** goes to stdout, the warning and the revoke command to stderr. [`cli.bundleText`](cli/user.go).

## Add a member

1. **`member add anna@example.com`** sends `POST /member-add`. [`cli.runMember`](cli/member.go).
2. **The issuer** takes only the owner, finds or creates the Auth user, and writes the rule.
   [`handlers.memberAddRoute`](supabase/functions/issuer/handlers.ts),
   [`lib.subBaseFromEmail`](supabase/functions/issuer/lib.ts).
3. **A narrower rule** revokes the member's live passes it no longer covers.
   [`handlers.revokeMemberPasses`](supabase/functions/issuer/handlers.ts).
4. **`member remove`** deletes the rule and the member's devices, then revokes the member's live passes.
   [`handlers.memberRemoveRoute`](supabase/functions/issuer/handlers.ts), [`cli.memberRemove`](cli/member.go).

## Get a pass from the issuer

1. **`login <sign-in link>`** keeps the link, signs in through the browser (OAuth PKCE) or with a password, asks the
   second factor when there is one, and keeps the session. [`cli.runLogin`](cli/user.go),
   [`cli.issuerFromLink`](cli/signin_link.go), [`cli.login`](cli/login.go), [`cli.loginPassword`](cli/login.go),
   [`issuer.secondFactor`](cli/mfa.go), [`cli.keepLogin`](cli/login.go).
2. **The first pass.** For a logged-in user without a pass, `GET /me` gives the rule; a rule that covers the device
   gives a `POST /pass` for this machine's key. [`cli.userFor`](cli/request.go), [`cli.firstPass`](cli/request.go),
   [`cli.coverErr`](cli/request.go), [`issuer.me`](cli/member.go),
   [`handlers.meRoute`](supabase/functions/issuer/handlers.ts).
3. **`request`**, a pass by the rule for an agent name or narrower than it. [`cli.request`](cli/request.go),
   [`cli.requestKey`](cli/request.go), [`issuer.requestPass`](cli/issuer.go).
4. **The issuer decides**: the owner by `sub`, anyone else by the rule, re-read under the user's lock, with the cap of
   8 live passes. [`handlers.authenticate`](supabase/functions/issuer/handlers.ts),
   [`handlers.passRoute`](supabase/functions/issuer/handlers.ts),
   [`handlers.outsideRule`](supabase/functions/issuer/handlers.ts),
   [`handlers.ruleHosts`](supabase/functions/issuer/handlers.ts),
   [`handlers.hostsFor`](supabase/functions/issuer/handlers.ts),
   [`handlers.grant`](supabase/functions/issuer/handlers.ts).
5. **Keeping the pass**: `issuer-passes`, then `renewal:<name>`, then `sender:<name>`. [`cli.getPass`](cli/request.go),
   [`cli.issuedIdentity`](cli/issuer.go), [`cli.recordIssued`](cli/logout.go), [`cli.newRenewal`](cli/renewal.go).
6. **Before every order** the pass is checked with the issuer and renewed by the rule
   ([`docs/issuer.md`](docs/issuer.md), "Renewal"). [`cli.checkedPass`](cli/renewal.go), [`cli.staleReason`](cli/renewal.go), [`cli.byRule`](cli/request.go),
   [`renewal.due`](cli/renewal.go), [`cli.lockRenewal`](cli/renewal.go), [`cli.failed`](cli/renewal.go).
7. **`use`** keeps a bundle under the same lock. [`cli.use`](cli/user.go).
8. **`logout`** releases this machine's passes at the issuer (nothing is published), then deletes them, the request
   keys and the session. [`cli.logout`](cli/logout.go), [`cli.heldPasses`](cli/logout.go),
   [`cli.deleteRequestKeys`](cli/logout.go), [`issuer.release`](cli/issuer.go),
   [`handlers.releaseRoute`](supabase/functions/issuer/handlers.ts).

## Run a command

`exec` and `info` take this path; CONTRACT "Senders", "Channel" and "Node checks" specify it.

1. **`exec jetson-1 -- uname -a`** joins the words after `--` and waits for `--timeout-s` plus 30 s.
   [`cli.runExec`](cli/user.go), [`cli.runInfo`](cli/user.go), [`cli.ask`](cli/user.go).
2. **Load the pass**: the bundle or the store item; its `sub` and `sender_key` must match the user.
   [`cli.loadIdentity`](cli/user.go), [`cli.identityFrom`](cli/user.go).
3. **Find the device**: its node key from the pass, its newest verified device record from every gateway, never
   older than one seen before. [`board.newest`](cli/board.go), [`board.raiseFloor`](cli/board.go),
   [`Client.GetNewest`](pkarr/client.go), [`records.ParseDevice`](records/records.go).
4. **The order**, signed with the user's key and sent with the pass. [`cli.orderMessage`](cli/user.go).
5. **Through the relays**: sealed to the device's X25519 key and published; every 10 s without an answer, a fresh
   copy. [`channel.Open`](channel/channel.go), [`Channel.Deliver`](channel/channel.go),
   [`Channel.publish`](channel/channel.go), [`Channel.reconnectLost`](channel/channel.go),
   [`nostr.OrderEvent`](nostr/channel.go), [`envelope.Seal`](envelope/envelope.go).
6. **The device receives**: each relay's read loop checks its own events and drops copies.
   [`relayPool.relayLoop`](node/relays.go), [`relayPool.connect`](node/relays.go), [`inbound.deliver`](node/inbound.go),
   [`inbound.openOrder`](node/inbound.go), [`dropLog.drop`](node/inbound.go).
7. **One order at a time**, once the clock's sources agree; the direct port hands its orders to the same function.
   [`Link.workLoop`](node/link.go), [`Clock.WaitSettled`](clock/clock.go), [`Node.Handle`](node/node.go),
   [`node.directHandler`](node/direct.go).
8. **The checks**, in order; the first failure refuses. [`wire.PeekOrder`](wire/order_id.go),
   [`Node.check`](node/node.go), [`Revocations.Has`](node/revocations.go), [`Node.namedIn`](node/node.go),
   [`Node.answerNotStored`](node/node.go); CONTRACT "Node checks".
9. **Run**: `running.json` first, so a restart answers "interrupted" and never runs it again; then the shell, killed
   at the timeout. [`Store.saveRunning`](node/state.go), [`Node.execute`](node/node.go), [`node.runExec`](node/exec.go),
   [`node.runShell`](node/exec_unix.go), [`node.runShell`](node/exec_windows.go), [`node.systemInfoText`](node/info.go).
10. **Commit before sending**: the signed answer to `answers.jsonl`, then the journal. [`Node.commit`](node/node.go).
11. **The answer goes out** in sealed chunks to every relay; one relay that took every chunk is enough.
    [`Link.repeatRefused`](node/link.go), [`Link.answerEvents`](node/link.go), [`nostr.AnswerEvents`](nostr/channel.go),
    [`outbound.add`](node/outbound.go), [`outbound.flushLoop`](node/outbound.go),
    [`relayPool.publishEverywhere`](node/relays.go), [`relayPool.pauseIfAsked`](node/relays.go).
12. **The CLI checks the answer** (signatures, recipient, order id) and prints it.
    [`Channel.take`](channel/channel.go), [`nostr.OpenContent`](nostr/channel.go), [`cli.checkedAnswer`](cli/user.go).

## Revoke

1. **Local mode**: the jti must be in the ledger; the board must hold no newer owner record; the next record is
   stored, published through every gateway and read back. [`owner.revoke`](cli/owner.go),
   [`localMode.revoke`](cli/owner_local.go), [`localMode.checkNoNewerOwnerRecord`](cli/owner_local.go),
   [`records.ParseOwner`](records/records.go); CONTRACT "Board" 5.2.
2. **Issuer mode**: `POST /revoke`, the same checks on the issuer's side. [`issuerMode.revoke`](cli/owner_issuer.go),
   [`handlers.revokeRoute`](supabase/functions/issuer/handlers.ts),
   [`handlers.checkBoard`](supabase/functions/issuer/handlers.ts),
   [`handlers.publishState`](supabase/functions/issuer/handlers.ts).
3. **The device learns** within 5 minutes and re-publishes the record hourly. [`Board.fetchOwner`](node/board.go),
   [`Revocations.Offer`](node/revocations.go), [`Board.reannounceOwner`](node/board.go).

## Packages

1. `cmd/device-access`: `main`, which only calls `cli.Main`.
2. `cli`: every command, the store, the issuer client. Imports `channel`, `node`, `keys`, `pkarr`, `records`,
   `shortcode`, `wire`, `internal/atomicfile`, `internal/filelock`.
3. `node`: the device. Imports `clock`, `keys`, `nostr`, `pkarr`, `records`, `shortcode`, `wire`,
   `internal/atomicfile`, `internal/filelock`, and on Windows `golang.org/x/sys/windows/svc`.
4. `channel`: the sender's side of the channel. Imports `keys`, `nostr`, `records`, `wire`.
5. `nostr`: events, relay connections, the channel's events for both sides. Imports `envelope`, `wire`.
6. `records`: the four board records. Imports `keys`, `pkarr`, `wire`.
7. `pkarr`: signed packets, their DNS content and the gateway client. Imports `wire`.
8. `shortcode`: the short code's keys and seal. Imports `wire`.
9. `wire`, `envelope`, `keys`, `clock`, `internal/atomicfile`, `internal/filelock`: import no package of this module.
10. Tests: `contract` (the contract suite), `internal/fakes` (gateways and relays in-process),
    `internal/issuervectors` (the Go side of the issuer's test vectors), `internal/archdoc` (this file's references).
11. `supabase/functions/issuer`: the issuer, TypeScript on Deno; `lib.ts` rebuilds the Go formats.

The protocol packages never import `cli`, `node` or `channel`, and only `cli` imports `node`
(`go list -f '{{.Imports}}' ./...`); no test enforces it.

## Rules the code follows

1. **Errors name what failed and stop**, with what to run next; nothing is skipped silently.
2. **Configuration is explicit**: every setting is a variable, a flag or the sign-in link file
   ([`docs/reference.md`](docs/reference.md), "Configuration, all explicit").
3. **Nothing in the middle is trusted**: every record, event, pass, order and answer is checked by signature before
   it is used ([`wire.Open`](wire/blob.go)).
4. **One implementation of each protocol piece**: `wire`, `records`, `nostr/channel.go`, `envelope`; the issuer's
   TypeScript is checked against the Go formats by `internal/issuervectors`.
