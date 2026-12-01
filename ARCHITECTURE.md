# How agent-device-access works

For someone who will read or change the code. The [README](README.md) says how to use it, [`CONTRACT.md`](CONTRACT.md)
says what goes over the wire and onto disk; this file follows each path from the command a person types to its effect
and names the code of every step. A code reference is always a link whose text is `package.Function` or `Type.Method` in
backticks and whose target is the file that declares it, as [`Node.Handle`](node/node.go); in the issuer's TypeScript,
`module.function`, as [`handlers.passRoute`](supabase/functions/issuer/handlers.ts). `internal/archdoc` fails when such
a link names a file or a declaration that is not there. Contract sections are quoted: CONTRACT "Node checks" 3.

## The parties and what each holds

1. **Owner**, on a Mac: in the store (the login Keychain, or 0600 files) the owner Ed25519 key (`owner-key`), the
   open invites (`invite:<device>`, `short-code:<device>`), the ledger of granted passes (`passes`) and the
   revocations (`revocations`); the pinned devices in `known_devices`. In issuer mode the issuer holds the key, the
   ledger and the revocations.
2. **User** (a person, Claude, Codex): its own Ed25519 seed and the pass that names its public key, together the
   bundle (`DEVICE_ACCESS_BUNDLE`, or the store item `sender:<name>`). A pass from the issuer also has its request in
   `renewal:<name>` and its key in `request-key[:<agent>]`, and every pass the issuer granted to this machine is listed
   in `issuer-passes` until it expires, for `logout`; the login session is `issuer-session`, and the sign-in link
   that names the issuer is the file `<config dir>/sign-in-link`.
3. **Device**: the node, a service of Linux (systemd), macOS (launchd) or Windows. `node.env` holds its name, the
   owner's public key, the gateways, the relays and the allowed kinds; the state directory holds its own key
   (`node-key.txt`), the answers given (`answers.jsonl`), the journal and the newest owner record. Where each is on
   each OS: `node/paths_<os>.go` (on Linux `/etc/device-access/node.env` and `/var/lib/device-access`).
4. **Board**: two public Pkarr gateways in front of the Mainline DHT; signed records only. **Channel**: three public
   Nostr relays; signed events with encrypted content. Both are trusted for nothing (CONTRACT "Parties and keys" 4).
5. **Issuer** (optional): one Supabase project; the owner seed as the function's secret `OWNER_SEED`, a rule per
   member (the `rules` table is the list of members), the registered devices, the ledger of passes, the revocations
   and the audit (`supabase/migrations`).

Each party keeps one secret, its Ed25519 seed; its Nostr and X25519 keys are derived from it
([`keys.Derive`](keys/keys.go); CONTRACT "Parties and keys" 5).

## From a command to its code

[`main.main`](cmd/device-access/main.go) calls [`cli.Main`](cli/cli.go), which maps an error to exit code 1 (255 for
`exec`). [`cli.dispatch`](cli/cli.go) finds the command in the table `commands` of [`cli/cli.go`](cli/cli.go): its
role and its function, `run<Command>` in cli/owner.go, cli/user.go, cli/update.go (`update`, `rollback`) or cli/device.go
(`member` in cli/member.go). The
device's commands (`run`, `join`, `check`, `uninstall`, `upgrade`, `version`) run without opening anything else. Every other
command first opens the store ([`cli.openStore`](cli/store.go)), the board ([`cli.openBoard`](cli/board.go)), the
known devices and the issuer ([`cli.openIssuer`](cli/issuer.go): `DEVICE_ACCESS_ISSUER`, else the sign-in link `login`
kept, [`cli.storedSignInLink`](cli/signin_link.go), else nil, the local mode), so that a bad configuration is the error; then
its function runs with them ([`cli.openEnv`](cli/cli.go)). [`cli.openOwner`](cli/owner.go) is the one place that
picks where the owner key lives: `localMode` (cli/owner_local.go) or `issuerMode` (cli/owner_issuer.go), behind the
interface `ownerMode`.

## Add a device

1. **`add jetson-1 [--os linux|macos|windows]` on the Mac.** The name, the OS, the download URL, the kinds and the
   relays are checked. The downloads are the release's binaries of the OS, one per arch (`deviceOSes`), or the one of
   `--arch` or `--download-url`; the sha256 of each that `--sha256` does not give is read from `<URL>.sha256`, over
   https only. The owner key is made when there is none. [`owner.add`](cli/owner.go),
   [`addOptions.downloads`](cli/owner.go), [`cli.readChecksums`](cli/owner.go), [`cli.fetchChecksum`](cli/release.go),
   [`localMode.ensureKey`](cli/owner_local.go); CONTRACT "Install on a device".
2. **The invite.** A one-time invite key is made and its public half kept as `invite:<device>` for 24 hours; the
   invite (name, owner key, invite seed, gateways, relays, kinds, expiry) is signed by the mode: the owner key here,
   or the issuer's `POST /sign-invite`, which takes the owner or a member whose rule may add devices, and from a member
   only a name it does not hold. [`owner.invite`](cli/owner.go), [`issuer.signInvite`](cli/issuer.go),
   [`handlers.requireAdder`](supabase/functions/issuer/handlers.ts),
   [`handlers.signInviteRoute`](supabase/functions/issuer/handlers.ts); CONTRACT "Payloads" 5.
3. **The short code.** 60 random bits; the invite is sealed under a key derived from the code and published as a
   board record under another key derived from it. `add` prints the one line of the device's OS (sh on Linux and
   macOS, PowerShell on Windows; it picks the binary for the device's arch and checks its sha256) and the two short
   lines, then waits. [`owner.publishCode`](cli/code.go), [`Code.Seal`](shortcode/shortcode.go),
   [`cli.oneLine`](cli/lines.go), [`cli.shellLine`](cli/lines.go), [`cli.powershellLine`](cli/lines.go),
   [`cli.shortLines`](cli/lines.go); CONTRACT "Short code", "Board" 5.4.
4. **`join` on the device.** Root (Administrator on Windows) and the service manager are required
   ([`node.requireAdmin`](node/service_linux.go), and in service_darwin.go, service_windows.go). A code is opened
   from its record; the invite's signature,
   name, URLs and kinds are checked, then its expiry against the gateways' `Date` headers.
   [`cli.runJoin`](cli/device.go), [`node.Join`](node/install.go), [`node.readInvite`](node/install.go),
   [`node.inviteUnderCode`](node/install.go), [`wire.OpenInvite`](wire/payloads.go); CONTRACT "Install on a device" 1.
5. **Enrollment, then install.** The node key is loaded or made in a directory only root can open (on Windows a DACL
   of SYSTEM and the Administrators, [`node.privateDir`](node/service_windows.go)), and the enrollment record (name,
   node key) is published under the invite key; when no gateway takes it, nothing is installed. Then the binary (copied whole
   to `<binary>.new` first; on Windows the running one is then moved aside to `.old`, since a running .exe cannot be
   replaced, [`node.replaceMovingAside`](node/install.go)), `node.env`, the service (the systemd unit, the launchd plist,
   the Windows service) started anew, and a wait for `/health` with the invited name. [`node.Join`](node/install.go), [`node.enrollAndConfigure`](node/install.go),
   [`node.publishEnrollment`](node/install.go), [`node.startService`](node/service_linux.go),
   [`node.startService`](node/service_darwin.go), [`node.startService`](node/service_windows.go),
   [`node.waitForHealth`](node/install.go); CONTRACT "Board" 5.3. `check` and `uninstall` use the same per-OS
   functions ([`node.Check`](node/check.go), [`node.Uninstall`](node/install.go)); `node/install.go` lists them.
6. **Back on the Mac.** `add` polls the enrollment records every 5 s and reads the code's record back every 15 s:
   records for two devices, or a code record it did not write, stop it (someone else used the invite or the code).
   It pins `<name> <node key>` (a different key pinned before fails), registers the device with the issuer in issuer
   mode (`POST /devices`: the owner registers or re-pins, a member only a new name), deletes the invite and empties the
   code's record, then waits for the device record and says "is ready". [`owner.waitForEnrollment`](cli/owner.go),
   [`owner.enrollment`](cli/owner.go), [`owner.watchCode`](cli/code.go), [`owner.pinAndUseUp`](cli/owner.go),
   [`issuerMode.registerDevice`](cli/owner_issuer.go), [`handlers.devicesRoute`](supabase/functions/issuer/handlers.ts),
   [`owner.waitForDeviceRecord`](cli/owner.go). `enroll` finishes an `add` that stopped waiting
   ([`owner.enroll`](cli/owner.go)); `remove` takes a device off the issuer's list (the owner any, a member one he
   added) and this machine's pins, revoking nothing ([`owner.remove`](cli/owner.go),
   [`knownDevices.unpin`](cli/board.go), [`handlers.deviceRemoveRoute`](supabase/functions/issuer/handlers.ts)).
7. **The node runs.** It reads `node.env` (every variable required; systemd sets it in the environment, launchd and
   the Windows service pass `run --env-file`, and on Windows the binary answers the service manager's protocol,
   [`node.runService`](node/service_windows.go)), loads its state and settles an order cut by a restart, then pings
   the gateways, fetches the owner record, publishes its device record (Nostr key, X25519 key, relays) hourly, opens
   the relays and serves the direct port. [`node.Run`](node/run.go),
   [`node.loadConfig`](node/config.go), [`Node.recoverRunning`](node/node.go), [`Board.run`](node/board.go),
   [`Board.publishOwn`](node/board.go), [`Link.start`](node/link.go); CONTRACT "Node behaviour", "Board" 5.1.

## Give a pass locally

1. **`pass claude --devices jetson-1 --days 1`.** The name, kinds and days are checked, and the user's key pair is
   made here, on the owner's Mac. [`cli.runPass`](cli/owner.go), [`owner.pass`](cli/owner.go).
2. **Signing.** Every device must be pinned in `known_devices`, or the pass is refused ("not enrolled"): the pass
   names each device by name and node key, so a device takes it only with both its own. The pass gets the kinds, the
   expiry and a random jti, is signed with the owner key, and its jti and expiry go to the ledger that `revoke`
   checks. [`localMode.signPass`](cli/owner_local.go), [`wire.Sign`](wire/blob.go); CONTRACT "Payloads" 1, D1.
3. **The bundle.** Name, seed and pass as b64 JSON on stdout, the warning and the revoke command on stderr.
   [`cli.bundleText`](cli/user.go); CONTRACT "Parties and keys" 2. In issuer mode step 2 is the issuer's
   `POST /pass` naming the `sub`, which only the owner may do, from a session that used his second factor when he has a
   verified one ([`issuerMode.signPass`](cli/owner_issuer.go), [`handlers.requireOwner`](supabase/functions/issuer/handlers.ts)).

## Add a member

1. **`member add anna@example.com`** on the owner's machine sends `POST /member-add` with the rule (by default every
   device `*`, `info,exec`, 7 days, may add devices). [`cli.runMember`](cli/member.go).
2. **The issuer** takes only the owner ([`handlers.requireOwner`](supabase/functions/issuer/handlers.ts): an
   `ISSUER_ADMINS` user, from a session that used his second factor when he has a verified one). It finds the Auth user
   of the email or creates one through Auth's admin API (confirmed, no password), then writes the rule, a new one with
   the email's local part as a unique `sub` (`issuer_member_add`). The member's Google sign-in under that email links
   to the user while sign-up is off ([`docs/issuer.md`](docs/issuer.md)).
   [`handlers.memberAddRoute`](supabase/functions/issuer/handlers.ts), [`lib.subBaseFromEmail`](supabase/functions/issuer/lib.ts).
3. **`member add` again** with a narrower rule writes it under the member's grant lock, then revokes the member's
   live passes that the new rule does not cover, in one owner record published as a revoke is; the member's next
   `info` or `exec` gets a pass by the new rule. [`handlers.revokeMemberPasses`](supabase/functions/issuer/handlers.ts).
4. **`member remove`** deletes the rule and the devices the member added first, with no publication and no room
   needed in the owner record, so no new pass is granted from then on (`issuer_member_remove`); then it revokes the
   member's live passes into the 8 places of the owner record that only member remove fills
   (`issuer_revoke_member`), and publishes. A member remove that did not publish publishes when run again. The
   owner's own passes for the member's name are named in the answer, not revoked.
   [`handlers.memberRemoveRoute`](supabase/functions/issuer/handlers.ts), [`cli.memberRemove`](cli/member.go).

## Get a pass from the issuer

1. **`login <sign-in link>`.** The link (`<project URL>#<publishable key>`) is kept as `<config dir>/sign-in-link`, unless
   `DEVICE_ACCESS_ISSUER` names another project. Google (the default) or GitHub through the browser (OAuth PKCE, the
   answer to `127.0.0.1:53682`), or email and password; when the account has a TOTP factor, its code; the session is
   kept as `issuer-session`. [`cli.runLogin`](cli/user.go), [`cli.issuerFromLink`](cli/signin_link.go),
   [`cli.login`](cli/login.go), [`cli.loginPassword`](cli/login.go), [`issuer.secondFactor`](cli/mfa.go),
   [`cli.keepLogin`](cli/login.go).
2. **`exec jetson-1 -- uname -a` with no pass yet.** For a logged-in user without a pass, `GET /me` gives the rule
   and the registered devices it covers; a rule that does not cover the device stops the command with the `member
   add` to ask the owner for. Otherwise this machine's key asks `POST /pass` for every device the rule covers (`*`
   for a rule of every device), its kinds, one day, under the renewal lock, looking again under it. A bundle is never
   replaced. [`cli.userFor`](cli/request.go), [`cli.firstPass`](cli/request.go), [`cli.coverErr`](cli/request.go),
   [`issuer.me`](cli/member.go), [`handlers.meRoute`](supabase/functions/issuer/handlers.ts).
3. **`request jetson-1 --kinds info --days 1 [--agent claude]`**, a pass by the rule now, for an agent name of its
   own or narrower than the rule. This machine's key for that agent name is made once and kept, so a renewal gets a
   pass for the same key. Only its public key is sent, in `POST /pass`, under the renewal lock. Outside the rule the
   issuer refuses it (403) with the `member add` that would widen the rule; nothing waits.
   [`cli.request`](cli/request.go), [`cli.requestKey`](cli/request.go), [`issuer.requestPass`](cli/issuer.go);
   design §3.12.
4. **The issuer decides.** The access token must be a user of the project. An owner naming `sub` gets the pass
   `via: "owner"`, for named devices or `*` (every registered device, at most 64). Anyone else needs a rule (403
   otherwise); a request outside it (a device it does not name, registered or not, a kind, more days than `max_days`)
   is a 403 naming the `member add` that would widen it; `*` is every registered device the rule covers. The grant
   signs the pass and records it with its audit row, `via: "rule"`, named `<rule sub>` or `<rule sub>_<agent>`; the
   database reads the rule again under the user's lock (409 when it changed meanwhile) and refuses a user's ninth live
   pass not granted via owner with a 409 that says when the first of them expires and that `logout` on another
   machine frees its passes. [`handlers.authenticate`](supabase/functions/issuer/handlers.ts),
   [`handlers.passRoute`](supabase/functions/issuer/handlers.ts),
   [`handlers.outsideRule`](supabase/functions/issuer/handlers.ts),
   [`handlers.ruleHosts`](supabase/functions/issuer/handlers.ts),
   [`handlers.hostsFor`](supabase/functions/issuer/handlers.ts),
   [`handlers.grant`](supabase/functions/issuer/handlers.ts).
5. **Keeping the pass.** The pass must be for this key, of contract v3, with the jti the issuer named. Its jti and exp
   go to `issuer-passes` first, then the item `renewal:<name>` (what it was asked for), then the pass as
   `sender:<name>`; `request` and the first pass make it the default user. [`cli.getPass`](cli/request.go),
   [`cli.issuedIdentity`](cli/issuer.go), [`cli.recordIssued`](cli/logout.go), [`cli.newRenewal`](cli/renewal.go);
   CONTRACT "Senders" 2.
6. **Before every order: checked, and renewed by the rule.** Before every `info` and `exec` with a pass that has a
   renewal item, `GET /me` (at most 20 s) says whether the pass is still live and which node key the issuer holds for
   the device. A pass the issuer no longer lists (revoked: a narrowed rule, member remove, logout), one that does not
   name the device, one that names an old node key (the device was paired again), or one that ran out is replaced
   before the order; one past half its life is replaced unless a renewal failed less than an hour ago. The new pass is
   what the old one was asked for, cut to the rule of the moment (devices it covers, kinds it allows, at most
   `max_days`), on the same key, under `renewal.lock` (flock(2), LockFileEx on Windows), looking again under it; the
   old one stays valid until its expiry unless revoked. When the issuer cannot be asked, a valid pass carries the order
   with one stderr line; one that cannot carry it stops the command naming why.
   [`cli.checkedPass`](cli/renewal.go), [`cli.staleReason`](cli/renewal.go), [`cli.byRule`](cli/request.go),
   [`renewal.due`](cli/renewal.go), [`cli.lockRenewal`](cli/renewal.go), [`cli.failed`](cli/renewal.go);
   [`docs/issuer.md`](docs/issuer.md), "Renewal".
7. **`use`** keeps a bundle under the same lock, so a renewal never writes over a bundle kept meanwhile.
   [`cli.use`](cli/user.go).
8. **`logout`.** Under the renewal lock, every live pass this machine got from the issuer (`issuer-passes`, and a
   `sender:<name>` whose renewal item names its key) is revoked with `POST /revoke`, as a user revokes their own, so
   its place under the cap is free at once; then those passes' items and `issuer-session` are deleted, also after a
   revoke that failed, which logout names with its jti and expiry before it exits 1. The request keys and a bundle
   kept with `use` stay. [`cli.logout`](cli/logout.go), [`cli.heldPasses`](cli/logout.go),
   [`issuer.revoke`](cli/issuer.go), [`handlers.revokeRoute`](supabase/functions/issuer/handlers.ts).

## Run a command

`exec` and `info` take this path; `exec` is described. CONTRACT "Senders", "Channel" and "Node checks" specify it.

1. **`exec jetson-1 -- uname -a`.** The words after `--` are joined with spaces, as ssh does; the CLI waits for the
   command's `--timeout-s` (60 by default) plus 30 s, `info` 30 s. [`cli.runExec`](cli/user.go),
   [`cli.runInfo`](cli/user.go), [`cli.ask`](cli/user.go).
2. **Load the pass.** `DEVICE_ACCESS_BUNDLE` when set, else the store item of `--sender`, `DEVICE_ACCESS_SENDER` or
   the default user. The pass's `sub` must be the user's name and its `sender_key` the seed's public key, or nothing
   is sent. [`cli.userFor`](cli/request.go), [`cli.loadIdentity`](cli/user.go), [`cli.identityFrom`](cli/user.go);
   CONTRACT "Senders" 2.
3. **A pass by rule, checked and renewed**, as above. [`cli.firstPass`](cli/request.go), [`cli.checkedPass`](cli/renewal.go).
4. **Find the device.** Its node key comes from the pass's `hosts` (a device not named there is an error). The
   newest device record whose signature checks is read from every gateway; one older than a timestamp seen before
   is refused as a rollback (`board-timestamps.json`). It gives the device's Nostr key, X25519 key and relays; a record
   older than 70 minutes is said on stderr ("looks offline") and the order still goes.
   [`board.newest`](cli/board.go), [`board.raiseFloor`](cli/board.go), [`Client.GetNewest`](pkarr/client.go),
   [`records.ParseDevice`](records/records.go); CONTRACT "Senders" 1, "Board" 3, 5.1.
5. **The order.** A random 32-hex order id, the kind, the arguments, `issued_at` and the user's X25519 key for the
   reply, signed with the user's key; sent with the pass as one order message. [`cli.orderMessage`](cli/user.go);
   CONTRACT "Payloads" 2-3.
6. **Through the relays.** The CLI subscribes for answers on every relay of the device record (at least one must
   take it), seals the message to the device's X25519 key in an order event, and publishes it; one relay's OK is
   enough. Every 10 s without an answer it subscribes again where its subscription is lost and publishes a fresh
   copy. [`channel.Open`](channel/channel.go), [`Channel.Deliver`](channel/channel.go),
   [`Channel.publish`](channel/channel.go), [`Channel.reconnectLost`](channel/channel.go),
   [`nostr.OrderEvent`](nostr/channel.go), [`envelope.Seal`](envelope/envelope.go); CONTRACT "Channel" 3, 5, 8.
7. **The device receives.** One websocket per relay holds the subscription for order events to the node's Nostr key,
   reconnecting with backoff. Each relay's read loop checks its own events: id and signature, kind and `p` tag before
   the id counts as seen; content of at most 65,536 characters that opens with the node's X25519 key into an order
   message (a pass and an order). Copies seen before, or of an order still queued or running, are dropped; at most 64
   wait. Drops are counted by reason and logged at most once a minute. [`relayPool.relayLoop`](node/relays.go),
   [`relayPool.connect`](node/relays.go), [`inbound.deliver`](node/inbound.go), [`inbound.openOrder`](node/inbound.go),
   [`dropLog.drop`](node/inbound.go); CONTRACT "Channel" 7, 7.1.
8. **One order at a time.** The work loop starts only once the clock's sources agree (CONTRACT "Clock"), then hands
   each order to the node; the direct port `127.0.0.1:7701` hands its orders to the same function.
   [`Link.workLoop`](node/link.go), [`Clock.WaitSettled`](clock/clock.go), [`Node.Handle`](node/node.go),
   [`node.directHandler`](node/direct.go).
9. **The device's checks, in order; the first failure refuses.** 0: the order payload, read unsigned, must be one JSON
   object with a valid id ("bad order id"). An id handled before gets the stored answer only for a byte-identical order
   ("order id already used by another order" otherwise). Then: the pass is signed by the owner key ("bad token
   signature"), not expired by the corrected time, not in the newest owner record ("token revoked"); the order is signed
   by the pass's `sender_key`; it is for this device's name; the pass names this device by name and node key; the kind
   is in the pass and allowed on this device; `issued_at` is within 600 s back and 60 s ahead. A refusal at checks 0-4
   is answered but not stored; at checks 0 and 1 (no valid id, no owner-signed pass) the channel answers nothing, the
   direct port does. [`wire.PeekOrder`](wire/order_id.go), [`Node.check`](node/node.go),
   [`Revocations.Has`](node/revocations.go), [`Node.namedIn`](node/node.go), [`Node.answerNotStored`](node/node.go);
   CONTRACT "Node checks" 0-9.
10. **Run.** `running.json` is written first, so a restart answers the order "interrupted" and never runs it again.
    `exec` runs `/bin/sh -c <cmd>` as root in its own process group, in `/`, stdin `/dev/null`; at the timeout the
    group is killed ("interrupted"); the output keeps its last 64 KiB. On Windows it runs `cmd.exe /S /C "<cmd>"`,
    started suspended and resumed once it is in a job object of its own, in `C:\`, and the timeout terminates the
    job, the whole tree. Wrong arguments are "bad args". [`Store.saveRunning`](node/state.go),
    [`Node.execute`](node/node.go), [`node.runExec`](node/exec.go), [`node.runShell`](node/exec_unix.go) and
    [`node.runShell`](node/exec_windows.go), [`node.systemInfoText`](node/info.go); CONTRACT "Kinds of command".
11. **Commit before sending.** The answer is signed by the node key and appended to `answers.jsonl`, then the
    journal; `running.json` goes. A failed write stops the node. [`Node.commit`](node/node.go); CONTRACT "State on
    disk" 2-4.
12. **The answer goes out in chunks.** A repeat is answered on the channel at most once per 5 s per order, and not for
    an order issued more than 1230 s ago. The signed answer is sealed to the order's reply key, in pieces of 40,960
    bytes, one event each, and queued; it is published to every relay at once and counts as delivered when one relay
    took every piece. A relay that says `rate-limited` is skipped for 10 s, `banned` for 5 minutes. An answer no relay
    took is tried again on a relay's connect or after 5 s, and dropped after 10 minutes: the sender's next copy gets it
    from `answers.jsonl`. [`Link.repeatRefused`](node/link.go), [`Link.answerEvents`](node/link.go),
    [`nostr.AnswerEvents`](nostr/channel.go), [`outbound.add`](node/outbound.go),
    [`outbound.flushLoop`](node/outbound.go), [`relayPool.publishEverywhere`](node/relays.go),
    [`relayPool.pauseIfAsked`](node/relays.go); CONTRACT "Channel" 4, 7.2, D5.
13. **The CLI checks the answer.** An event counts only when its signature checks, the device record's Nostr key
    signed it, it is addressed to this user and answers one of the order events sent, and it opens with the user's
    X25519 key; pieces are joined by index. The joined answer must be signed by the node key from the pass and name
    this order id and device; an answer with no sender (the pass did not check) is an error, not a refusal.
    [`Channel.take`](channel/channel.go), [`nostr.OpenContent`](nostr/channel.go), [`cli.checkedAnswer`](cli/user.go);
    CONTRACT "Senders" 3.
14. **The result.** `exec` prints the output and exits with the device's exit code; a refusal or a cut order prints
    `device-access: jetson-1 refused|interrupted the order: <reason>` and exits 255. [`cli.runExec`](cli/user.go).

## Revoke

1. **Local mode.** `revoke <jti>` must name a pass in the ledger or one revoked before, that expired less than a day
   ago (one that expired earlier is no longer listed, so it is refused as unknown). The newest owner record on
   the board is read first; one newer than this Mac's last is another writer's (the issuer), and the revoke stops
   before anything is stored. The jti is added, passes expired more than a day ago are dropped, `rev_seq` goes up,
   the record must fit one packet, the state is stored, published through every gateway and read back.
   [`owner.revoke`](cli/owner.go), [`localMode.revoke`](cli/owner_local.go),
   [`localMode.checkNoNewerOwnerRecord`](cli/owner_local.go), [`records.ParseOwner`](records/records.go);
   CONTRACT "Board" 5.2, "Senders" 5.
2. **Issuer mode.** The same command sends `POST /revoke`: the owner revokes any pass, a user their own. The issuer
   reads the board, refuses with 409 when a newer owner record is there, stores the next state (a revoke that adds a
   pass stops at 16 listed, the owner's and a narrowed rule's too; the last 8 of the 24 are for `member remove`),
   publishes and reads back. `member remove` and `member add` publish the same way.
   [`issuerMode.revoke`](cli/owner_issuer.go), [`handlers.revokeRoute`](supabase/functions/issuer/handlers.ts),
   [`handlers.checkBoard`](supabase/functions/issuer/handlers.ts),
   [`handlers.publishState`](supabase/functions/issuer/handlers.ts).
3. **The device learns.** Every 5 minutes (`OWNER_RECORD_EVERY_S`) and at start the node reads the owner record from
   every gateway and takes it only when the owner key signed it and it is newer than the one held; it is written to
   `owner-record.txt` before use, and re-published unchanged every hour so that it stays on the DHT. From then on check
   3 refuses the pass "token revoked". [`Board.fetchOwner`](node/board.go), [`Revocations.Offer`](node/revocations.go),
   [`Board.reannounceOwner`](node/board.go); CONTRACT "Board" 5.2, "State on disk" 5.

## Packages

1. `cmd/device-access`: `main`, which only calls `cli.Main`.
2. `cli`: every command, the store, the issuer client. Imports `channel`, `node`, `keys`, `pkarr`, `records`,
   `shortcode`, `wire`, `internal/atomicfile`, `internal/filelock`.
3. `node`: the device: join, check, run, uninstall, the checks and the work. Imports `clock`, `keys`, `nostr`,
   `pkarr`, `records`, `shortcode`, `wire`, `internal/atomicfile`, `internal/filelock`, and on Windows `golang.org/x/sys/windows/svc`.
4. `channel`: the sender's side of the channel. Imports `keys`, `nostr`, `records`, `wire`.
5. `nostr`: events, relay connections, and the channel's order and answer events for both sides. Imports
   `envelope`, `wire`.
6. `records`: the four board records. Imports `keys`, `pkarr`, `wire`.
7. `pkarr`: signed packets, their DNS content and the gateway client. Imports `wire`.
8. `shortcode`: the short code's keys and seal. Imports `wire`.
9. `wire` (signed blobs, payloads, names and ids), `envelope`, `keys`, `clock`, `internal/atomicfile`, `internal/filelock`: import no
   package of this module.
10. Tests: `contract` (the contract suite, a node as a black box), `internal/fakes` (gateways and relays in-process),
    `internal/issuervectors` (the Go side of the issuer's test vectors), `internal/archdoc` (this file's references).
11. `supabase/functions/issuer`: the issuer, TypeScript on Deno; `lib.ts` rebuilds the Go formats.

So the protocol packages never import `cli`, `node` or `channel`, `node` and `channel` never import each other, and
only `cli` imports `node`. That is how the imports stand at this commit (`go list -f '{{.Imports}}' ./...`); no test
enforces it.

## Rules the code follows

1. **Errors name what failed and stop.** A command's error says what failed and what to run next
   (`no gateway took the owner record (...); ... run device-access revoke <jti> again`); the node stops when its
   configuration is missing or an answer cannot be written ([`node.loadConfig`](node/config.go),
   [`Node.commit`](node/node.go)). Nothing is skipped silently: a dropped event is logged with its reason.
2. **Configuration is explicit.** Every setting is an environment variable, a flag or the sign-in link file `login` keeps,
   listed in [`docs/reference.md`](docs/reference.md), "Configuration, all explicit"; the node's are all required; whether the
   owner key is local or in the issuer is decided once, in [`cli.openOwner`](cli/owner.go).
3. **Nothing in the middle is trusted.** Gateways and relays carry bytes. The device checks the owner's signature
   on the pass and the owner record and the user's on the order; the user checks the device's on the answer; board
   records and channel events are checked by signature before they are used ([`wire.Open`](wire/blob.go),
   [`records.ParseDevice`](records/records.go), [`Channel.take`](channel/channel.go)), and a board record older than
   one seen before is refused.
4. **One implementation of each protocol piece.** Signed blobs and payloads live in `wire`, board records in
   `records`, the channel's events in `nostr/channel.go` for the node and the sender alike, the envelope in
   `envelope`. The issuer's TypeScript reproduces the Go formats and `internal/issuervectors` checks it against
   `supabase/functions/issuer/testdata/vectors.json`.
