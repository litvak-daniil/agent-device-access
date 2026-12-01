# How it works in 2 minutes

You type `device-access exec box -- uname -a` and get the output of `uname -a` from `box`. This page shows what happens
in between. The file names say where the code does it.

## The short version

1. The device connects out to public relays and stays connected. Nothing connects in from outside.
2. It pins a signed record on the board, a public phone book: its keys and its relays, renewed hourly.
3. A member logs in once, and the first command gets a pass. Or the owner hands over a bundle.
4. Per command, the CLI looks up the device on the board and connects to its relays.
5. It sends the order and the pass, sealed for the device. Relays cannot open it.
6. The device checks the owner's signature on the pass and yours on the order, then runs it.
7. The answer comes back sealed for you and signed by the device. The CLI checks it and prints it.
8. To revoke a pass, the owner lists its id on the board. Devices read that list every 5 minutes.

## 1. Who is who

1. **Owner**: whose devices these are. The owner key signs every pass.
2. **Device**: a computer you run commands on. The **node**, a background service, runs there with a key of its own.
3. **Member** or **agent**: a person or an AI that runs commands, with a key of its own.
4. **Pass**: the owner's signed note: who may use which devices, which kinds of command, until when.
5. **Bundle**: a pass and its key in one string. A secret, like a password.
6. **Board**: the public phone book, served by **Pkarr gateways** in front of the **Mainline DHT**. Every entry is
   signed, so no gateway can forge one.
7. **Relays**: public **Nostr** relays. They pass sealed envelopes and cannot open them.
8. **Issuer** (optional): the owner's own Supabase project. It holds the owner key and signs passes for signed-in
   members by the owner's rule. Whoever controls it can sign a pass for every device of that owner.

## 2. One command, end to end

1. **The command.** The words after `--` are joined with spaces, as `ssh` does. The CLI waits the timeout (60 s by
   default) plus 30 s (`cli/user.go`, `runExec`).
2. **Your pass.** From `DEVICE_ACCESS_BUNDLE` or your computer's secret store. With an issuer, the CLI first checks it
   with the issuer and may get a fresh one. No pass naming the device: nothing is sent (`cli/request.go`, `userFor`).
3. **Find the device.** The CLI reads the device's record from every gateway and keeps the newest one with a valid
   signature. A record older than one seen before is refused. Older than 70 minutes: "looks offline", sent anyway
   (`cli/user.go`, `ask`; `records/`, `pkarr/`).
4. **The order.** A random id, the kind, the arguments, the time and your reply key, signed with your key. With the
   pass it is the order message (`cli/user.go`, `orderMessage`).
5. **Sealing.** Encrypted for the device alone with a fresh key per message (`envelope/`), inside a Nostr event signed
   by your Nostr key (`nostr/channel.go`).
6. **Sending.** The CLI listens on the device's relays, then publishes to all of them. One is enough. No answer in
   10 s: it sends again (`channel/channel.go`, `Deliver`).
7. **Receiving.** The node holds a connection to each of its relays, checks each event's signature and address, opens
   it and drops copies (`node/relays.go`, `node/inbound.go`). It works only once its clock agrees with the gateways'
   and relays' `Date` headers (`clock/`).
8. **The checks.** In this order, the first failure refuses the order (`node/node.go`, `Node.check`):
   1. the pass is signed by the owner key (the one in the device's `node.env`);
   2. the pass has not expired;
   3. the pass id is not in the owner's revocation list (section 3);
   4. the order is signed by the key the pass names;
   5. the order is for this device's name;
   6. the pass lists this device by name and by its own key;
   7. the kind (`exec`) is in the pass and is allowed on this device;
   8. the order was made at most 10 minutes ago and not more than 1 minute in the future.

   An order with an id the device has already answered is not run again: it gets the stored answer.
9. **Running.** The device writes `running.json` first, so a restart never runs an order twice. Then
   `/bin/sh -c "uname -a"` as root (`cmd.exe` as SYSTEM on Windows), killed at the timeout. The last 64 KiB of output
   is kept (`node/exec.go`).
10. **Answering.** The node signs the answer, appends it to `answers.jsonl`, then sends it (`Node.commit`).
11. **The way back.** Sealed to your reply key, in pieces of 40,960 bytes, to all relays (`node/link.go`,
    `nostr/channel.go`).
12. **Is it really the device?** The CLI takes an answer only if the event is signed by the Nostr key in the device's
    record, replies to your event and opens with your key, and the answer inside is signed by the **node key your
    pass names**, with your order's id and the device's name (`channel/channel.go`, `take`; `cli/user.go`,
    `checkedAnswer`).
13. **The result.** The CLI prints the output and exits with the command's exit code. Refused or cut: the reason on
    stderr, exit 255.

Who can read what: the relays see that two Nostr keys talk, when, and how big the messages are. They cannot read the
command or the output. The gateways see which device records you read. Only you and the device read the content; the
device can read it only after its checks passed.

## 3. Where everything is stored

1. **Your computer**: your key and your bundle or passes in the secret store, the macOS Keychain or private files. The
   owner's computer also keeps the owner key and the passes granted and revoked. Plain files: `known_devices`,
   `board-timestamps.json`, `sign-in-link`. Paths: [`reference.md`](reference.md#what-runs-where).
2. **The device**, readable by root only (Linux: `/etc/device-access`, `/var/lib/device-access`): `node.env`,
   `node-key.txt`, `answers.jsonl` (every answer **with the command's output**, never pruned), `journal.jsonl` (who,
   which kind, the decision; no command), `owner-record.txt` (the revocation list), `running.json` while an order runs.
3. **The board**: the device record, the owner record with the revoked pass ids, and, while a device is being added,
   an enrollment record and a short-code record. An entry may vanish after about 2 hours without a refresh, so devices
   refresh the owner record hourly.
4. **The relays**: sealed events only, which relays are not supposed to keep. We cannot check what a relay keeps.
5. **The issuer's database**, with an issuer: members and rules, devices, every pass signed with the holder's email,
   and an audit row per step. Never a member's private key, a command or an output. Only the owner and the function
   read it.

## 4. Short paths

**Adding a device** (`add box`): `add` signs a one-time invite and prints a line. On the device the line downloads the
program, checks its sha256 and runs `join`: a device key, an enrollment record on the board, `node.env`, the service.
`add` sees the enrollment, saves the device in `known_devices` and says "box is ready" (`cli/owner.go`,
`node/install.go`).

**Revoking** (`revoke <id>`): the owner signs a new owner record with the pass id and writes it to every gateway. A
device that was off learns it when it is back, if the record is still on the board.

**A member signing in with Google**: `login` signs in through the browser (OAuth with PKCE). At the first `exec` the
CLI makes a key and sends only its public half. The issuer signs a pass by the member's rule and renews it later
(`cli/login.go`, `cli/request.go`, `cli/renewal.go`; [`issuer.md`](issuer.md)).

**Updating a device** (`update box`): one `exec` order downloads the release, checks its sha256 and starts `upgrade`
outside the service. `upgrade` snapshots the install, swaps the program, keeps the node key and checks health. Not
healthy: it puts the snapshot back and `update` exits 1. `rollback box` returns to the install before (`cli/update.go`,
`node/upgrade.go`; [`reference.md`](reference.md#updating-and-rolling-back)).

Where to go next: [`ARCHITECTURE.md`](../ARCHITECTURE.md) for the code of every step, [`CONTRACT.md`](../CONTRACT.md)
for the bytes, [`reference.md`](reference.md) for every command, [`SECURITY.md`](../SECURITY.md) for what it does not
protect against.
