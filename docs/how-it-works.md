# How it works in 2 minutes

You type `device-access exec box -- uname -a`. A few seconds later the output of `uname -a` appears, as if `box` were
next to you. This page shows what happens in between. Every claim is checked against the code; the file names say where.

## 1. Who is who

1. **Owner**: the person whose devices these are. The owner has one secret **key**, a long random number that can sign
   things. Whatever it signed, nobody else can fake.
2. **Device**: a computer you run commands on (a Jetson, a Pi, a Mac, a PC). A small program, the **node**, runs on it all
   the time. It has its own key too.
3. **Member** or **agent**: someone who runs commands, a person or an AI. Each has a key of its own.
4. **Pass**: a note the owner signed: "this member may use these devices, these kinds of commands, until this time".
   The device trusts the owner's signature, not the person who shows the note.
5. **Bundle**: a pass plus the key it belongs to, in one string. A secret, like a password.
6. **Board**: a public phone book. A device writes there how to reach it. It is made of public servers
   (**Pkarr gateways**) in front of a worldwide network (the **Mainline DHT**). Every entry is signed, so a gateway cannot
   forge one.
7. **Relays**: public message boards (**Nostr** relays). They pass sealed envelopes between you and the device. They
   cannot open them.
8. **Issuer** (optional): the owner's own Supabase project. It holds the owner key and hands out passes to signed-in
   members by a rule the owner set. Without it the owner signs passes on their own computer. So whoever controls that
   project can sign a pass for every device that trusts the owner key; and while it is down, passes already given keep
   working until they expire, but no new pass, renewal or revocation goes out (with an issuer, `revoke` only asks it:
   `cli/owner_issuer.go`, `revoke`).

Commands and answers pass through no server anyone has to run or trust: they travel sealed over the public relays, the
board is public, and the device checks the pass itself. The device only calls out on port 443.

## 2. One command, end to end

Numbers in the diagram are the numbers in the list below.

```mermaid
sequenceDiagram
    participant U as You (device-access CLI)
    participant B as Board (Pkarr gateways)
    participant R as Relays (Nostr)
    participant D as Device (node)
    U->>U: 1-2 build the command, load your pass
    U->>B: 3 read the device's record
    B-->>U: 3 its keys and relays (signed)
    U->>U: 4-5 sign the order, seal it for the device
    U->>R: 6 publish the sealed order
    R->>D: 7 deliver (the device is subscribed)
    D->>D: 8 check pass and order
    D->>D: 9 run uname -a
    D->>D: 10 sign the answer, save it
    D->>R: 11 publish the answer, sealed for you
    R->>U: 11 deliver
    U->>U: 12-13 check the answer, print, exit
```

1. **The command.** The words after `--` are joined with spaces, as `ssh` does. The CLI will wait the command's timeout
   (60 s by default) plus 30 s (`cli/user.go`, `runExec`).
2. **Your pass.** It comes from `DEVICE_ACCESS_BUNDLE`, or from the secret store of your computer (the macOS Keychain, or
   a file only you can read). The CLI checks that the pass names you and your key. With an issuer, it first asks the
   issuer whether the pass is still good and may get a fresh one by your rule (section 4). Without a pass naming the
   device, nothing is sent (`cli/request.go`, `userFor`).
3. **Find the device.** The pass lists each device by name and key. From the device's key the CLI computes where its
   record lies on the board, reads it from every gateway and keeps the newest one whose signature checks. A record
   older than one the CLI saw before is refused (an old copy replayed). The record holds the device's two public keys
   for sealing and signing and its relays. If the record is older than 70 minutes, the CLI says "looks offline" and
   sends anyway (`cli/user.go`, `ask`; `records/`, `pkarr/`).
4. **The order.** A random 32-character id, the kind (`exec`), the arguments (the command, the timeout), the time, and
   your public key for the reply. Signed with your key. The pass and the order together are the **order message**
   (`cli/user.go`, `orderMessage`).
5. **Sealing.** The order message is encrypted so that only the device can open it: a fresh temporary key per message
   is combined with the device's public key (X25519) and the text is locked with ChaCha20-Poly1305 (`envelope/`).
   It goes into a Nostr event that your own Nostr key signs, addressed to the device's Nostr key (`nostr/channel.go`).
6. **Sending.** The CLI first listens on the device's relays for answers, then publishes the event to all of them. One
   relay taking it is enough. If no answer comes in 10 s, it sends a fresh copy of the same order, until the patience
   runs out (`channel/channel.go`, `Deliver`).
7. **Receiving.** The node keeps one open connection to each of its relays and asks for events addressed to it. For each
   event it checks the event's own signature and address, opens the seal, and drops copies it has seen
   (`node/relays.go`, `node/inbound.go`). The clock must have settled first: the node takes time from the gateways'
   and relays' `Date` headers and starts work only when most agree (`clock/`).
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
9. **Running.** The device first writes `running.json`, so that a restart in the middle never runs the order twice.
   Then it runs `/bin/sh -c "uname -a"` as root (`cmd.exe` as SYSTEM on Windows), in its own process group. At the
   timeout the group is killed. Only the last 64 KiB of output is kept (`node/exec.go`).
10. **Answering.** The node signs the answer (accepted or refused, the reason, the output, the exit code) with its key,
    appends it to `answers.jsonl`, and only then sends it (`Node.commit`).
11. **The way back.** The signed answer is sealed to the reply key from step 4, so only you can read it. It is cut into
    pieces of 40,960 bytes if longer, and published to all relays at once (`node/link.go`, `nostr/channel.go`).
12. **Is it really the device?** The CLI accepts an answer only if all of this holds (`channel/channel.go`, `take`;
    `cli/user.go`, `checkedAnswer`): the event is signed by the Nostr key from the device's record; it is addressed to
    you and replies to one of your events; it opens with your key; and inside, the answer is signed by the **node key
    that your pass names**, and carries your order's id and the device's name. A relay cannot fake that.
13. **The result.** The CLI prints the output and exits with the command's own exit code. If the device refused or cut
    the order, it prints the reason on stderr and exits 255.

Who can read what: the relays see that two Nostr keys talk, when, and how big the messages are. They cannot read the
command or the output. The gateways see which device records you read. Only you and the device read the content; the
device can read it only after its checks passed.

## 3. Where everything is stored

1. **Your computer.** In the secret store (the macOS Keychain, else files with mode 0600 in
   `~/.config/device-access/secrets/`; on Windows `%AppData%\device-access`): your bundle or passes, and your key. The
   owner's computer also keeps the owner key, the list of passes it granted and the list of revoked ones. Plain files in the config folder: `known_devices` (device names and keys you trust) and
   `board-timestamps.json` (the newest board record time seen per key). `sign-in-link` holds the issuer address. Until
   you delete them. Only your user reads them.
2. **The device.** `node.env` (its name, the owner's public key, gateways, relays, allowed kinds), `node-key.txt` (its
   key), `answers.jsonl` (every answer to an order that was signed under a valid pass, **with the command's output**,
   never pruned), `journal.jsonl` (who, which kind, accepted or not; no pass, no command), `owner-record.txt` (the
   newest revocation list), `running.json` (only while an order runs; it holds the order, command included). All
   readable by root only. Linux paths: `/etc/device-access` and `/var/lib/device-access`; others in `docs/reference.md`.
3. **The board.** Signed records, public, readable by anyone who knows the key. The device record (keys and relays),
   refreshed hourly; the owner record (the list of revoked pass ids, `rev_seq`); an enrollment record
   and a short-code record while a device is being added. A DHT item may vanish after about 2 hours without a refresh,
   so devices refresh the owner record every hour.
4. **The relays.** Sealed events only. They are "ephemeral" in Nostr, which means relays are not supposed to keep them.
   We cannot check what a relay really does; the content is encrypted either way.
5. **The issuer's database** (only with an issuer): the members and their rules, the registered devices, every pass
   signed with its id, key, devices, times and the holder's email, and an audit row per step (who, when, what). Never the
   members' private keys, and never commands or output. Only the owner and the function read it. The owner key is a
   secret of the function.

## 4. Short paths

**Adding a device** (`device-access add box`).
1. The CLI makes a one-time invite key and signs an invite (name, owner's public key, relays, kinds, 24 h life).
2. It prints one line to paste on the device (as root). The line downloads the program, checks its sha256, and runs
   `join`. Or two short lines with a 12-character code: the invite is sealed under the code and put on the board.
3. `join` makes the device's key, publishes an enrollment record (name, key) under the invite key, writes `node.env`,
   installs and starts the service, and waits for `/health`.
4. `add` polls the board, finds the enrollment, saves `box <key>` in `known_devices`, burns the invite, waits for the
   device record, and prints "box is ready". (`cli/owner.go`, `node/install.go`)

**Giving a pass** (`device-access pass claude --devices box --days 1`).
1. The CLI makes a new key pair for `claude` on the owner's computer.
2. It signs a pass with the owner key: the name, the public key, each device's name and key, the kinds, the expiry,
   a random id. The device is not told anything; it will check the signature when an order comes.
3. It prints the bundle: name, secret key, pass. Whoever holds it can act as `claude` until the pass expires.

**Revoking** (`device-access revoke <id>`).
1. The owner adds the pass id to the owner record, signs it, and writes it to every gateway, then reads it back.
2. Each device fetches the owner record every 5 minutes, keeps it only if the owner key signed it and it is newer, and
   from then on refuses that pass: "token revoked". So a revocation takes up to about 5 minutes. A device that is off
   learns it when it is on again, if the record is still on the board (see section 3, item 3).

**A member signing in with Google.**
1. The owner runs `device-access member add anna@example.com`: the issuer saves a rule (which devices, kinds, how many
   days) and creates the user. The owner sends Anna the sign-in link (`device-access link`): the project address and a
   public key, nothing secret.
2. Anna runs `device-access login <sign-in link>`. The browser opens Google. The CLI listens on `127.0.0.1:53682` for
   the answer (OAuth with PKCE, so a stolen code is useless). Only the email the owner added gets in.
3. At the first `exec`, the CLI asks the issuer what the rule covers, makes a key on Anna's computer, and sends only
   its public half. The issuer checks the rule, signs a pass with the owner key, and returns it. Anna's private key
   never leaves her computer.
4. Before every later command the CLI asks the issuer whether the pass is still live and still names the device's
   key; when it was revoked (the owner narrowed the rule or removed Anna), or half of its life is gone, it gets a new
   one by the rule as it is then. Outside the rule nothing waits: the owner widens it with `member add`.
   `device-access logout` revokes her passes. (`cli/login.go`, `cli/request.go`, `cli/renewal.go`,
   `supabase/functions/issuer/`; details in `docs/issuer.md`)

**Updating a device and rolling back** (`device-access update box`, `device-access rollback box`). Both need a pass that
allows `exec`.
1. The CLI asks the device for its OS and CPU (`info`), picks the matching release file, reads its sha256, and sends
   one `exec` order that downloads it, checks the sha256, and starts `upgrade` outside the node's own service.
2. `upgrade` waits until the node has sent its answer, copies the whole install (program, unit, `node.env`, state) to a
   snapshot, puts the new program in place, and starts the service. The node key stays, so no new `add`.
3. It checks health: the service runs, the local port answers with the right name and key, a relay holds the
   subscription, the board shows a new device record. If anything fails it puts the snapshot back itself and `update`
   exits 1, saying it rolled back.
4. `rollback` does the same in reverse: it returns to the install before the last update (the state stays the
   running node's). (`cli/update.go`, `node/upgrade.go`, `docs/reference.md`, "Updating and rolling back")

Where to go next: [`ARCHITECTURE.md`](../ARCHITECTURE.md) for the code of every step, [`CONTRACT.md`](../CONTRACT.md)
for the bytes, [`reference.md`](reference.md) for every command, [`SECURITY.md`](../SECURITY.md) for what it does not
protect against.
