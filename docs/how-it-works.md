# How it works

You type `device-access exec raspberry -- uname -a` and get the output of `uname -a` from `raspberry`. This page shows
what happens in between. The file names say where the code does it.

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

A device's refusal says "token" where these pages say "pass": `token revoked` means the pass was revoked.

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
   it and drops copies (`node/relays.go`, `node/inbound.go`). An order whose pass the owner key did not sign is
   dropped before it can take a place in the queue. Orders run only once the node's clock agrees with the gateways'
   and relays' `Date` headers (`clock/`).
8. **The checks.** In this order, the first failure refuses the order (`node/node.go`, `Node.check`):
   1. the pass is signed by the owner key (the one in the device's `node.env`);
   2. the pass has not expired;
   3. the pass id is not in the owner's revocation list, which the device reads from the board;
   4. the order is signed by the key the pass names;
   5. the order is for this device's name;
   6. the pass lists this device by name and by its own key;
   7. the kind (`exec`) is in the pass and is allowed on this device;
   8. the order was made at most 10 minutes ago and not more than 1 minute in the future.

   An order with an id the device has already answered is not run again: it gets the stored answer. The device keeps
   an answer for at least 1230 s; a later copy fails check 8.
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

Where to go next: [ARCHITECTURE.md](https://github.com/litvak-daniil/agent-device-access/blob/main/ARCHITECTURE.md)
for the code of every step, [CONTRACT.md](https://github.com/litvak-daniil/agent-device-access/blob/main/CONTRACT.md)
for the bytes, [reference.md](reference.md) for where everything is stored and the known limits,
[SECURITY.md](https://github.com/litvak-daniil/agent-device-access/blob/main/SECURITY.md) for what it does not protect
against.
