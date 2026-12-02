# agent-device-access wire contract v3: no server of ours, one outbound port

Status: v3, in force since 2026-11-20; what it was tested with is in docs/reference.md, "Status".

v3 replaces our HTTP relay with public infrastructure: the **board** (signed records in the Mainline DHT, written and
read through public Pkarr HTTPS gateways) and the **channel** (encrypted ephemeral events through public Nostr relays
over wss). A device needs only outbound TCP 443 and DNS. Trust stays where v2 put it: an owner-signed token (the pass),
a sender-signed order and a device-signed answer, all checked on the device and by the sender; gateways and relays are
trusted for nothing. Everything v3 changes is marked **(v3)**; the decisions D1-D11 (the owner's) and E1-E30 (taken
while implementing) are listed at the end with their reasons. "The probe" below is the run of 2026-11-20 in which a
VM limited to outbound TCP 443 and DNS wrote and read board records through public Pkarr gateways and exchanged test
orders and answers through public Nostr relays. One binary, `device-access`, plays the owner, the users and the
device (D9).

Everything here is bytes on the wire and files on disk, independent of language and OS. The contract suite
(`contract/`) drives a node as a black box through in-process fakes of the board and the channel and through the
node's direct port; the flow test (`tests/flow/test_flow.py`) drives an installed node on a Linux VM, with the fakes
or with the public infrastructure.

## Parties and keys

1. **Owner**: holds the owner Ed25519 key. Signs tokens, invites and the owner record. In this implementation the key
   lives in the owner's macOS login Keychain, or, on Linux and Windows, in a 0600 file in `secrets/` of the config dir
   (`cli/store.go`; docs/reference.md, "Known limits").
2. **Sender** (Claude, Codex, a cloud agent, a person): holds one Ed25519 key; its public key is named in its token.
   Signs every order. **(v3, D8, D10)** Its name, seed and token travel as one **bundle** (`DEVICE_ACCESS_BUNDLE`,
   b64 of JSON `{"v":3,"typ":"bundle","sender","seed","pass"}`), a secret like an API key, or are kept by
   `device-access use` in the Keychain (macOS) or a 0600 file. On Windows the 0600 is not an access list: the file
   takes that of its directory, `%AppData%\device-access\secrets` unless `XDG_CONFIG_HOME` is set, which by default
   lets in the user, SYSTEM and the Administrators.
3. **Node** (the device's program): knows the owner public key and its own name; makes its own Ed25519 key on first
   start and keeps it in a file. Signs every answer and, **(v3)**, its device record.
4. **(v3) Gateways** (Pkarr HTTPS gateways) and **relays** (Nostr relays): carry bytes. They may drop, delay, repeat,
   alter or forge records and events, and serve old records; the node and the sender catch all of that.
5. **(v3) Transport keys (D3).** Each party keeps one secret, its Ed25519 seed `s` (32 bytes). Its channel keys are
   derived from it with HKDF-SHA256 (RFC 5869), salt = 32 zero bytes, output 32 bytes:
   1. Nostr key (secp256k1, BIP340): info `agent-device-access/v3/nostr-secp256k1`; the 32 bytes as a big-endian
      integer are the secret key, valid in [1, n-1] (outside with probability about 2^-128, then the party fails
      loud).
   2. X25519 key: info `agent-device-access/v3/x25519`; the 32 bytes are the X25519 private key.
   The vector: seed 00 01 .. 1f gives the Nostr public key
   `abfb0a7d7b4d194a47c2a848f2bda40d03daffb0921ef68891ea56ea519efa78` and the X25519 public key
   `1c7182d209559fc93fc40f5b06a26d2252249690a0ac524ceaa35e3f5babe80f` (`keys/keys_test.go`).
6. **(v3) Invite key (D2):** a one-time Ed25519 key the owner makes per invite; the device publishes its enrollment
   record under it. The owner keeps its public key and expiry until `add` (or `enroll`) uses it up.

## Encoding

1. `b64(x)`: base64url without padding. Public keys travel as `b64` of the raw 32 bytes.
2. A **signed blob** is the ASCII string `P + "." + b64(signature)`, where `P = b64(payload)`, `payload` is UTF-8
   JSON, and the Ed25519 signature is over the ASCII bytes of `P`. A verifier checks the signature over the `P` it
   received and only then decodes `payload`.
3. Times are Unix seconds (number). Ids are 32 lowercase hex characters. Names (nodes, senders) are 1–64 of
   `A-Z a-z 0-9 _ -`.
4. **(v3)** The payload field `v` is `3` in every signed payload (E1); a node refuses another value.

## Payloads

1. Token, the pass (signed by the owner):
   `{"v":3,"typ":"token","sub":"<name>","sender_key":"<b64 pub>","hosts":[{"name":"<node>","key":"<b64 node key>"},...],"kinds":["exec",...],"exp":<t>,"jti":"<id>"}`.
   **(v3, D1)** `hosts` lists each device by name and node key; a node takes the token only if one entry has both its
   own name and its own key. The token is the sender's list of whom it may talk to.
2. Order (signed by the key named in the token's `sender_key`):
   `{"v":3,"typ":"order","order_id":"<id>","host":"<node>","kind":"<kind>","args":{...},"issued_at":<t>,"reply_x25519":"<b64>"}`.
   **(v3, E2)** `reply_x25519` is the sender's X25519 public key; the node seals the answer to it.
3. Order message, what a sender sends: `{"token":"<signed token>","order":"<signed order>"}`.
4. Answer (signed by the node's key):
   `{"v":3,"typ":"answer","order_id":"<id>","host":"<node>","decision":"accepted"|"refused"|"interrupted","reason":"<code or empty>","sender":"<sub or null>","output":"<text>","exit_code":<int or null>}`.
   `exit_code` is the exit status of an accepted `exec`, `null` in every other answer. `output` is `""` in a refusal,
   except `cannot start /bin/sh` (`cannot start cmd.exe` on a Windows device).
5. Invite (signed by the owner):
   `{"v":3,"typ":"invite","name":"<node>","owner_key":"<b64 pub>","invite_seed":"<b64 32 bytes>","gateways":["<url>",...],"relays":["<url>",...],"kinds":["<kind>",...],"exp":<t>}`.
   **(v3, D2)** `invite_seed` is the seed of the one-time invite key: the invite is a secret until the owner enrolls
   the device. `join` checks the signature against the `owner_key` the invite carries, the name, the seed, that every
   gateway is an `http://` or `https://` URL and every relay a `ws://` or `wss://` URL without commas or whitespace,
   that every kind is known, and, against the corrected time (Clock), `exp > now`. The signature catches an invite
   copied incompletely or edited; it does not prove who made it: that comes from the owner pasting the line from his
   own machine. The CLI makes invites valid for 24 h.
6. **(v3)** The v2 revocation list blob, node proof and register proof are gone: revocations are the owner record
   on the board, and nothing registers anywhere.

## Kinds of command

Unchanged from v2.

1. `echo`, args `{"text": "<s>"}`: output is the text.
2. `sleep`, args `{"seconds": <n>}`, 0–3600: waits n seconds; output `slept <n>s`.
3. `info`, args `{}` (ignored), read-only: output is JSON text with exactly `hostname`, `os`, `arch`, `kernel`,
   `uptime_s`, `load1`, `mem_total_mb`, `mem_available_mb`, `root_free_mb` (what `df` shows as Avail), `node_version`.
   A fact that cannot be read is `null`; on macOS (contract suite only) the four `/proc` facts are `null`. On a
   Windows device `arch` is the machine as Windows names it (`AMD64`, `ARM64`), `kernel` the version
   `<major>.<minor>.<build>`, `root_free_mb` the space on the system drive, and `load1` is `null`.
4. `exec`, args `{"cmd": "<non-empty string>", "timeout_s": <int 1..600>}`; `timeout_s` may be absent (then 60).
   1. `/bin/sh -c <cmd>` as the node's user, in `/`, in its own process group, stdin `/dev/null`. On a Windows
      device `cmd.exe /S /C "<cmd>"` (cmd.exe runs `<cmd>` exactly as given), in the system drive's root (`C:\`), in
      a job object of its own, stdin `NUL`. **The installed node runs as root: a token that grants `exec` on a host
      is root on that host.**
   2. Output is stdout and stderr combined; longer than 65536 bytes keeps the last 65536 under a first line
      `[device-access: output cut to its last 65536 of <N> bytes]`; non-UTF-8 bytes become U+FFFD.
   3. `accepted` with `exit_code` = the shell's status, or 128 + the signal number.
   4. At `timeout_s` the whole group is killed (on Windows the job: the shell and every process it started):
      `interrupted`, reason `timed out`, output so far, `exit_code` null.
   5. A background process loses its output pipe 1 s after the shell exits unless its output is redirected.
   6. `/bin/sh` cannot start: `refused`, reason `cannot start /bin/sh` (`cannot start cmd.exe` on Windows), the
      error as output.
   7. One order runs at a time on a node.

## Node checks; the first failure refuses the order with that reason

The checks run in the order 0, 9, 1–8, 10: the repeat check 9 comes right after check 0, since a repeat is answered
from the store and never checked again. The numbers stay as the other documents cite them.

0. `bad order id`: the order payload, read without checking its signature, is not one JSON object; a key appears
   twice; a key equals another key or an order field (`v`, `typ`, `order_id`, `host`, `kind`, `args`, `issued_at`,
   `reply_x25519`) under Unicode simple case folding without being identical; `order_id` is not 32 lowercase hex
   characters; **(v3, E23)** `kind` is not a string of 1–64 bytes; or `reply_x25519` is missing or is not a string of
   b64 of 32 bytes (the answer is sealed to it, so an order without it is refused before it runs). The kind and the reply key are read before any signature is checked and written to the log, the
   journal and `answers.jsonl`, so an unchecked payload must not choose their size. The answer carries `order_id`
   `""`; **(v3)** the channel does not send it.
1. `bad token signature`: the token is not signed by the owner key, does not parse, or its `v` is not 3.
2. `token expired`: `exp <= now`. **(v3)** `now` is the corrected time (Clock).
3. `token revoked`: `jti` is in the newest owner record the node holds.
4. `bad order signature`: the order is not signed by the token's `sender_key`, does not parse, or its `v` is not 3.
5. `wrong host`: the order's `host` is not this node's name.
6. `host not in token`: **(v3, D1)** no entry of the token's `hosts` has both this node's name and this node's key.
7. `kind not in token`, then `kind not allowed on this host` (`ALLOWED_KINDS`).
8. `order too old`: `issued_at < now - 600`; `order from the future`: `issued_at > now + 60` (corrected time).
9. An `order_id` already handled is **not executed again**: the node sends the answer it gave the first time. This
   comes after check 0 and before checks 1–8. **(v3, E15)** Only a copy whose signed order is byte-identical to the
   first one gets that answer (`order_sha256` in `answers.jsonl`), sealed to the reply key the first copy named
   (E2); a copy with another payload under a known id is refused `order id already used by another order`, not
   stored, so that an order id read from the journal does not open the output. **(v3, E23)** An order refused at
   checks 5–8 is answered, journaled and remembered: its sender signed it under a valid pass, and a later copy could
   pass the check that refused it (an order from the future comes into the window; a join changes the name or
   `ALLOWED_KINDS`; the corrected time moves), so the order must never run after the sender was told it was refused.
   **(v3, E30)** This holds while the refusal is kept, until the corrected time is 1230 s past the order's `issued_at`
   or its token's `exp`, whichever comes first (State on disk 2): an order refused as `order from the future` under a
   token that expires before the order's time can afterwards run, if its own sender sends the same signed order again
   under a new token for the same key.
   An order refused at checks 0–4 is answered and logged, not journaled, not stored and not remembered (a later copy
   under the same id is checked again): its signature is not checked yet, so anyone who holds an owner-signed token,
   even an expired or revoked one, or no token at all, could fill the disk with such orders; a later copy of the same
   message is refused again by the same check (time moves forward, a revoked pass stays listed until a day after it
   expired, E7, and a signature that does not check never will). **(v3, E30)** A refusal at checks 5–8 of an order
   issued more than 1230 s ago is not journaled or stored either: no later copy can pass check 8. **(v3, E16, E30,
   E31)** The channel runs checks 0, 1 and 4, in this order, when an order arrives, before it takes a place in the
   queue, and drops an order that fails them without an answer (Channel 7.1); the direct port answers it. So on the
   channel an order its token's `sender_key` did not sign is dropped also when its token is expired or revoked, where
   the direct port refuses it `token expired` or `token revoked`. The channel publishes the refusals that are not
   stored within a budget (Channel 7.1).
10. `bad args`: the kind's arguments are missing or of the wrong type.

The journal entry of every order handled (not repeats, not the refusals that are not stored) carries `sender` = the
token's `sub` and **(v3)** `path` = `nostr` or `direct`. No token, key, command or signature is journaled. The node
logs one line per order to its standard error: `order "<id>" "<kind>" from <sender> via <path>: <decision> <reason>`
(ids and kinds quoted with `%q`), `from an unchecked sender` for checks 0–1, `; not stored` for the refusals that are
not stored, and `order "<id>": a repeat, the first answer is sent again` for a repeat that is answered; an order the
channel drops is logged as a drop (Channel 7.1). The command text is not logged.

## Board (v3)

A board record is a Pkarr signed packet (Pkarr, https://github.com/pubky/pkarr/blob/main/design/relays.md): a BEP44 mutable item whose value `v` is a DNS
answer packet (RFC 1035 wire format, header, no questions) holding TXT answers under the name `_dap.<z-base-32 key>`,
TTL 300, each answer one character-string `key=value` of at most 255 bytes.

1. Payload on the wire: `signature (64) || timestamp (8, big-endian) || v`, where the timestamp is the BEP44 `seq`
   in Unix microseconds and the Ed25519 signature of the record's key covers `3:seqi<timestamp>e1:v<len(v)>:<v>`.
   `v` is at most 1000 bytes and the payload at most 1072 bytes; a writer fails loud above, never cuts.
2. Gateway API: `PUT <gateway>/<z-base-32 key>` with the payload (2xx taken; 409 the gateway holds a newer one;
   413 too large; 429 rate limit), `GET <gateway>/<z-base-32 key>` (200 payload, 404 none). z-base-32 is the
   alphabet `ybndrfg8ejkmcpqxot1uwisza345h769`, 5-bit groups most significant first, 52 characters for a key.
   **(v3, E26)** The node (`run`, `join`, `check`) follows no redirect: a 3xx is an answer like a refusal.
3. Every writer writes through every gateway; every reader reads from every gateway, checks the signature against
   the key it asked for, and takes the highest timestamp among valid packets. **(D4)** A client keeps the highest
   verified timestamp per key it relies on and never takes a lower one: a 2xx from a gateway does not mean "stored
   as newest" (dns.iroh.link answered 204 to an older write in the probe). The node keeps the owner record on disk
   and the timestamp of its own record in `published.txt`. **(v3, E21)** The CLI keeps the highest timestamp it
   verified per key in `board-timestamps.json` next to its `known_devices` file and refuses an older record as a
   rollback.
4. Gateways used by default: `https://pkarr.pubky.app` and `https://relay.pkarr.org`, two independent hosts on the
   DHT. Not `dns.iroh.link`: it did not serve other gateways' records in the probe. Not `pkarr.pubky.org`: the same
   host as pkarr.pubky.app.
5. Records, each with the entry `v=dap/3` once:
   1. **Device record**, under the node key: `nostr=<64 lowercase hex, the node's Nostr x-only public key>`,
      `x25519=<b64 of the node's X25519 public key>`, `relay=<url>` once per relay of `NOSTR_RELAYS` (at least one),
      `node=<node version>`. It names no device name (E11). The node publishes it at start and every
      `REANNOUNCE_EVERY_S` (3600 when installed; a publish no gateway took is tried again after 60 s), with timestamp
      `max(corrected now, last written + 1)` in microseconds, the last one written kept in `published.txt` across
      restarts (E19); after a 409 it reads the newest timestamp served under its key and writes once more above it
      (E8).
   2. **Owner record**, under the owner key: `rev_seq=<n>` once, and `revoked=<jti>,<jti>,...` entries (each at most
      255 bytes, 7 ids per entry), the ids of revoked tokens. The owner publishes it at `revoke` with a timestamp above
      the last one he wrote, and lists a revoked token until a day after it expires (E7). A node fetches it at start
      and every `OWNER_RECORD_EVERY_S` (300 when installed), takes it only if the owner key signed it and its
      timestamp is higher than the one held, writes it to `owner-record.txt` before using it, and re-announces the
      payload it holds unchanged through every gateway at start and every `REANNOUNCE_EVERY_S` (a BEP44 item may
      expire after 2 hours; anyone may put a signed item again).
   3. **Enrollment record**, under the invite key (D2): `name=<node>`, `device=<b64 node key>`. `join` publishes it
      once, before it installs anything; one gateway's 2xx is enough, none fails the join and leaves nothing installed.
      `add` (or `enroll`) reads every verified record under the invite key: records that name different devices fail
      (someone else used the invite, E20); otherwise it checks the name, pins `<name> <node key>`, and deletes the
      invite key.
   4. **(v3, D11) Short-invite record**, under the key a short code derives (Short code): `invite=<b64 piece>`
      entries, in order, whose concatenation is b64 of the sealed invite; each piece at most 248 characters. `add`
      publishes it before it prints the lines (one gateway's 2xx is enough; over 1000 bytes it fails loud, "name fewer
      relays"), reads it back every 15 s while it waits (a newer record, or another one with its timestamp, is someone
      else's: add fails), writes it again every hour while it waits, and once the device is pinned (add or enroll)
      writes the used-up record: `v=dap/3` alone, timestamp above the last.

## Short code (v3, D11)

The code a person types on a device instead of pasting the invite: 12 characters of Crockford's base32 alphabet
`0123456789ABCDEFGHJKMNPQRSTVWXYZ`, 60 random bits most significant first, shown as three groups of four
(`K7QM-3XRA-9TPW`). Read case-insensitively, `-` and spaces dropped, `I` and `L` as `1`, `O` as `0` (Crockford's
decoding); `U`, another character or another length is an error. `join` takes its argument as a code when it holds no
`.` and at most 20 characters.

1. Keys: `HKDF-SHA256(secret = the 12 characters, canonical, ASCII; salt = "agent-device-access/short-invite/v1";
   info; 32 bytes)` with info `agent-device-access/short-invite/v1/pkarr-ed25519-seed` (the Ed25519 seed of the
   record key) and `agent-device-access/short-invite/v1/chacha20poly1305-key` (the sealing key).
2. Seal: `nonce (12 random bytes) || ChaCha20-Poly1305(sealing key, nonce, plaintext, no AAD)`, plaintext =
   `signature (64) || JSON payload` of the signed invite (Payloads 5); the reader rebuilds the blob as
   `b64(payload) "." b64(signature)` and checks it as a pasted invite.
3. `join <code>` reads the record through the gateways compiled into the binary (`wire.PublicGateways`) or
   `--gateways`, takes the newest verified packet, and fails saying which: no record under the code (a wrong code, or
   one whose record left the board), no gateway answered, the used-up record, a record the code does not open. Then
   it goes on as with a pasted invite (Install on a device 1), and prints the owner key it joined.
4. Vector: the code `K7QM-3XRA-9TPW` gives the seed
   `8c46bca1aefd8a32ccd594c2fdaebe4e03cddcafd96e8bd7e07235618be3c331`, the record key
   `1p748jshf3hey6wect61f34d95ojt3xspgmb6omhngqah7q8p1do` (z-base-32) and the sealing key
   `18364e9d87509c017120a1e0cf21cf17b19bf2ee87124e5d075c60eef7e7712f` (`shortcode/shortcode_test.go`).

## Channel (v3)

Nostr events (NIP-01) through public relays over websockets. **(v3, E26)** Neither the node nor the sender follows a
redirect of the websocket upgrade: it fails like a refused upgrade.

1. Event: `id` = sha256 of the JSON array `[0, pubkey, created_at, kind, tags, content]` serialized without
   whitespace, with only `\n \" \\ \r \t \b \f` escaped in strings; `sig` = BIP340 Schnorr over secp256k1 of the id
   by the Nostr key of `pubkey` (64 hex). A receiver recomputes the id and checks the signature of every event.
2. Kinds 25801 (order) and 25802 (answer), ephemeral (NIP-01: 20000 <= kind < 30000, not stored by relays).
3. Order event, by the sender's Nostr key: tags `[["p", <device Nostr pubkey>]]`, content = base64 (standard, padded)
   of envelope v1 sealed to the device's X25519 key around the JSON order message. An order message goes in one
   event and is at most 40,960 bytes (the CLI refuses a longer one).
4. Answer event, by the device's Nostr key: tags `[["p", <the order event's pubkey>], ["e", <the order event's id>]]`,
   content = base64 of envelope v1 sealed to the order's `reply_x25519` around the signed answer blob. **(D5)** A
   signed answer longer than 40,960 bytes goes out as pieces of 40,960 bytes, one event each, with the tag
   `["chunk", "<index from 0>", "<count>"]`; the sender joins the pieces of one order event in index order (count at
   most 64). nos.lol refused an 82,495-byte event in the probe; a 40 KiB piece makes an event of about 55 KB.
5. Envelope v1: `0x01 || E (32) || nonce (12) || ChaCha20-Poly1305(plaintext)`, E a fresh X25519 key per envelope,
   key = HKDF-SHA256(secret = X25519(e, R), salt = E || R, info = `agent-device-access/public-transport/envelope/v1`),
   AAD = `0x01 || E || R`, R the recipient's X25519 public key; 61 bytes of overhead. It hides the content from all
   but R and gives no sender authenticity: that is the token and the order inside.
6. Relays used by default: `wss://relay.primal.net`, `wss://nos.lol`, `wss://relay.damus.io`.
7. Node: on every relay of `NOSTR_RELAYS` it holds one websocket and the subscription
   `["REQ","orders",{"kinds":[25801],"#p":[<own Nostr pubkey>],"limit":0}]`; no polling. A connection that ends or a
   subscription the relay closes is opened again after 1 s, doubling to 60 s, ±20% jitter; only a connection that
   stayed up 30 s resets the wait. **(v3, E18)** Orders run only once the clock's sources have agreed (Clock); until
   then they wait in the queue and the node logs it.
   1. Every event is checked (id, signature, kind 25801, `p` = own key) before its id counts as seen (E3); the last
      4096 ids seen are kept, so the copies from several relays run once. The content must be at most 65,536
      characters, open with the node's X25519 key, and be `{"token":<string>,"order":<string>}`, and **(v3, E30, E31)**
      the order must pass Node checks 0, 1 and 4; anything else is dropped, and drops are logged at once and then at
      most once a minute, counted by reason. At most 64 orders wait; **(v3, E30, E31)** an order whose token has no
      `hosts` entry with this node's name and key, is revoked (its `jti` is in the newest owner record the node holds)
      or, once the clock's sources have agreed, is expired (`exp <=` the corrected time), and once they have agreed an
      order whose signed `issued_at` is outside the window of check 8 (more than 600 s behind or more than 60 s ahead of
      the corrected time), is dropped while 32 or more wait, else queued, checked and answered (checks 2, 3, 6, 8, or
      its stored answer as a repeat); before the sources agree neither the expiry nor the window is judged here.
      **(v3, E17)** A copy of an order still queued or running (another event, the same order id) is dropped, so a
      long order that the sender resubmits is answered once. **(v3, E24)** A repeat (Node checks 9) gets its stored
      answer on the channel at most once per 5 s per order id (half the sender's 10 s, so a sender's copy is never the
      one dropped), and not at all once its `issued_at` is more than 1230 s behind the corrected time (600 s of the
      order window plus 630 s, the longest patience, Senders 4); a repeat not answered is dropped and logged as a drop.
      **(v3, E30)** A refusal that is not stored is never a repeat, so the channel publishes it only within one of two
      budgets, each 3 at once and one more every 5 s, up to 3: one for refusals of orders issued more than 1230 s
      before the corrected time, one for refusals at Node checks 2 and 3; a refusal over its budget is dropped and logged
      as a drop. The direct port answers every repeat whose answer is still kept (State on disk 2) and every refusal.
   2. Orders run one at a time (across the channel and the direct port), with the checks above, then the answer events
      are published to every connected relay at once; an answer is delivered when one relay took every event of it
      (`["OK", <id>, true, ...]`). **(v3, E25)** The node then goes on to the next answer without waiting for the
      other relays, which finish in the background; a relay still sending an earlier answer gets no new one until it
      is done, so a relay that takes events and never answers OK holds one answer at a time. A relay that refuses
      with `rate-limited...` is skipped for 10 s, one with `banned...` for 5 minutes (D5). An answer no relay took
      waits in memory and is sent again when a relay connects or after 5 s; after 10 minutes, or when 256 wait, the
      oldest is dropped and logged (E4). The answer itself is in `answers.jsonl` for at least 1230 s (State on disk 2):
      the sender's next copy of the order gets it as a repeat.
8. Sender: subscribes `{"kinds":[25802],"#p":[<own Nostr pubkey>],"limit":0}` on every relay of the device record and
   waits for EOSE (at least one relay must take it, else it fails loud), then publishes the order event to every
   relay that took the subscription (at least one must take the first copy, else it fails loud); **(v3, E25)** the
   first relay that takes it is enough to go on, the others finish in the background. Every 10 s without an
   answer it subscribes again on every relay of the device that holds no live subscription, and publishes a fresh copy
   (a new envelope, so a new event id) of the same order message; the node answers a repeat from its store. It takes an answer event only when its signature checks, it is
   signed by the device record's Nostr key, its `p` is the sender's key and its `e` one of the order events sent, and
   its envelope opens; the joined plaintext must then be signed by the node key the token names, with the order's id
   and host (Senders 3). Each distinct event is checked once. At the end of its patience it fails with the counts of
   what it dropped and why.

## Clock (v3, D6)

The node keeps the offset of its clock from the `Date` headers of HTTPS answers: of every gateway answer and, **(v3,
E18)**, of every relay's websocket upgrade. Each answer gives one sample of its source, `Date + 0.5 s` (the header is
cut to whole seconds) minus the steady clock when the answer arrived. **(v3, E22)** The steady clock is the local time
of the first sample carried forward on the monotonic clock (Go's monotonic reading, which only counts up), so a step
of the local wall clock after the samples (NTP after boot, `date -s`) moves no offset. A source's offset is the median
of its last 5 samples of the last hour: **(v3, E22)** a sample older than an hour on the monotonic clock no longer
counts, and a source with none left is not heard from (a relay gives one sample per connection, and a connection may
live for days while the device's crystal drifts). The applied offset is the median of the largest group of sources
within 5 s of each other, and only when that group holds most of the sources heard from and at least two; otherwise
the offset stays where it was and the node logs that the sources disagree, at most once an hour. One lying source, of
two gateways and three relays, moves nothing. The corrected time is the local clock until the sources first agree,
then the steady clock plus the applied offset. The node pings each gateway's root (`GET <gateway>/`) at start and at
`join` for the first samples. Corrected time is used for the token and order windows, the device record's timestamp
and the invite's expiry at join (when the gateways do not agree there, join says so and uses the local clock; `add`
checks the expiry again on the owner's Mac). When the corrected time is more than 30 s from the local clock the node
logs `clock: local time minus the sources' Date headers is <d> (<k> of <n> sources agree); ...`, again at most once an
hour, and once when it is back within 30 s. Under a firewall that passes only TCP 443, NTP is dropped (the probe's VM),
and a board without a real-time clock starts with a stale time. The monotonic clock does not count a suspend: after a
resume the corrected time is behind by the time suspended until fresh samples of most sources move it, at most an
hour later (a node runs on a device that does not sleep).

## Direct port

`POST /orders` (order message → 200 `{"answer":"<signed answer>"}`, the same checks, `path` = `direct`),
`GET /journal` → `[{"at","order_id","sender","kind","decision","reason","path"}]`, **(v3, E30)** the newest 1000
entries, oldest first, `GET /health` → `{"name","node_key","link_up","relays"}`, as in v2. **(v3, E28)** Until the
clock's sources first agree (Clock), `POST /orders` answers 503 `{"error":"..."}` and runs nothing, as the channel
waits (E18). **(v3)** `link_up` is true while at least one relay holds the node's subscription, `relays` says it per
relay URL (added with D11 for `check`). **(v3, E26)** `join` and `check` follow no redirect of what answers on the
port. Body limit 1 MiB. **(v3, E30)** A request's header must arrive within 10 s and the whole request within 30 s;
an idle connection is closed after 1 minute; there is no write timeout, since `POST /orders` answers when its order
is done. When another program holds the address, the node logs it and tries again every 5 s; the channel runs
meanwhile. When an answer cannot be written to disk, the node exits, on the channel and the direct port alike.

## Node behaviour

1. **(v3)** Configuration by environment, all required: `NODE_NAME`, `OWNER_KEY`, `PKARR_GATEWAYS` (comma-separated
   `http(s)://` URLs), `NOSTR_RELAYS` (comma-separated `ws(s)://` URLs), `NODE_STATE_DIR`, `DIRECT_ADDR`,
   `ALLOWED_KINDS` (comma-separated kinds of "Kinds of command"; another value stops the node),
   `OWNER_RECORD_EVERY_S`, `REANNOUNCE_EVERY_S` (whole seconds, at least 1; join writes 300 and 3600, E9).
   `device-access run` reads them.
2. On start: load or create the key, load the state, settle a cut order; ping the gateways, fetch the owner record,
   publish the device record, re-announce the owner record; open the relays; serve the direct port.
3. Logging of failures that go on (each relay, answer delivery, the owner record fetch, the device record publish, the
   direct port): one line when they start, at most one a minute while they last, one when they end.

## Install on a device

`device-access` is one static binary (Linux amd64, arm64, armv7, armv6; macOS arm64, amd64; Windows amd64, arm64), and
a device runs any of them. The steps below are Linux's (systemd); on macOS `join` installs a launchd daemon and on
Windows a service, in the same order, at the paths of docs/reference.md, "What runs where". Its device commands:

1. `device-access join '<invite>'`, `device-access join <code> [--gateways <urls>]` (D11), or `device-access join -`
   to read either from stdin (E20): needs root (Administrator on Windows) and, on Linux, systemd running; otherwise
   exits 1 saying which. Then, in this order:
   1. for a code, reads and opens the invite under it (Short code 3); checks the invite (Payloads 5) but its expiry;
      pings the gateways for the clock; checks the expiry;
   2. **(v3)** loads or creates the node key in `/var/lib/device-access`, checks that the device record fits one packet
      with the invite's relays, and publishes the enrollment record (Board 5.3); when no gateway takes it, join fails
      and installs nothing;
   3. copies its executable to `/usr/local/bin/device-access` (0755; temp file, fsync, rename, fsync of the
      directory, as every file join writes);
   4. writes `/etc/device-access/node.env` (directory 0700, file 0600): `NODE_NAME`, `OWNER_KEY`, `PKARR_GATEWAYS` and
      `NOSTR_RELAYS` from the invite, `NODE_STATE_DIR=/var/lib/device-access`, `DIRECT_ADDR=127.0.0.1:7701`,
      `ALLOWED_KINDS` from the invite, `OWNER_RECORD_EVERY_S=300`, `REANNOUNCE_EVERY_S=3600`. The invite seed is not
      written anywhere on the device;
   5. **(v3, E27)** removes an `owner-record.txt` the invite's owner key does not check (a previous owner's) and says
      so, only now that `node.env` names the new owner: a join that fails before leaves the running install with its
      owner's revocations; a restart between 4 and 5 finds a record `OWNER_KEY` does not check and stops loud (State
      on disk 5), and joining again removes it;
   6. writes `/etc/systemd/system/device-access-node.service` (`EnvironmentFile=`, `ExecStart=... run`,
      `Restart=always`, `RestartSec=1`, `StartLimitIntervalSec=0`, `WantedBy=multi-user.target`, no network-online
      dependency);
   7. `systemctl daemon-reload`, `enable`, `restart`;
   8. waits up to 15 s for `GET /health` with the invited name, prints the node key of the seed in
      `node-key.txt` (fails naming both keys when the process on the port reports another), the gateways' answers to
      the enrollment record, and whether a relay holds the subscription.
   Joining again with a new invite replaces binary, env file and unit and keeps the state directory and the node key.
2. `device-access uninstall [--purge]`: `systemctl disable --now`, removes the unit, `/etc/device-access`,
   `/usr/local/bin/device-access`, and the `.tmp` files a cut join leaves;
   `--purge` also removes `/var/lib/device-access` with the node key, and `/var/lib/device-access.prev`, `.swap` and
   `.upgrade` (an upgrade's snapshot, a rollback's and the upgrade's status and log).
3. **(D11)** `device-access check`, as root (Administrator on Windows): one `PASS` or `FAIL` line each for the
   service (`systemctl is-active`), the node key, the direct port answering with the name and the key, the device
   record on the board (at least one gateway serves one the node key signed; each gateway's answer and the record's
   age), and the relays holding the subscription (at least one; each relay's state from `/health`); exits 1 when one
   failed.
4. `device-access run`; `device-access version`.

The one line (printed by `device-access add` first, **(v3, D7, E29)** given a sha256: the owner's `--sha256`, or else
the one `add` reads from `<download url>.sha256`):
`f=$(mktemp) && curl -fsSLo "$f" '<download url>' && echo "<sha256>  $f" | sha256sum -c - && chmod +x "$f" && printf '%s\n' '<invite>' | sudo "$f" join - && rm -f "$f"`
(Linux; macOS's checks with `shasum -a 256`; Windows' is a PowerShell line, run as Administrator, that downloads to a
new file in `%TEMP%`, checks it with .NET's SHA-256 and gives join the invite on stdin, `cli/lines.go`).
`mktemp` makes a new 0600 file of the user's own, so no other local user can plant or swap the download between the
check and `sudo`; `printf` is a shell builtin, so the invite reaches join on stdin and stands in no process's
arguments and in no sudo log (it stays in the shell's history). The download URL is `http(s)://<host>[:<port>][/<path>]`
without a query, and defaults to `https://github.com/litvak-daniil/agent-device-access/releases/download/<tag>/device-access-<os>-<arch>`
(`<tag>` is `ReleaseTag`, `v0.11.0`; `<os>` is `linux`, `darwin` or `windows` for `--os linux`, `macos` or `windows`,
with `.exe` on Windows); without
`--arch` the line first picks among the release's binaries of `--os` by `uname -m` (`%PROCESSOR_ARCHITECTURE%` in the
PowerShell line for Windows), each with its own sha256. A server that serves another file than
the sha256 names fails the install before anything runs. The sha256 of `--sha256` is the owner's, of the release he
built (docs/release.md); the one read from the release is the release's own (E29).

The short lines (printed by `device-access add` after the one line, or alone, with one line on stderr saying why,
when `add` has no sha256; D11; the code is a secret until the device joined, docs/reference.md, "Known limits"):
`curl -fLo d <download url>` and `chmod +x d && printf %s <code> | sudo ./d join[ --gateways <the owner's gateways>]` (on
Windows, in PowerShell run as Administrator: `cd $env:TEMP; curl.exe -fLo d.exe <download url>` and
`'<code>' | .\d.exe join[ --gateways '<the owner's gateways>']`), the `--gateways` part only when the owner's gateways are
not the compiled-in ones. `join` with no invite or code argument reads it from stdin (it asks when stdin is a
terminal), so the code stands in no process's arguments (`/proc/<pid>/cmdline`) and no sudo log; `join <code>` and
`join -` work as well. They have no check of the download: they trust the HTTPS server of the download URL.

## State on disk

All in `NODE_STATE_DIR`; every write is flushed before the step that depends on it; a replaced file is written as a
temp file, fsynced, renamed, and the directory fsynced.

1. `node-key.txt`: the 32-byte Ed25519 seed as b64 text, 0600; created when missing, never replaced. **(v3)** The node's
   Nostr and X25519 keys are derived from it (D3) and kept nowhere.
2. `answers.jsonl`: one line `{"order_id","answer","reply_x25519","order_sha256","issued_at","pass_exp"}` per handled
   order (checks 5–10, Node checks 9), written before the answer is sent; loaded at start. **(v3)** `reply_x25519` is
   the reply key of the copy the answer was given to, `order_sha256` the sha256 of its signed order (E15).
   **(v3, E30)** `issued_at` is the order's and `pass_exp` its token's `exp` (`null` for a cut order whose token does
   not check); v0.10.0 wrote lines without them. Once the clock's sources first agree, and every 10 minutes after, the
   node drops each answer kept 1230 s on the monotonic clock when the corrected time is more than 1230 s past its
   `issued_at` or its `pass_exp`, whichever comes first, and rewrites the file with the rest. Of the lines without
   `issued_at`, a refusal is kept and any other answer is dropped once kept 1230 s.
3. `journal.jsonl`: one journal entry per line, every entry kept; the node reads it line by line at start and holds
   the newest entries for `GET /journal` (E30). A last line without `"\n"` in either file is cut at start (an append a
   crash interrupted); any other line that does not parse stops the node.
4. `running.json`: `{"order_id","message","path"}` of the order being executed; found at start, the order is answered
   `interrupted`, reason `node restarted while running`, journaled, and never run again. **(v3)** Nothing is pushed out:
   the sender's next copy gets that answer as a repeat (E5).
5. **(v3)** `owner-record.txt`: b64 of the payload of the newest owner record the node took; loaded at start; a file
   the owner key does not check stops the node with an error naming it. **(v3)** No `outbox.jsonl` (E4), no
   `revocations.txt`.
6. **(v3, E19)** `published.txt`: the timestamp of the device record the node wrote last; a missing file is 0. A file
   that cannot be read or holds no timestamp stops the node with an error naming it.

## Senders

1. **(v3, E6)** A sender takes a device's node key from its own token's `hosts`, reads the device record under that key
   from the board, and sends through the device's relays (Channel 8). The token is the only list of devices a sender
   needs, so a cloud agent needs nothing but its seed and its token.
2. **(v3, D8, D10)** The CLI takes the user from `DEVICE_ACCESS_BUNDLE` when it is set (`--sender` must then name the
   same user or none); else from the store's item `sender:<name>` (`<seed>:<token>`), the name being `--sender` or
   the default `use` kept. The token's `sub`
   must be the user's name, a name of the Encoding's alphabet, and its `sender_key` the seed's public key, and the
   token must be one signed blob, else it fails loud before anything is sent or stored. A pass that the CLI got from
   the issuer with `request` renews itself (docs/issuer.md, "Renewal"): the new pass replaces this item in the
   same format, and the request is kept in the item `renewal:<name>`, which a CLI that does not know it never reads.
3. A sender takes an answer only when it is signed by the node key from the token and its `order_id` and `host` are the
   ones of the order sent. An answer with `sender` null (checks 0–1) is not a refusal it can rely on: the node does not
   remember it, so an unaltered copy delivered later would still run; the CLI reports it as an error naming both
   causes. **(v3, E23)** A refusal at checks 2–4 names the sender and is not remembered either; it holds for the
   message the sender sent, since a copy of that message is refused again by the same check (Node checks 9).
4. The CLI's patience is 30 s for `info` and `timeout_s` + 30 s for `exec`; it resubmits every 10 s (Channel 8).
5. **(v3)** After publishing the owner record, the owner reads it back from every gateway; when the newest record
   served is not the one just written (another timestamp or rev_seq), that is a failure the owner sees.

## Decisions

The owner's (D1-D11), each with its reason:

1. D1 The token lists devices by key: a node accepts only if its own key is listed (with its name). Reason: the pass is
   the agent's whole list of whom it may talk to, and a name alone could be claimed by another device.
2. D2 Enrollment through a one-time invite key: the invite carries its private key, `join` publishes the device key
   under it, `add` (or `enroll`) pins it. Reason: no key is copied by hand between device and Mac; an expired invite is never
   accepted (`join` checks it against the corrected time, `add` and `enroll` against the Mac's).
3. D3 One secret per party; the transport keys are derived by HKDF with distinct info strings. Reason: one seed to keep,
   back up and revoke; the derived keys cannot be traced back to the seed.
4. D4 Board records as Pkarr packets through two independent gateways, write to all, read from all, newest verified
   wins; owner record re-announced by devices. Reason: the probe showed gateways that answer 204 to older writes and
   one (dns.iroh.link) that serves only its own; a BEP44 item may expire after 2 hours without a put.
5. D5 The channel on Nostr ephemeral events, three relays, publish to all, subscribe on all, chunked answers, back-off
   on rate-limit and ban. Reason: each relay failed in its own way in the probe (CDN 503, an IP ban, an event size
   limit); one was always enough.
6. D6 Time from the gateways' Date headers. Reason: a 443-only firewall drops NTP; a Jetson has no RTC.
7. D7 Our HTTP relay leaves the product; tests use local fakes; the binary comes from `--download-url`, by default a
   release asset of this repository (E29). Reason: no server of ours.
8. D8 Cloud mode from the environment, one pass per agent. Reason: a cloud agent has no Keychain; its own narrow,
   short pass can be revoked alone. Since D10 the three variables are one, `DEVICE_ACCESS_BUNDLE`.
9. D9 One Go binary for the three roles (owner `add`, `enroll`, `pass`, `revoke`, `devices`; user `use`,
   `status`, `info`, `exec`; device `join`, `run`, `uninstall`), the Python CLI removed. Reason: an open-source tool
   in miniature, one artifact, the protocol code shared by both sides; BIP340 comes from btcec on both sides, not
   from a hand-written Python version (BIP340 calls its reference code not for production).
10. D10 Setup in two steps for a human and for an agent: `add` prints one line for the device and waits until it
    joined; `pass` prints one bundle per user; `use` keeps a bundle; `status` says who I am. Secrets: the macOS
    Keychain (values on stdin), else 0600 files under `$XDG_CONFIG_HOME/device-access/`. `add` takes the download URL
    and the sha256 explicitly (docs/release.md).
11. D11 The device side in two short typed lines: `curl -fLo d <url>` and `chmod +x d && printf %s <code> | sudo ./d join`, a
    12-character code (60 bits) instead of the long invite, the invite sealed under it on the board (Short code); the
    long line stays as the alternative that checks the download's sha256; `check` says whether the node works.
    Reason: an owner installing a Jetson by hand types two lines, not a 600-character one. Its cost: whoever learns the
    code before the device's join can make the device join his owner key; `add` watches the record and fails loud,
    and both sides print the owner key to compare (docs/reference.md, "Known limits").

Taken while implementing (E1-E30), each the smallest option that keeps the trust model:

1. E1 `v` is 3 in every signed payload. Reason: `hosts` changed shape and orders gained a field; a v2 party would
   misread them, and with `v` 3 it refuses them instead.
2. E2 The order names `reply_x25519`, signed with the order; a repeat goes to the reply key stored with the first
   answer. Reason: the sender's X25519 key is derived from its seed, so the node cannot compute it; signing binds it;
   storing it keeps a copy with the same id and another key from reading a stored answer.
3. E3 An event is checked before its id counts as seen. Reason: otherwise a relay could send an altered copy first and
   the real event with that id would be dropped.
4. E4 No persistent outbox: answers wait in memory (10 minutes, 256); the stored answer is the durable copy. Reason:
   ephemeral events reach only open subscriptions, so the sender's resubmission, not a queue, is what brings a late
   answer.
5. E5 A cut order is answered `interrupted` at start and not pushed out. Reason: the same as E4.
6. E6 The sender takes device keys from its token, not a pin of its own; `known_devices` is the owner's enrolled list,
   which `pass` reads. Reason: D1, and a cloud agent has no file.
7. E7 The owner keeps a ledger of granted passes (jti → exp, Keychain item `passes`) and `revoke` takes only a jti from
   it; the owner record lists a revoked pass until a day after it expired, about 24 at most in one record (beyond that
   `revoke` fails loud and stores nothing). Reason: a record holds at most 1000 bytes, and an expired pass is refused
   anyway (the day covers a device clock that is behind).
8. E8 The node writes its record above the last timestamp it wrote, and above the newest served after a 409. Reason: a
   gateway refuses an older timestamp, and an earlier run with a clock ahead may have left one.
9. E9 The board intervals are settings in `node.env` (`OWNER_RECORD_EVERY_S`, `REANNOUNCE_EVERY_S`), written by join
   with the production values. Reason: explicit configuration; the contract suite runs the same loops in seconds.
10. E10 `join` publishes the enrollment record before installing anything and keeps no invite seed. Reason: an
    unreachable board fails the install early; the seed is a secret only until `add` (or `enroll`) pinned the device.
11. E11 The device record names no device name. Reason: it is public; the name lives in the token and the owner's file.
12. E12 (withdrawn with D9: the Python CLI had its own BIP340; the Go CLI uses btcec, as the node.)
13. E13 Gateways may be `http://` and relays `ws://`. Reason: the local fakes; the defaults are `https://` and `wss://`,
    and every record and event is signed and every content encrypted end to end.
14. E14 `devices` (the owner's enrolled devices) and `status` (a user's pass) show each device as online when its
    newest board record is younger than 70 minutes (a node writes it at start and hourly), with its age and version.
    Reason: nothing else sees a device; `info` is the live check.
15. E15 A repeat gets the stored answer only for the byte-identical signed order. Reason: the journal on the direct
    port names order ids, and any local user could otherwise read a root command's output with a junk copy.
16. E16 The channel answers nothing to an order no owner-signed token vouches for. Reason: anyone who reads the
    public device record could make the node publish, and get it rate-limited or banned on every relay.
17. E17 Copies of an order still queued or running are dropped. Reason: a long `exec` resubmitted every 10 s was
    answered once per copy (24 answers for a 4-minute command).
18. E18 The clock takes the relays' handshakes as sources too and moves only on a majority of at least two; orders
    wait until the sources first agree. Reason: with two gateways a median follows one liar; at boot without NTP the
    first orders were checked against a stale clock and their refusals were remembered.
19. E19 The node keeps the timestamp of its own record in `published.txt`. Reason: the Date headers have whole-second
    resolution, so a node restarted within a second wrote below its last record, and a CLI that saw that one refused
    the device as a rollback (found by the flow test).
20. E20 `join -` reads the invite from stdin, the line downloads into a `mktemp` file, and enrollment fails when the
    gateways serve records for different devices. Reason: the invite key in argv, the sudo log or a predictable
    `/tmp` path let a local user take over the enrollment or the download.
21. E21 The CLI keeps the highest timestamp per key in a file (D4: every client). Reason: an old device record names
    old relays; an old owner record would hide a revocation from the read-back.
22. E22 Clock samples are placed on the monotonic clock and count for an hour. Reason: the local clock stepped after
    the first samples (NTP after boot on a board without a real-time clock, `date -s`) left each relay's one
    handshake sample at the old offset; three relays of five outvoted the gateways and the corrected time stayed off
    by the step for days. On the monotonic clock a step moves nothing, but a relay connection that lives for days
    drifts with the crystal (100 ppm is 26 s in three days), so an old sample must stop counting.
23. E23 Check 0 bounds the kind (1–64 bytes) and the reply key (b64 of 32 bytes) read before any signature check, and
    refusals at checks 2–4 are answered and logged but not journaled or stored. Reason: an expired or revoked pass
    (from a log, a commit, a revoked user), or a valid pass with an order its sender never signed, needs no sender
    seed, and each such order wrote lines of a size it chose (up to about 48 KB an event) to `answers.jsonl` and
    `journal.jsonl` and kept them in memory for ever: about 5 GB a day at one order a second, and a full disk stops
    the node. E16 kept only checks 0–1 out of the store. Refusals at checks 5–8 stay remembered: they need the
    sender's signature under a valid pass, and some would not hold for a later copy (an order from the future must
    never run after the sender was told it was refused).
24. E24 The channel answers a repeat of one order at most once per 5 s, and none once the order is older than 1230 s.
    Reason: anyone subscribed to the device's Nostr key on a public relay can record an order event and wrap its
    content in new events of his own key; each was a repeat that the node answered from its store, up to 13 events of
    about 55 KB each time, so a third party with no secret could get the node rate-limited or banned on every relay,
    what E16 meant to prevent. The answer is sealed to the first reply key, so nothing leaked; the cost was the
    publishing.
25. E25 An answer, and a sender's order, goes on as soon as one relay took it; a relay still sending an earlier answer
    gets no new one. Reason: the node and the sender waited for every relay's OK, so one relay that forwarded events
    but never answered OK made every order take 15 s and the node's answers go out one per 15 s (a third user's `info`
    ran out of its 30 s), though D5 says one relay is enough. Keeping a busy relay out bounds what waits on it to one
    answer.
26. E26 The node follows no HTTP redirect of a gateway or a relay. Reason: Go's default client follows up to 10
    redirects (and coder/websocket maps ws to http for them), so a gateway or relay, or whoever controls its DNS or
    TLS, could answer `302 Location: http://192.0.2.1/...` or `http://169.254.169.254/...` and make the node, a root
    process, call any host and port inside the device's network, a 307 sending the signed packet again as a PUT body;
    a redirect to `http://` also broke "it calls out on TCP 443 only" of docs/reference.md, "What runs where". The
    same holds for root's `join` and `check` asking the direct port for `/health`: any local user can hold
    `127.0.0.1:7701` while the node is not on it.
27. E27 `join` removes an owner record of another owner key only after `node.env` names the new owner. Reason: it
    removed it before the enrollment record was published, so a join with another owner's invite that no gateway
    took said "nothing was installed" but left the running install without its revocations on disk; after a restart
    following a long outage (the BEP44 record may have expired) the node accepted the old owner's revoked passes until
    they expired.
28. E28 The direct port answers 503 to an order until the clock's sources first agree. Reason: E18 made only the
    channel wait; at a boot with a stale clock an order on `127.0.0.1:7701` was checked against the local clock, so a
    correct order was refused and its refusal remembered, or a local user's expired bundle ran.
29. E29 `add` prints the one line first; without `--sha256` it reads the sha256 from `<download url>.sha256`, the
    line in `sha256sum`'s format that names the download's file, and the default download URL is the asset
    `device-access-linux-<arch>` of the release `ReleaseTag` of this repository (`cli/release.go`). That one GET goes over `https`
    only and follows at most 5 redirects, each to `https`, within 30 s, and reads at most 512 bytes; an `http`
    download URL, a failed fetch or a file without that line leaves the two short lines alone, with one line on
    stderr saying why, and `add` goes on. Reason: the default on GitHub Pages answered 404 (the builds repository
    has no Pages, 2026-11-29), and the one line, which checks the download and keeps the invite out of the process
    list, came only with `--sha256`, which an owner rarely has at hand. It follows redirects, unlike E26, because a
    GitHub release download answers 302 to its asset host; E26 keeps a root process on the device, or the CLI
    holding a session, from being sent to another host by an answer it acts on, while this GET carries no secret
    and nothing on the Mac acts on its answer: the sha256 goes into the line, where the device checks the download
    against it. A sha256 read from the release catches a download other than the release's file, not a release
    that is not the owner's build; `--sha256` pins his own.
30. E30 The channel runs Node checks 0 and 1 before an order takes a place in the queue, lets orders under a token that
    does not name this node fill at most half of it, and publishes refusals that are not stored within two budgets of 3,
    one more every 5 s, one for stale orders and one for checks 2–4; `answers.jsonl` keeps an answer for at least
    1230 s, then drops it once the corrected time is 1230 s past its order's `issued_at` or its token's `exp`, and a
    refusal of an order issued more than 1230 s ago is not stored; `GET /journal` serves the newest 1000 entries; the
    direct port closes a connection that does not send its request within 10 s for the header and 30 s in all. Reason:
    anyone who reads the device record can seal an order to the node, and 64 junk envelopes, or orders under any pass
    the owner signed for another device, filled the queue while an order ran, so every other order was dropped; anyone
    who recorded an order event could wrap it again and again once its answer was dropped, or its pass expired or was
    revoked, and each copy was refused and published, which gets a node rate-limited or banned (E24), and a separate
    budget keeps such stale copies from using up the answer a sender with an expired or revoked pass gets; every answer
    stayed in memory and was read at every start, so a few thousand answers with 64 KiB of output each exhaust a 512 MB
    board, and the service restarting it runs out of memory again; a connection that sent half a header held a file
    descriptor of a root process for ever. Check 6 is not a drop, since its refusal is answered (also to a token that
    names this device under an old name). 1230 s is the order window (600 s) plus the longest patience of a sender
    (630 s, Senders 4), as in E24: a sender's own copies come within it, and after it check 8 refuses any copy; a
    refusal of an order dated ahead is kept until then, or until its token expires and check 2 refuses every copy under
    that token. Its costs: once an answer is dropped, only check 8 keeps a recorded copy from running again, so most
    time sources moving the corrected time back by more than 630 s together could make it run again while its pass is
    valid (docs/reference.md, "Known limits" 3); and E23 holds for the token the order came with: an order refused as
    `order from the future` whose refusal was dropped at its token's `exp` + 1230 s can run once its time comes, if its
    sender sends the same signed order again under a new token for the same key. Only that sender can: it takes the
    signed order, which only the sender and the device have, and a valid token for the sender's key. A node of v0.10.0
    reads the new lines, as JSON ignores unknown fields.
31. E31 The channel also runs Node check 4 before an order takes a place in the queue and drops an order that fails it
    without an answer, and lets orders under a token that is revoked, or expired once the clock's sources agree, and
    orders whose signed `issued_at` is outside the window of check 8 once they agree, fill at most half of the queue, as
    orders under a token for another device. Reason: a token is no secret (it stays with a member after `member remove`
    and after it expires, and lands in logs and commits), and the channel checked only the owner's signature on it
    before the queue: 64 envelopes under any token ever signed for this device, each with an order nobody signed, or
    with orders its former sender signed under his expired or revoked token, filled the queue while a long `exec` ran,
    and the owner's order was dropped; so did 64 orders a sender signed under a token still valid, recorded from a
    public relay and rewrapped after their window (E24). Check 4 needs no clock, so it is a drop like checks 0 and 1;
    checks 2, 3 and 8 are answered (a sender is told to get a new token), and a repeat gets its stored answer, so their
    orders are only held to half. Neither the expiry nor the window is judged before the clock's sources agree: the
    local clock may be far off then, and orders wait unchecked (E18). A sender's own copy of a long `exec`, resubmitted
    after 600 s, also counts against that half, which drops it only while 32 or more wait. Its costs: on the channel a refusal `bad order signature` is no longer sent (no sender that signs
    its orders with the key of its own token gets one), and check 4 now comes before checks 2 and 3 there, so an
    expired or revoked token with an order its sender did not sign gets no answer instead of `token expired` or
    `token revoked`; the direct port is unchanged.
