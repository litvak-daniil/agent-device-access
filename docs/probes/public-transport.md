---
data: none
---
# Probe: the device's link over public infrastructure, one outbound port 443

Status: run on 2026-11-20, runs 1–3, all passed. Kind: contract. Why: the owner wants the small relay of ours
replaced by public infrastructure, and a lab network may allow only HTTPS.

## Question

Can the device's link run entirely over public, already deployed infrastructure, with no server of ours, through
one outbound TCP port 443 with UDP blocked: the board (the device's address record, the owner's revocation list)
in the Mainline DHT through public Pkarr HTTPS gateways, and the channel (orders and answers up to about 64 KiB)
through public Nostr relays over wss?

## Contract under test

The probe program's README (the probe's code has since moved into `pkarr/`, `nostr/` and `envelope/`): Pkarr relay API (`PUT`/`GET
<gateway>/<z-base-32 key>`, body `sig || seq || DNS packet`, Ed25519 over `3:seqi<seq>e1:v<len>:<v>`, seq = time
in microseconds); NIP-01 events (id = sha256 of the serialized array, BIP340 Schnorr signature), ephemeral kinds
25801 (order) and 25802 (answer) addressed with a `p` tag; our envelope v1 (X25519 to the recipient's static key,
HKDF-SHA256, ChaCha20-Poly1305, 61 bytes of overhead, then base64). Criteria C1–C6 were written into the README
before the first counted run.

## What ran

1. Code: `probes/public-transport/`, one Go program in two roles (device in the VM, conductor on the Mac) plus
   `run.py` (Python, `uv run`) for the VM, the firewall and the transcripts. Dependencies: `github.com/coder/websocket`
   v1.8.15, `github.com/btcsuite/btcd/btcec/v2` v2.5.1 (pulls `decred/dcrd/dcrec/secp256k1/v4`), `golang.org/x/crypto`
   v0.59.0. Unit tests (`go test`, run at the start of each run): the BEP44 test vector, BIP340 vectors 0 and 1
   reproduced exactly, a packet signed by Pkarr's Rust implementation (the README key, fetched from relay.pkarr.org)
   opened and checked by our code, envelope refusals (other key, any changed byte). Each run also re-read that
   Rust-signed packet live and verified it.
2. Device: Lima VM `device-access-test` (Ubuntu 26.04, aarch64, vz, no host mounts), the linux/arm64 binary copied
   with `limactl copy`. For the whole run an nftables table `inet public_transport_probe` (output hook, policy drop)
   allowed only loopback, TCP 443, and UDP/TCP 53 to the resolver systemd-resolved forwards to (192.168.5.2); all
   other UDP and all other output dropped, with counters. Rules printed at install, listed with counters at the end,
   then removed; a transient systemd timer would have removed them after 20 minutes. VM stopped after each run.
3. Public services written to and read from: Pkarr gateways pkarr.pubky.app, pkarr.pubky.org, relay.pkarr.org,
   dns.iroh.link/pkarr; Nostr relays relay.damus.io, nos.lol, relay.primal.net. No others were needed. Random keys
   per run, test text only.
4. Command, from the repository root: `uv run probes/public-transport/run.py --runs 3 --out
   docs/probes/evidence-2026-11-20`. Transcripts: `evidence-2026-11-20/public-transport-run{1,2,3}.txt`, kept in the
   private repository and not published, since they carry the Mac's user name and temporary paths (Python steps in local time, event lines in UTC) and `.json` (criteria, measurements, every HTTP request and relay
   message). No private key in them: each process searched its own lines for every encoding of its keys (false in
   all runs).
5. Before the counted runs one uncounted smoke run put both roles on the Mac (no VM, no firewall) to debug the
   code; its outcome matched the counted runs. After them a diagnostic (not a run) logged what the firewall dropped
   (`public-transport-udp-sources.txt`, kept with the transcripts).
6. Who: Claude (one subagent), 2026-11-20, 13:46–13:57 local time for runs 1–3.

## Result

1. All three runs passed C1–C6, rc 0. Teardown each time: table gone, failsafe timer inactive, binary removed, VM
   Stopped.
2. C1 device board write, 4 of 4 gateways answered 204 in every run, record 990 bytes of DNS packet (payload 1062
   bytes). PUT time over the C1 and C3 writes that took 204: pkarr.pubky.app 3.0–4.7 s and pkarr.pubky.org
   2.7–5.0 s, with `Pkarr-Dht-Stored-Nodes` 19–27; relay.pkarr.org 3.2–24.0 s, no stored-nodes header;
   dns.iroh.link 0.1–0.3 s, no stored-nodes header.
3. C2 cross-operator read, passed in every run with the same pairs: the records written via pubky.app, pubky.org
   and relay.pkarr.org were read through each of the other two at the first try, 0.2–0.7 s after the writes, with
   a valid signature and equal seq (pubky↔relay.pkarr.org counts as cross-operator). dns.iroh.link is an island:
   its own record was readable only from itself (0.6 s), and it never served the records written elsewhere; all 6
   pairs with it stayed 404 for 120 s (6 reads each) in every run. Not-found reads cost about 2.2–2.7 s at pubky,
   1.6–19.8 s at relay.pkarr.org, 0.1–0.3 s at dns.iroh.link.
4. C3 owner board, passed in every run, the same in all three: the newer list (rev_seq 2) took 204 everywhere and
   the device read it verified through all four gateways. The older-timestamp write: pkarr.pubky.app and
   pkarr.pubky.org answered `409` "packet is not the most recent"; relay.pkarr.org `409` "Found a more recent
   SignedPacket in the client's cache"; dns.iroh.link answered `204` and still served the newer list. No gateway
   served the older list.
5. C4 channel, 5 of 5 round trips in every run. RTT (Mac publish to the first valid answer) run 1: 242, 295, 339,
   283, 395 ms (median 295); run 2: 209, 311, 234, 325, 243 (median 243); run 3: 287, 204, 298, 198, 383 (median 287).
   nos.lol and relay.primal.net took and delivered every order and every small answer in every run (`["OK",<id>,true,""]`).
   relay.damus.io: run 1 HTTP 503 from its CDN (Cloudflare) on the websocket upgrade for both sides, twice each;
   run 2 both sides connected, three orders and two answers were taken, then `rate-limited: you are noting too
   much` and, three seconds later, `banned: too many rate-limit violations, try again later` for every further
   event (about 5 events within 7 s from one public IP; the device and the Mac share it, see "Not checked"); run 3
   the device connected and every event got the same `banned` line, the Mac got 503. No NOTICE, CLOSED or AUTH
   message from any relay in any run.
6. C5 size, passed in every run through relay.primal.net only: the 61440-byte plaintext became an 82004-character
   content, an 82495-byte event, an 82505-byte frame; primal took it and delivered it in 651, 703, 778 ms. nos.lol
   refused it in every run: `["OK",<id>,false,"invalid: event too large: 82495"]` (its NIP-11 says
   `max_message_length` 131072, so the event limit is a separate, lower one). relay.damus.io was banned or
   unreachable in the counted runs; in the smoke run it took the same 82 KB event (`true`), delivery not observed.
7. C6 one port, passed in every run. Under the firewall: UDP DNS to 1.1.1.1:53 `write: operation not permitted`
   (dropped locally), TCP 1.1.1.1:80 `i/o timeout` after 3 s, TCP 1.1.1.1:443 connected, resolver lookup 4 addresses.
   Without it (control): the same UDP query got a 61-byte answer and TCP 80 connected. Counters at the end: TCP 443
   207–223 packets, DNS to the resolver 24–40, loopback 52–88, TCP sport 22 zero (limactl reaches sshd over vsock),
   all other UDP 43–51 packets dropped, other output 16–40 dropped. The diagnostic shows what those drops were:
   chrony's NTP with NTS (UDP 123 to the Ubuntu pool, 216–692-byte packets), NTS key exchange (TCP 4460), one mDNS
   query, ICMPv6 multicast listener reports; nothing from the probe besides the one test query.
8. Measured on the side: device role max RSS 14.2–14.4 MiB (14572–14740 KiB) in the VM; VM clock minus Mac clock
   −0.001 to +0.43 s. pkarr.pubky.app and pkarr.pubky.org resolve to the same address, 34.65.156.171 (Google
   Cloud); relay.pkarr.org 167.86.102.121 (Contabo); dns.iroh.link 49.13.207.244 (Hetzner). GETs at pubky and
   relay.pkarr.org carry `Cache-Control: public, max-age=300`. Rate-limit headers: relay.pkarr.org limit 10
   (lowest remaining seen 6), pkarr.pubky.org 50 (48), pkarr.pubky.app 1000 (999); no 429 in any run.
9. Binary size, linux/arm64, `CGO_ENABLED=0 -trimpath -ldflags "-s -w"`: the probe 7,602,336 bytes. Added over a
   node-like baseline of 6,553,760 bytes (net/http client and server, ed25519, JSON; `probes/public-transport/sizes`):
   websocket +262,144 (256 KiB); BIP340 via btcec +851,968 (832 KiB); envelope +0 (under the 64 KiB segment
   alignment: crypto/ecdh and crypto/hkdf are already in through TLS, x/crypto chacha20poly1305 is a few KiB); all
   three together +1,179,648 (1.125 MiB).

## What it means for the design

1. The link works with no server of ours through 443 only: a firewalled device wrote its own signed record, read
   the owner's, and took orders and gave answers through public relays at about 0.3 s per round trip. The trust
   model is unchanged: every record and event was verified by the receiver; the gateways and relays only carried
   bytes (they also check signatures and seq themselves, but we do not rely on that).
2. Gateways: count hosts, not names. pubky.app and pubky.org are one host; relay.pkarr.org is a second host on the
   same DHT; dns.iroh.link does not read from or write to the DHT as seen from these gateways, so it gives no
   cross-check and is dropped as a board gateway (revisit if n0 documents DHT publishing). That leaves two
   independent hosts, likely run by one team (inference: the Pkarr repository is under github.com/pubky). The
   device and the owner write through both and read through both, keeping the highest verified seq; where UDP is
   open the same records can be read from the DHT directly.
3. A 2xx is not "stored as latest": dns.iroh.link answered 204 to an older write. The client keeps the highest seq
   it has verified per key and refuses a lower one; a 409 from a gateway is the normal answer to a stale write, not
   an error.
4. Board writes are slow (3–24 s per PUT) and should run in the background, not on the order path. Reads of a known
   record are fast (0.1–0.7 s); a missing record costs seconds.
5. Channel: the device subscribes on several relays and deduplicates by event id; one relay was always enough here,
   but each relay failed in its own way (damus: CDN 503 and an IP ban after about 5 events in 7 s; nos.lol: events
   over some size between 763 and 82495 bytes refused). So: at least three relays, more configured than needed,
   per-relay backoff on `rate-limited` and `banned`, and no answer event above what the weakest relay takes.
6. Answer size: one 60 KiB answer fits in one event only on relays that take 82 KB events (primal here). A node that
   must reach nos.lol-class relays chunks answers; if the limit there is 65536 bytes per event (strfry's default:
   a guess, not checked), a chunk is at most about 47 KiB of plaintext after base64 and envelope.
7. Clock: under 443-only the VM's NTP and NTS were dropped. The token and order windows, relay checks on event age,
   and Pkarr seq (the device's clock in microseconds) all need a clock; a lab device behind such a firewall needs a
   time source over 443 (for example the HTTPS `Date` header of the gateways and relays it already talks to). Not
   built here.
8. Size and memory: the three dependencies add about 1.1 MiB to a node-like binary, mostly btcec; for the node
   (7,012,512 bytes in the first-flow runs) that means about 8.2 MB (inference: the node was not rebuilt with them).
   The device role ran in about 14 MiB RSS.
9. Exposure: the board record is public: anyone with the device's board key learns its Nostr key and relays and can
   send it events; the device verifies and drops them, at its own CPU cost. Relays see both Nostr keys, times and
   sizes.

## Not checked

1. A real restricted network (proxy, DPI, blocked WebSocket upgrades or domains) and a real Jetson; the VM's
   traffic left through the Mac's NAT.
2. Separate public IPs for device and Mac: here both shared one, so per-IP limits (damus) counted both sides, and the
   smoke run and three runs came from the same IP within 25 minutes. Whether damus limits per IP or per key, and how
   long its ban lasts (at least 3 minutes), is unknown.
3. Record lifetime and re-announce: BEP44 records may expire after 2 hours; hourly re-PUT, and the device re-PUTting
   the owner's signed list unchanged, were not run.
4. How fast an update reaches a reader through a gateway that did not take the write (its cache says max-age 300).
5. Long-lived relay connections (idle timeouts, reconnects over hours), NIP-42 AUTH (never asked), relays beyond the
   three named.
6. Chunked answers and nos.lol's exact size limit; IPv6; many devices or spam to a device's transport key.
7. The trust layer (signed token, signed order, signed answer) inside the envelope: the probe carried test plaintext
   only. The envelope gives no sender authenticity and no length hiding by design.
8. A clock source over 443.
