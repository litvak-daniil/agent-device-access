# node: call trees

Status: draft of 2026-11-29, code at 5922864. The second page of [`node`](../node.md). One call per line, each
`file:line` at the `def`; read against the code before this page is accepted.

## Where checks 0 to 10 sit

1. Check 0 (`bad order id`, unverified id, kind and reply key, both bounded): `wire.PeekOrder`, `wire/order_id.go:48`.
2. Check 9 (a repeat: the first answer for a byte-identical order, else `order id already used by another order`):
   inside `Handle`, `node/node.go:155`, before checks 1 to 8.
3. Checks 1 to 8, first failure wins: `Node.check`, `node/node.go:260` (time window constants `node/node.go:23-24`).
4. Check 10 (`bad args`): `Node.execute`, `node/node.go:321`; `exec` arguments in `parseExecArgs`, `node/exec.go:28`.
5. Refusals at 0 to 4 are answered and logged, not stored (`Node.answerNotStored`, `node/node.go:192`); the channel
   sends nothing for 0 and 1 (`handledOrder.send`, set in `Handle`).

## Call tree: an order over the channel

```
Link.incomingLoop — node/link.go:236      event id, signature, kind, p tag; dedup of 4096 ids
  Link.openOrder — node/link.go:286       content at most 65,536 chars, envelope, {token, order}
  Link.markInFlight — node/link.go:270    drops a copy still queued or running
Link.workLoop — node/link.go:308          waits for clock.WaitSettled, then one order at a time
  Node.Handle — node/node.go:145          holds n.mu: one order at a time, channel and direct port
    wire.PeekOrder — wire/order_id.go:48  check 0
    Node.check — node/node.go:260         checks 1-8
    Store.saveRunning — node/state.go:217 writes running.json before the command
    Node.execute — node/node.go:321       echo, sleep, info, exec; check 10
      runExec — node/exec.go:47           /bin/sh -c, own group, timeout, last 64 KiB
    Node.commit — node/node.go:214        answers.jsonl, then journal.jsonl, then removes running.json
  Link.repeatRefused — node/link.go:344   a repeat at most every 5 s, none after 1230 s
  Link.answerEvents — node/link.go:361    sealed to the reply key, pieces of 40 KiB
Link.flushLoop — node/link.go:434         retries every 5 s, drops after 10 min
  Link.publishEverywhere — node/link.go:466  one relay's OK delivers; rate-limited and banned pause
```

## Call tree: the board loop

```
Board.run — node/board.go:52              at start, then on two timers
  Client.Ping — pkarr/client.go:90        first clock samples from each gateway
  Board.fetchOwner — node/board.go:80     every OWNER_RECORD_EVERY_S (300)
    Revocations.Offer — node/revocations.go:60  signed and newer only; written before use
  Board.publishOwn — node/board.go:103    device record, every REANNOUNCE_EVERY_S (3600), 60 s after a miss
  Board.reannounceOwner — node/board.go:139  the held owner record, unchanged
```

## Call tree: join

```
Join — node/install.go:95                 root on systemd, else exit 1
  readInvite — node/install.go:196        a code's record through the gateways, or the pasted invite
    inviteUnderCode — node/install.go:223 the newest verified short-invite record, opened
  enrollAndConfigure — node/install.go:154  node key, enrollment record, binary, node.env
    checkDeviceRecordFits — node/install.go:291  the device record fits 1000 bytes with these relays
    publishEnrollment — node/install.go:272  one gateway's 2xx is enough, none fails the join
  systemctl — node/install.go:368         daemon-reload, enable, restart
  waitForHealth — node/install.go:386     up to 15 s for /health with the invited name
```

## Checks of this page

1. Not verified by a fresh context yet; the lines were read at 5922864 on 2026-11-29.
