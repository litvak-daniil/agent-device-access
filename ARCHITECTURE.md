# How agent-device-access is built

For someone who will read or change the code: the modules, how they meet, and the code of every step from a command
to its effect. What goes over the wire and onto disk is in [`CONTRACT.md`](CONTRACT.md). A code reference is a link whose text is `package.Function` or `Type.Method` and whose target is the file
that declares it, as [`Node.process`](node/node.go); in the hub's TypeScript, `module.function`, as
[`handlers.orderRoute`](supabase/functions/hub/handlers.ts). `go test ./internal/archdoc` fails when such a link names
a file or a declaration that is not there.

## The modules

1. `cmd/device-access`: [`main.main`](cmd/device-access/main.go), which only calls [`cli.Main`](cli/cli.go).
2. `cli`: every command of the owner, a member and the device, and the store of the hub link and the session. Imports
   `hub`, `node`, `wire`, `internal/atomicfile`.
3. `hub`: the client of the hub: Auth, PostgREST, the function `hub` and Realtime. Imports `wire` and
   `github.com/coder/websocket`.
4. `node`: the device: `join`, the service of each OS, the loop that takes and runs orders, its state on disk, and
   `upgrade`. Imports `hub`, `wire`, `internal/atomicfile`, `internal/filelock`, and on Windows
   `golang.org/x/sys/windows`.
5. `wire`: signed blobs and the payloads (order, answer, invite), names, kinds and the hub URL's checks. Imports no
   package of this module.
6. `internal/atomicfile` (a file replaced whole and fsynced; on Windows a replace or read that an open handle
   refuses is tried again for up to 2 s), `internal/filelock` (one upgrade at a time).
7. [`supabase/migrations`](supabase/migrations): a new project applies every file, in order. The `*_hub*` files make
   the `hub_*` tables and their row level security, the RPCs `node_take`, `node_answer` and `order_ring`, the
   function's SQL helpers (`hub_order_add`, `hub_invite_add`, `hub_join`, `hub_member_add`), the Realtime publication
   of `hub_orders`, and the retention job; the `*_issuer*` files are v3's.
8. [`supabase/functions/hub`](supabase/functions/hub): the Edge Function. `index.ts` is the only Deno code;
   [handlers.ts](supabase/functions/hub/handlers.ts) the routes; [deps.ts](supabase/functions/hub/deps.ts) Auth
   and PostgREST over `fetch`; [lib.ts](supabase/functions/hub/lib.ts) the payloads, signing and configuration,
   without I/O.

How they meet: the CLI and the node never talk to each other. Each talks only to the hub, through the `hub` package,
with its own login; the function talks to Postgres and Auth with the project's secret key. Only `cli` imports `node`
(for the device's commands and the paths `update` reads), and `wire` imports nothing of this module
(`go list -f '{{.Imports}}' ./...`). The function's payloads are Go's: [`lib.goJSON`](supabase/functions/hub/lib.ts)
writes JSON as `encoding/json` does, and `testdata/vectors.json` holds an order and an invite signed with a test seed,
which `lib.test.ts` makes again byte for byte and [`wire/vectors_test.go`](wire/vectors_test.go) opens in Go.

## From a command to its code

[`cli.Main`](cli/cli.go) maps an error to exit 1 (255 for `exec`) and a usage error to exit 2; `exec` returns the
device's code as `exitCode`. [`cli.dispatch`](cli/cli.go) runs a device's command (the table `deviceCommands`) without
opening anything; every other command first opens the store and the hub link ([`cli.openEnv`](cli/session.go),
[`cli.openStore`](cli/store.go)), so that a bad configuration is the error. A command that calls the hub gets a session
from [`env.connect`](cli/session.go): the kept one, refreshed by [`env.fresh`](cli/session.go) when less than 5 minutes
are left, else a login with `DEVICE_ACCESS_EMAIL` and `DEVICE_ACCESS_PASSWORD`, kept by [`env.keep`](cli/session.go).
Calls to the function go through [`env.function`](cli/session.go) and [`Client.Function`](hub/client.go); a 401 or a
403 becomes a sentence that says what to do ([`cli.refused`](cli/session.go)).

## Log in

1. **`login <hub link>`** parses and keeps the link ([`hub.ParseLink`](hub/link.go),
   [`wire.CheckHub`](wire/payloads.go)), then logs in through the browser with PKCE and a loopback redirect, or with a
   password from stdin.
   [`cli.runLogin`](cli/login.go), [`cli.oauthSession`](cli/login.go), [`cli.callbackHandler`](cli/login.go),
   [`cli.passwordSession`](cli/login.go), [`Client.PasswordLogin`](hub/auth.go), [`hub.DecodeSession`](hub/auth.go).
2. **The second factor**: with a verified TOTP factor the session is raised to `aal2` before it is kept.
   [`cli.secondFactor`](cli/login.go), [`cli.verifyTOTP`](cli/login.go); `mfa enroll`: [`cli.runMFA`](cli/login.go).
3. **The hub checks every caller** with Auth, reads `aal` from the token, and refuses a login with a factor but an
   `aal1` session; for reads of `hub_orders` and `hub_answers` the restrictive policies do the same with SQL
   `session_meets_second_factor`. [`handlers.handle`](supabase/functions/hub/handlers.ts),
   [`handlers.dispatch`](supabase/functions/hub/handlers.ts),
   [`handlers.authenticate`](supabase/functions/hub/handlers.ts), [`lib.readConfig`](supabase/functions/hub/lib.ts).
4. `status` and `devices`: [`cli.runStatus`](cli/user.go), [`cli.runDevices`](cli/user.go),
   [`handlers.meRoute`](supabase/functions/hub/handlers.ts). `logout`: [`cli.runLogout`](cli/login.go).

## Add a device

1. **`add raspberry`** checks its flags, picks the release binaries of the OS and reads their sha256; without one it
   stops. [`cli.runAdd`](cli/owner.go), [`deviceOS.downloads`](cli/release.go), [`cli.readChecksums`](cli/release.go),
   [`cli.fetchChecksum`](cli/release.go).
2. **The invite**: the function keeps the sha256 of a one-time token and signs an invite with the owner key.
   [`handlers.deviceAddRoute`](supabase/functions/hub/handlers.ts), [`lib.makeInvite`](supabase/functions/hub/lib.ts),
   [`lib.signBlob`](supabase/functions/hub/lib.ts); SQL `hub_invite_add`.
3. **The one line**, printed only when the CLI could open the invite as `join` will: it downloads the binary, checks
   its sha256 and pipes the invite to `join -`. [`wire.OpenInvite`](wire/payloads.go), [`cli.oneLine`](cli/lines.go),
   [`cli.shellLine`](cli/lines.go), [`cli.powershellLine`](cli/lines.go).
4. **`join -` on the device** checks root and the invite, makes or keeps the node key, trades the token for the
   device's login, and only then writes `node.json` and `login.json`. [`cli.runJoin`](cli/device.go),
   [`node.Join`](node/install.go), [`node.join`](node/install.go), [`node.inviteText`](node/install.go),
   [`node.loadOrCreateKey`](node/config.go), [`node.joinHub`](node/install.go),
   [`handlers.joinRoute`](supabase/functions/hub/handlers.ts); SQL `hub_join`.
5. **The service**: the binary is copied to the install path, the service written and started, and `join` waits for
   `/health` with `hub_up`. [`node.installBinary`](node/install.go), [`node.replaceMovingAside`](node/install.go),
   [`node.startService`](node/service_linux.go), [`node.startService`](node/service_darwin.go),
   [`node.startService`](node/service_windows.go), [`node.privateDir`](node/service_windows.go),
   [`node.waitForHealth`](node/install.go). `check` and `uninstall`: [`node.Check`](node/check.go),
   [`node.Uninstall`](node/install.go). `remove`: [`cli.runRemove`](cli/owner.go),
   [`handlers.deviceRemoveRoute`](supabase/functions/hub/handlers.ts).

## The node runs

1. **Start**: load the configuration, the node key, the login and the answers; answer an order a restart cut as
   `interrupted`. [`node.Run`](node/run.go), [`node.runService`](node/service_windows.go), [`node.open`](node/node.go),
   [`node.loadConfig`](node/config.go), [`Store.loadAnswers`](node/state.go), [`Node.recoverRunning`](node/node.go).
2. **Login**: the stored session refreshed, else the password; the new session is written before it is used.
   [`Node.signInUntilDone`](node/session.go), [`Node.signIn`](node/session.go), [`Client.Refresh`](hub/auth.go).
3. **The doorbell**: one Realtime channel on the device's rows of `hub_orders`, reconnected with backoff; the join, the
   subscription and every event about a new order ring the worker. [`Node.serve`](node/loop.go),
   [`Node.listen`](node/loop.go), [`Node.listenOnce`](node/loop.go), [`Node.ringWorker`](node/loop.go),
   [`Client.Listen`](hub/realtime.go), [`Channel.Next`](hub/realtime.go), [`Channel.SetToken`](hub/realtime.go).
4. **`/health`** and the failures that go on, logged once a minute. [`Node.serveHealth`](node/run.go),
   [`Node.healthHandler`](node/run.go), [`outageLog.failed`](node/outage.go).

## Run a command

1. **`exec raspberry -- uname -a`** joins the words after `--` and asks for the order while its own Realtime channel
   opens. [`cli.runExec`](cli/user.go), [`cli.runInfo`](cli/user.go), [`env.order`](cli/order.go),
   [`orderWait.listen`](cli/order.go).
2. **The function signs**: the rule and the device, then the order, then one transaction that reads both again and
   inserts the row with its audit. [`handlers.orderRoute`](supabase/functions/hub/handlers.ts),
   [`handlers.ordererOf`](supabase/functions/hub/handlers.ts), [`lib.ruleNamesDevice`](supabase/functions/hub/lib.ts),
   [`lib.makeOrder`](supabase/functions/hub/lib.ts), [`lib.signBlob`](supabase/functions/hub/lib.ts); SQL
   `hub_order_add`.
3. **The device takes** one order, the oldest new one, with the hub's time, and takes again after each answer.
   [`Node.work`](node/loop.go), [`Node.take`](node/loop.go), [`hubClock.observe`](node/clock.go); SQL `node_take`.
4. **The checks**, in the contract's order; the first failure refuses. [`Node.process`](node/node.go),
   [`Node.checkSigned`](node/node.go), [`wire.PeekOrder`](wire/peek_order.go), [`wire.OpenOrder`](wire/payloads.go),
   [`Node.check`](node/node.go), [`hubClock.now`](node/clock.go).
5. **Run**: `running.json` first, then the kind; `exec` in its own process group (a job object on Windows), killed at
   the timeout or a SIGTERM, its output's tail kept. [`Store.saveRunning`](node/state.go),
   [`Node.execute`](node/node.go), [`node.runExec`](node/exec.go), [`node.runShell`](node/exec_unix.go),
   [`node.runShell`](node/exec_windows.go), [`node.systemInfoText`](node/info.go).
6. **Answer**: signed, written to `answers.jsonl` and the journal, then sent until the hub takes or refuses it; only
   then does `running.json` go, so a restart sends an undelivered answer again.
   [`Node.finish`](node/node.go), [`wire.Sign`](wire/blob.go), [`Node.record`](node/node.go),
   [`Node.deliver`](node/loop.go), [`Client.RPC`](hub/client.go); SQL `node_answer`.
7. **The CLI waits**: its channel, reopened with backoff on its own goroutine, rings a doorbell after the
   subscription, on every event about the order and after each reopening; the wait reads the row on the doorbell, rings
   the device at 5 s and every 30 s, refreshes its session, tries again a read or a ring that did not reach the hub, and
   reads once more at the deadline. [`orderWait.wait`](cli/order.go), [`orderWait.listen`](cli/order.go),
   [`orderWait.follow`](cli/order.go), [`orderWait.ring`](cli/order.go), [`orderWait.refresh`](cli/order.go),
   [`orderWait.read`](cli/order.go), [`orderWait.lastRead`](cli/order.go), [`Client.Select`](hub/client.go); SQL
   `order_ring`.
8. **The CLI checks the answer** against the node key `/order` named, the order id and the device.
   [`orderWait.answer`](cli/order.go), [`wire.OpenAnswer`](wire/payloads.go), [`wire.Open`](wire/blob.go).

## Members

`member add`, `remove` and `list`: [`cli.runMember`](cli/owner.go), [`cli.memberAdd`](cli/owner.go),
[`handlers.memberAddRoute`](supabase/functions/hub/handlers.ts),
[`handlers.memberRemoveRoute`](supabase/functions/hub/handlers.ts),
[`handlers.membersRoute`](supabase/functions/hub/handlers.ts); SQL `hub_member_add`. The function's database calls:
[`deps.postgrestDb`](supabase/functions/hub/deps.ts); its Auth admin calls:
[`deps.supabaseAuth`](supabase/functions/hub/deps.ts).

## Update a device

1. **`update raspberry`** reads the device's OS and arch with `info`, then one `exec` downloads the binary, checks its
   sha256 and starts `upgrade --detach`; further `exec`s read the status. [`cli.runUpdate`](cli/update.go),
   [`updater.update`](cli/update.go), [`updater.rollback`](cli/update.go), [`cli.startScript`](cli/update.go),
   [`updater.waitForOutcome`](cli/update.go).
2. **`upgrade`** on the device runs outside the node's service, copies the installed binary aside, installs the new
   one, and keeps the copy for `--rollback` once the new node is healthy, else puts it back. `--rollback` installs that
   copy the same way. [`node.Upgrade`](node/upgrade.go), [`node.Rollback`](node/upgrade.go),
   [`node.rollbackSource`](node/upgrade.go), [`node.startDetached`](node/upgrade.go),
   [`upgradeRun.upgrade`](node/upgrade.go), [`upgradeRun.rollback`](node/upgrade.go),
   [`upgradeRun.tryBinary`](node/upgrade.go), [`upgradeRun.putBack`](node/upgrade.go),
   [`upgradeRun.waitHealthy`](node/upgrade.go), [`installedNode.missing`](node/upgrade.go).

## Rules the code follows

1. **Errors name what failed and stop**, with what to run next; nothing is skipped silently.
2. **Configuration is explicit**: the hub link, a flag, or a variable ([`docs/reference.md`](docs/reference.md),
   "Environment").
3. **A Realtime event is only a doorbell**: the reader acts on the row it then reads, never on the event.
4. **Signatures are checked before use**: the device opens every order with the owner key, the CLI every answer with
   the node key ([`wire.Open`](wire/blob.go)).
5. **A change to the wire or the state on disk starts in `CONTRACT.md`.**
