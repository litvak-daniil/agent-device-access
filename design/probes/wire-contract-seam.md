# Probe: the seam between the CLI and the node, through the channel and the board

Status: draft of 2026-11-29. Kind: seam, compiled: nothing ran for this page. Modules: [`cli`](../modules/cli.md),
[`node`](../modules/node.md), [`channel`](../modules/channel.md).

## Question

Does the node, driven as a black box, run only what the contract allows, at most once, and does the CLI take only
answers the device signed, through faked and through public infrastructure?

## Contract under test

C1 of [`SYSTEM.md`](../SYSTEM.md): [CONTRACT.md](../../CONTRACT.md) v3, D1 to D11 and E1 to E28, the node checks 0
to 10, the channel, the board, install and state on disk.

## What ran

1. Kind of run: compiled from docs/probes/v3.md (2026-11-20) and README "Compatibility with 16b7710" (2026-11-28)
2. Who ran it, how much was re-checked: an agent; a third fresh-context review found 7 defects, fixed as E22 to
   E28, and reran the suite (CONTRACT.md, Status); none re-checked for this page.
3. Commands: `go vet ./... && go test -race ./...`; `uv run pytest -m flow tests/flow/test_flow.py --flow-run N`;
   `uv run pytest -m live tests/flow/test_flow.py --flow-run N`; `DEVICE_ACCESS_TEST_NODE=<binary> go test ./contract`.
4. Cases: the contract package, the process tests and the CLI tests; flow F1 to F10, 3 of 3 counted runs with
   fakes and 3 of 3 live ([v3 probe](../../docs/probes/v3.md), results 2 and 3).

## Result

1. The suite passes with `-race` on macOS; the contract package took 190 s ([v3 probe](../../docs/probes/v3.md),
   result 1).
2. Flow with fakes: 10 of 10 in each of runs 3, 4, 5; median round trip 0.03 s; an `exec` works 8.2 to 18.2 s after
   a reboot command; node RSS 12.3 MiB idle (result 2).
3. Live under 443 only: 10 of 10 in each of runs 1, 2, 3; `add` to ready 27.1 to 27.8 s (result 3).
4. The node of 16b7710 passes the same suite but for what the third review fixed in the newer node (README,
   "Compatibility with 16b7710").
5. Failure injection: kill during an order gives `interrupted` and the order never runs to its end; a failed answer
   write stops the node and the order never runs twice (`contract/process_test.go`).

## What it means for the design

1. A device installed earlier keeps working with the one binary, and the issuer changes nothing on the device.

## Not checked

1. After the short code: the suite on Linux and against the old node were last run at an earlier commit
   ([v3 probe](../../docs/probes/v3.md), Not checked 3).
2. A real lab network in a counted run; the field runs on a real device used the Python CLI of 16b7710.
