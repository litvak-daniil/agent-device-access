# 0010. Setup in two steps for a person and for an agent; secrets in the Keychain or 0600 files

Status: accepted by the owner, contract v3 of 2026-11-20 (CONTRACT.md, D10).

## Context

1. The owner sets a device up and hands passes to agents; an agent must use a pass from one sentence (README,
   Quick start).

## Options

1. Separate commands for invite, enroll, grant and key handling, as in the Python CLI (`invite`, `grant`).
2. `add` prints one line for the device and waits until it joined; `pass` prints one bundle per user; `use` keeps a
   bundle; `status` says who I am. Secrets in the macOS Keychain with values on stdin, else 0600 files under
   `$XDG_CONFIG_HOME/device-access/`.

## Decision

Option 2. `add` takes the download URL and the sha256 explicitly; releases are built reproducibly (D10).

## Consequences

1. The download URL has a default, and the default must work: today it answers 404 ([`OPEN.md`](../OPEN.md) item 7).
2. Keychain items of the Python CLI are read as they are (`cli/store_test.go`).

## Rejected alternatives

1. Option 1: more commands for the same two jobs; the earlier names (`grant`, `invite`) are gone (README,
   "Compatibility with 16b7710"). Revisit never (proposed here).
2. Secrets in a process argument: readable by every local user; values reach `security` on stdin
   (README, "Configuration" 2).

## Confirmation

`go test ./contract -run TestAddAndPassPrintWhatTheyPromise`; the Quick start run on a fresh VM, Q1 to Q5
([v3 probe](../../docs/probes/v3.md), result 4).
