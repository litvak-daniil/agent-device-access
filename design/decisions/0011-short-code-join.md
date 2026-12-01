# 0011. The device joins with a 12-character code typed in two short lines

Status: accepted by the owner, contract v3 of 2026-11-20 (CONTRACT.md, D11).

## Context

1. An owner installing a Jetson by hand types two lines, not a 600-character one (D11's reason).
2. The invite can be sealed on the board under a key a short code derives (CONTRACT.md, "Short code").

## Options

1. Only the long line: it checks the download's sha256 and reads the invite on stdin (D7, E20).
2. Two short lines, `curl -fLo d <url>` and `chmod +x d && sudo ./d join <code>`, with the long line kept as the
   alternative that checks the sha256; `check` says whether the node works.

## Decision

Option 2.

## Consequences

1. The code is a bearer secret until the device joined: whoever learns it first can make the device join his owner
   key. `add` reads the record back every 15 s and fails loud, and both sides print the owner key to compare
   (README, "Known limits" 8).
2. The short lines trust the HTTPS server of the download URL; only the long line checks the binary.
3. A record under a code may leave the board 2 hours after its last put; `add` rewrites it hourly while it waits.

## Rejected alternatives

1. Option 1 alone: too long to type on a device's own keyboard. Revisit when (proposed here) devices are set up
   over a console that takes a paste.

## Confirmation

`go test ./contract -run TestTheShortCode`; `go test ./node -run 'TestACodeGivesTheInvite|TestAWrongCodeFailsCleanly'`;
the code's vector in `shortcode/shortcode_test.go`.
