# O-003: Public package root `software.amazon.cryptography.dbencryptionsdk.*`
- Status: approved
- Decided: 2026-11-27, by the operator (Huaye), in a conversation with the Kiro default agent while reviewing run 2026-11-27-1's "Decisions waiting on the operator".
- Recorded: 2026-11-27, run 2026-11-27-1

## Operator decision (2026-11-27)
Keep the package root `software.amazon.cryptography.dbencryptionsdk.*`, the same as the
Dafny-compiled DB-ESDK, so moving from the Dafny library needs no import changes. Accepted
consequence: the native and Dafny-compiled DB-ESDK can't share a classpath, so the test server
must keep their public class names apart while it loads both.


## Current state
The native packages were moved from `software.amazon.cryptography.dbesdk.*` to
`software.amazon.cryptography.dbencryptionsdk.*` in 51ac70e, to match the examples. That is the
Dafny-compiled DB-ESDK's package root, so the two cannot share a classpath; the test server loads
both today and avoids clashing public class names (see `../planning/mpl-bridge-P0-record.md`,
"Blocked: P1 item-encryptor façade").

## Why it is open
The only record is `../planning/step2-public-facade-implementation-plan.md`, "Locked decisions
driving this plan", item 1, and that plan says of itself: "Not yet reviewed by the user." Package
naming is an operator decision under rule 14.

## What waits on it
Any public class whose name matches a Dafny DB-ESDK class (for example the item encryptor façade).
