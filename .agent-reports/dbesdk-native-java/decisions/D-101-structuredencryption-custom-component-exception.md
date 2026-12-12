# D-101: StructuredEncryption gets its own CustomComponentException, the counterpart of MPL `CUSTOM_COMPONENT`
- Status: approved
- Decided: by the operator. Sources: (1) 2026-12-01, the operator answered "a sounds good" to the option
  "StructuredEncryption gets its own `CustomComponentException`, but the DB-ESDK `CustomComponentException`'s
  `getCause()` is your exception directly" (recorded as D-018); (2) O-019, approved 2026-11-30: StructuredEncryption
  has "a counterpart for every MPL kind that can reach it". The operator was told on 2026-12-12, in the chat, that
  these two sources settle option (a) of blocked.md's MergeMain entry, and can reverse it.
- Recorded: 2026-12-12, by the dbesdk-native-java agent (run 2026-12-12-1), from the assignment
- Answers: run 2026-12-11-3's decision 1 (blocked.md, MergeMain, option (a))

## Decision
Operator's words, from the assignment: "The fix is option (a) of that blocked entry: add
`structuredencryption.exceptions.CustomComponentException`, mapped from the MPL kind in
`CmmMaterialResolver.sameKind` and to the DB-ESDK `CustomComponentException` in `MplFailures.fromStructuredEncryption`.
The operator already approved this: on 2026-12-01 they answered "a sounds good" to the option "StructuredEncryption gets
its own `CustomComponentException`, but the DB-ESDK `CustomComponentException`'s `getCause()` is your exception
directly", and O-019 says StructuredEncryption has "a counterpart for every MPL kind that can reach it"."

What it means:
- A new public class, `software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.CustomComponentException`.
- `CmmMaterialResolver.sameKind` maps the MPL kind `CUSTOM_COMPONENT` to it (no longer the `default` arm's
  `InternalException`).
- `MplFailures.fromStructuredEncryption` maps it to the DB-ESDK `CustomComponentException`, whose `getCause()` stays
  the customer's own exception (D-018, D-044), not StructuredEncryption's or the MPL's.
- The retry counter for MergeMain's signature restarts with this decision.
