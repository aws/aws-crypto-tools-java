# D-002: StructuredEncryption wraps a dependency's failure in its own exception of the same kind
- Status: approved
- Decided: 2026-11-25, by the operator (Huaye), in a conversation with sidekirb
- Recorded here: 2026-11-27, run 2026-11-27-1

## Decision
When a dependency of StructuredEncryption fails (the CMM through MPL, the AWS SDK under it, or a JCE
primitive such as `AEADBadTagException`), StructuredEncryption throws its own exception of the same
kind and keeps the dependency's exception as the cause. The DB-ESDK does the same one layer up, so a
failure in W7, W8, W9, R7, R9 or R10 reaches the caller as DB-ESDK -> StructuredEncryption -> cause,
with every detail copied to the exception the caller catches.

## Sources
- Same quotes as D-001 (failure flow map Key Points and References; sidekirb-log 2026-11-25).
- Failure flow map, section 1 Key Points, continues: "A failure in W7, W8, W9, R7, R9 or R10 therefore reaches you as DB-ESDK → StructuredEncryption → its cause (for example MPL → AWS SDK, or `AEADBadTagException`), with every detail copied to the exception you catch."

## Not settled by this decision
Which classes "the same kind" maps to is D-004 (names) and O-001 (hierarchy).
