# D-003: StructuredEncryption's table name input becomes `namespace`
- Status: approved
- Decided: 2026-11-25, by the operator (Huaye), in a conversation with sidekirb
- Recorded here: 2026-11-27, run 2026-11-27-1

## Decision
StructuredEncryption is database-agnostic (D-001), so the input Dafny calls `tableName` is named
`namespace` in the native API. The DB-ESDK passes the logical table name as the namespace.

## Sources
- Failure flow map References and sidekirb-log 2026-11-25, quoted in D-001.
- Failure flow map, W7 row: "an invalid table name (native: namespace, which the DB-ESDK sets to the logical table name)".

## Native status
Not yet applied: `StructuredEncryptionClient` still takes `String tableName` (checked at 47a855f).
The rename is follow-up work; behavior does not change.
