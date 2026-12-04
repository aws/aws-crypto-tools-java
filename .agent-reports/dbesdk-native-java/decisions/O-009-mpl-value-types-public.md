# O-009: Public DB-ESDK types may expose MPL value types
- Status: approved
- Proposed: runs 2026-11-28-1 and 2026-11-28-2 ("Decisions waiting on the operator")
- Decided: 2026-11-30, by the operator, in the assignment for run 2026-11-30-1
- Recorded: 2026-11-30, run 2026-11-30-1

## Decision
Operator's words: "public DB-ESDK types may expose MPL's value types for the same data
(`EncryptedDataKey`, `EncryptionContext`), in addition to the handle types D-006 allows.
Approved."

- Extends D-006, which allowed MPL handle types (keyring, CMM, algorithm suite) only. MPL *calls*
  stay confined to `dynamodb.internal.mpl`.
