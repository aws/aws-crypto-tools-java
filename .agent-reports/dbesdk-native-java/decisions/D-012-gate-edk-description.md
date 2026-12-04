# D-012: Gate GetEncryptedDataKeyDescription in the conformance suite for now
- Status: approved
- Decided: 2026-11-28, by the operator, in the assignment for run 2026-11-28-1 (answers the
  "Gating GetEncryptedDataKeyDescription" question in run 2026-11-27-6)
- Recorded: 2026-11-28, run 2026-11-28-1

## Decision
Operator's words: "Gate GetEncryptedDataKeyDescription for now; implement it later."

- Commons gets a catalog feature for the operation; `EncryptedDataKeyDescriptionTests` is gated on
  it; the Dafny servers that implement it declare it supported; `java-native` declares it
  unsupported.
- `itemWithoutHeaderRejected` is tightened to check the expected error, not any
  `DBESDKTestServerException`.
- The native implementation comes in a later run.
