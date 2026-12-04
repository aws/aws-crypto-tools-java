# D-021: The DB-ESDK has its own error metadata types; no MPL error type in a DB-ESDK signature
- Status: approved
- Decided: 2026-11-30 to 2026-12-03 (decision 8), by the operator
- Recorded: 2026-12-04, run 2026-12-04-2 (from that run's assignment)

## Decision
From the assignment (item 6): `Service`, `RetryKind`, `KmsKeyResource` (with `keyId()`),
`BranchKeyResource`, `KeyStoreTableResource`, `KeyringResource`, beside `EncryptedTableResource`,
in `dynamodb.exceptions`, filled in from the MPL's. The accessors (`service()`, `resource()`,
`awsErrorCode()`, `requestId()`, `isRetryable()`, `retryKind()`) stay on the DB-ESDK exception, each
layer holding its own copy (AWS SDK v2 precedent). No MPL error type in a DB-ESDK signature.
Narrows D-013 for the DB-ESDK side: the MPL keeps its own types for the MPL.
