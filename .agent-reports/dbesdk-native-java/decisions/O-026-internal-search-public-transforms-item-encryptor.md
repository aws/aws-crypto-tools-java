# O-026: `dynamodb.internal.search` stays public; `DynamoDbEncryptionTransforms.itemEncryptor(String)`; the interceptor takes its encryptors from its transforms
- Status: approved
- Proposed: run 2026-12-01-1 ("Decisions waiting on the operator", item 1)
- Decided: 2026-12-01, by the operator, in the assignment for run 2026-12-02-1
- Recorded: 2026-12-02, run 2026-12-02-1

## Decision
Operator's words: "Sounds good."

From the assignment: the beacon computation classes stay public in `dynamodb.internal.search`, as
AWS SDK v2 keeps public classes in `internal` packages (`@SdkInternalApi`); Java modules hide
`internal` packages at release. Add a public `DynamoDbEncryptionTransforms.itemEncryptor(String
tableName)` (same contract as the interceptor's: `ValidationException` for an unconfigured table,
NPE for null) and have the interceptor take its item encryptors from its transforms client,
removing the duplicated encryptor build. "This is not a bridge: it is the same public method the
operator's examples call on the interceptor."

Option (a) of run 2026-12-01-1's decision 1, with (d) (a JPMS `module-info` that does not export
`internal` packages) at release.
