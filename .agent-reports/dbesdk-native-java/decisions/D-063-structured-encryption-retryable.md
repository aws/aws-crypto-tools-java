# D-063-structured-encryption-retryable: StructuredEncryption exceptions get `retryable()`, read from the MPL exception in the cause chain
- Status: approved
- Decided: by the operator, 2026-12-09, answering run 2026-12-09-2's decision list: "Sounds good on the recommendations" (decision 2, option (b))
- Recorded: 2026-12-09, by the Kiro default agent

## Decision
D-047 expects one name in all three libraries, and StructuredEncryption has no `isRetryable()` to rename.
Add `retryable()` to `StructuredEncryptionException`, reading the MPL exception found in its cause chain
(false when there is none), so the DB-ESDK, StructuredEncryption and the MPL all offer `retryable()`. Small
and additive; the DB-ESDK keeps deriving its retry kind from the MPL exception.
