# D-024: EncryptedDataKeyDescription, encryptedDataKeys(), retryKind(), isCredentialsFailure() belong to the error-handling run
- Status: approved
- Decided: 2026-11-30 to 2026-12-03 (decisions 6 and 10), by the operator
- Recorded: 2026-12-04, run 2026-12-04-2 (from that run's assignment)

## Decision
From the assignment (item 10, component 6): propose the `EncryptedDataKeyDescription` shape in the
run report first (O-023); build it if the examples fully determine it, else list it. `retryKind()`
and `AccessDeniedException.isCredentialsFailure()` (O-024) are built here too.
