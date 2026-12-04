# D-023: DynamoDbEncryptionException.failures()
- Status: approved
- Decided: 2026-11-30 to 2026-12-03, by the operator
- Recorded: 2026-12-04, run 2026-12-04-2 (from that run's assignment)

## Decision
From the assignment (item 8): `failures()` returns `List<DynamoDbEncryptionException>`: every failed
attempt behind the exception at any depth, in the order tried, each converted to its DB-ESDK kind;
empty when there are none (Rust ESDK precedent). PR #16's `NoMatchingDataKeyExample` uses it.
