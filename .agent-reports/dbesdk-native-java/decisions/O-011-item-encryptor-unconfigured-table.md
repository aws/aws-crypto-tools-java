# O-011: An unconfigured table's itemEncryptor throws the DB-ESDK ValidationException
- Status: approved
- Proposed: run 2026-11-30-2 ("Decisions waiting on the operator", item 2)
- Decided: 2026-11-30, by the operator, in the assignment for run 2026-11-30-3
- Recorded: 2026-11-30, run 2026-11-30-3

## Decision
Operator's words: "`DynamoDbEncryptionInterceptor.itemEncryptor(String)` on an unconfigured table
throws the DB-ESDK `ValidationException`. Keep as built (3228358)."
