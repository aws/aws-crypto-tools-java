# O-016: DynamoDbTableEncryptionConfig reports a missing table name or schema with InvalidConfigurationException
- Status: approved
- Proposed: run 2026-11-30-2 ("Decisions waiting on the operator", item 8)
- Decided: 2026-11-30, by the operator, in the assignment for run 2026-11-30-3
- Recorded: 2026-11-30, run 2026-11-30-3

## Decision
Operator's words: "`DynamoDbTableEncryptionConfig` reports a missing table name or schema with
`InvalidConfigurationException`, not NPE. The MPL error metadata shape points stay open for the MPL
owners."

- The MPL error metadata shape points (run 2026-11-28-2 item 4) stay open; not settled here.
