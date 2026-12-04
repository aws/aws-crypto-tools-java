# D-017: A custom component reports its own failed check with the MPL VerificationFailedException
- Status: approved
- Decided: 2026-11-30 to 2026-12-03 (decision 3), by the operator
- Recorded: 2026-12-04, run 2026-12-04-2 (from that run's assignment)

## Decision
From the assignment (item 2): a custom component reports a failed check of its own with the MPL
`VerificationFailedException` (after the MPL split, D-022); the DB-ESDK reports it as its
`VerificationFailedException`. Example: `customcomponent/CustomKeyringErrorsExample.java` in PR #16.
