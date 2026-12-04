# O-024: `retryKind()` and `AccessDeniedException.isCredentialsFailure()` are built with the MPL error metadata work
- Status: approved
- Proposed: run 2026-11-30-3 ("Decisions waiting on the operator", item 10)
- Decided: 2026-12-01, by the operator, in the resumed assignment for run 2026-12-01-1
- Recorded: 2026-12-01, run 2026-12-01-1

## Decision
Operator's words: "Sure".

From the assignment: `retryKind()` on the DB-ESDK exception parent and
`AccessDeniedException.isCredentialsFailure()` (both named by
`dbesdk/examples/.../errorhandling/FailureHandler.java`) are built with the MPL error metadata work
(D-013), because their data comes from the MPL. Not in run 2026-12-01-1.
