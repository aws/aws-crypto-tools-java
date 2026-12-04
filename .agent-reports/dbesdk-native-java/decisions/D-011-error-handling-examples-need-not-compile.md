# D-011: The error-handling examples don't need to compile yet
- Status: approved
- Decided: 2026-11-28, by the operator, in the assignment for run 2026-11-28-1
- Recorded: 2026-11-28, run 2026-11-28-1

## Decision
Operator's words: "The error-handling examples don't need to compile yet. The examples outside
`errorhandling/` must."

- The example compile check covers every example outside `dbesdk/examples/.../errorhandling/`.
- Files outside `errorhandling/` may be left out of the check only for an operator decision that a
  run report names (for example an MPL type mismatch), each with a comment naming that report.
- Exception classes are in scope only as far as the non-error-handling examples need them.
