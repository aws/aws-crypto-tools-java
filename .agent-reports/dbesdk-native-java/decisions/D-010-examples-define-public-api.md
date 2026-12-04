# D-010: The examples define the native DB-ESDK public API
- Status: approved
- Decided: 2026-11-28, by the operator, in the assignment for run 2026-11-28-1
- Recorded: 2026-11-28, run 2026-11-28-1

## Decision
Operator's words: "The examples define the public API. Update the native code to match them,
'just in case the agent got it wrong'; don't change the examples. Dafny behavior still wins on
behavior; list each conflict."

- The type names, packages, builders, accessors and call shapes used by the examples in
  `dbesdk/examples/` (outside `errorhandling/`) are the public API. Native code changes to match;
  the examples are not edited.
- This counts as the design proposal for each public type the examples use (rule 14). Anything the
  examples don't show (extra overloads, internal layout, behavior) is not decided by this.
- Where an example implies behavior that differs from Dafny at DB-ESDK `origin/main`, Dafny wins
  and the conflict is listed in the run report.

## Amended 2026-12-04 (D-026)
The examples on this branch come from origin/main (plus PR #16's `ManipulationUtils.java`); PR #16's
`errorhandling/` examples still define the error-handling API (the run 2026-12-04-2 assignment) but
are compiled only in a scratch copy, never merged here.
