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

## Amended 2026-12-04 (D-026)
The error-handling examples are not on `dbesdk-native-java-unverified` at all: the branch's examples
are origin/main's plus PR #16's `ManipulationUtils.java`, and no examples branch is ever merged into
it. Each run compiles PR #16's `errorhandling/` folder in a scratch copy outside the repository
against the library and reports which files compile and which call blocks the rest. The example
compile check on the branch covers every example it has, except the files `dbesdk/build.gradle.kts`
excludes with a recorded reason.
