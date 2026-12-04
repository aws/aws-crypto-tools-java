# D-026: Examples on the unverified branch come only from origin/main (plus PR #16's ManipulationUtils.java)
- Status: approved
- Decided: 2026-12-04, by the operator
- Recorded: 2026-12-04, run 2026-12-04-2 (from that run's assignment)

## Decision
Operator's words: "Those examples commits should not be on the unverified branch", "I don't really
care that much about the history. I care more about correctness. The examples from main is more
accurate", "Keep PR #16's version of ManipulationUtils.java on the unverified branch".

- `dbesdk/examples/**` on `dbesdk-native-java-unverified` is origin/main's, except
  `examples/ManipulationUtils.java`, which is PR #16's head version.
- No `errorhandling/` folder on this branch. Never merge `dbesdk-native-java-error-handling-examples`,
  `dbesdk-native-java-examples-wip` or any other examples branch into it; example updates come only
  by merging origin/main.
- The error-handling examples are checked by compiling them in a scratch copy outside the
  repository against the library, and each run report lists which compile.
- Supersedes the parts of D-010, D-011 and learned-preferences.md that said the branch merges the
  examples branches.
