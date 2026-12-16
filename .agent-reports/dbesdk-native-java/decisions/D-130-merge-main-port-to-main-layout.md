# D-130: Merge origin/main directly and port the branch to main's layout, Java 8 and format; main wins
- Status: approved
- Decided: by the operator, 2026-12-16, in the assignment for run 2026-12-16-1.
- Recorded: 2026-12-16, by the dbesdk-native-java agent (run 2026-12-16-1), from the assignment
- Answers run 2026-12-15-1 decision N1 (option (a)).

## Decision
Operator's words: "Merge main directly and fix all the descrepencies, including MPL. If main has problems like the ones
you mentioned, update main code accordingly. Make sure everything compiles."

The assignment's reading: option (a). Main wins where main and the branch differ (rule 12), including for the MPL and for
main's scaffolds (#33's `dbesdk/`, `sel/`, `build-logic`). Where main's own code has a problem the merged tree exposes
(main's examples that don't compile, scaffolds that don't match what the library needs), fix main's code on this branch in
small, separate commits listed in the run report; they go back to main in a pull request.

## What this supersedes
- D-007 (StructuredEncryption library layout): the module is `sel/`, not `structured-encryption/`; coordinates are main's
  `software.amazon.cryptography:structured-encryption-library:0.1.0-SNAPSHOT`, not
  `software.amazon.cryptography.dbesdk:structured-encryption-native-java:0.1.0-SNAPSHOT`.
- O-003 for StructuredEncryption only: its package root becomes main's `software.amazon.cryptography.structuredencryption`
  instead of `software.amazon.cryptography.dbencryptionsdk.structuredencryption`. O-003's DB-ESDK root
  (`software.amazon.cryptography.dbencryptionsdk.*`) is the same as main's `dbesdk/build.gradle.kts` comment and stands.
- The branch's DB-ESDK coordinates (`software.amazon.cryptography.dbesdk:dbesdk-native-java:0.1.0-SNAPSHOT`): main's are
  `software.amazon.cryptography:aws-database-encryption-sdk-dynamodb:5.0.0-SNAPSHOT`.
- "Build with a JDK 21+; no toolchain is pinned" in the branch's build files: main pins a Java 8 toolchain.
- D-026 is amended: examples may be edited on this branch to make them compile; each edited file is listed for the
  operator.
- D-011 (error-handling examples need not compile): main merged them, and "Make sure everything compiles" makes them part
  of the compiled examples.
- D-096 and D-012's example exclusions: under this decision the agent may make the example edits here and drop the
  exclusions once the examples compile and pass (assignment component 4).
