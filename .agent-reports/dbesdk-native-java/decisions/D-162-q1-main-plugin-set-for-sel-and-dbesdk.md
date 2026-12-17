# D-162: Apply main's `crypto-tools.java-library` plugin set to `sel` and `dbesdk`
- Status: approved
- Decided: by the operator, 2026-12-17. The operator was shown run 2026-12-16-3's report (S1-S3 and the open Q1-Q4 and R1-R5 with a recommendation each) and replied: "as recommended."
- Recorded: 2026-12-17, by the dbesdk-native-java agent (run 2026-12-17-1), from the assignment
- Answers runs/2026-12-16-1.md decision Q1.

## Decision
The assignment's wording: Q1 (run 2026-12-16-1): option (b): apply main's `crypto-tools.java-library` plugin set (google-java-format via spotless, Error Prone with -Werror, pitest, japicmp, per-test coverage, whatever build-logic has) to `sel` and `dbesdk`, as its own component after S1/S2/R1/R2, a separate change to main's scaffolds (`sel/build.gradle.kts`, `dbesdk/build.gradle.kts`; main wins for the plugin's rules; the Java 8 target stays).
