# D-158: Java 8 for mpl, sel and dbesdk, main code, tests and examples; the test servers stay on JDK 21
- Status: approved
- Decided: by the operator, 2026-12-16, in the assignment for run 2026-12-16-2.
- Recorded: 2026-12-16, by the dbesdk-native-java agent (run 2026-12-16-2), from the assignment

## Decision
The operator's words: "The code should be Java 8 compatible so it shouldn't use Java 9 + stuff anyways".

The assignment says this confirms the plan in `planning/main-port-plan.md` (Java 8 for mpl, sel and dbesdk, main code and
tests; the two test servers stay on JDK 21) and applies to `dbesdk/examples` too, because customers copy examples:
`List.of`, `Map.of`, `Set.of`, `copyOf` and other Java 9+ calls and syntax are replaced there as well.
