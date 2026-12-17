# D-167: `KeyNotFoundExample` uses the SDK `arns` module again
- Status: approved
- Decided: by the operator, 2026-12-17. The operator was shown run 2026-12-16-3's report (S1-S3 and the open Q1-Q4 and R1-R5 with a recommendation each) and replied: "as recommended."
- Recorded: 2026-12-17, by the dbesdk-native-java agent (run 2026-12-17-1), from the assignment
- Answers runs/2026-12-16-2.md decision R2.

## Decision
The assignment's wording: R2: option (b), add `examplesImplementation("software.amazon.awssdk:arns")` and restore `Arn.fromString(...).toBuilder()` in `KeyNotFoundExample` (the example may use newer Java; D-158).
