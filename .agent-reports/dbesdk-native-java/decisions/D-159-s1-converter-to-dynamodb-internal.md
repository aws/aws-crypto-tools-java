# D-159: `DynamoDbStructuredConverter` moves to `dynamodb.internal`
- Status: approved
- Decided: by the operator, 2026-12-17. The operator was shown run 2026-12-16-3's report (S1-S3 and the open Q1-Q4 and R1-R5 with a recommendation each) and replied: "as recommended."
- Recorded: 2026-12-17, by the dbesdk-native-java agent (run 2026-12-17-1), from the assignment
- Answers runs/2026-12-16-3.md decision S1.

## Decision
The assignment's wording: S1: move `DynamoDbStructuredConverter` to `dynamodb.internal` (it takes and returns the internal `Terminal`; no example uses it; SDK v2 keeps converter implementations internal).
