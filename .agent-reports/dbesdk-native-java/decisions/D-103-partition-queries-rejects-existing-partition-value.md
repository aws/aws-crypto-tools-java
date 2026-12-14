# D-103: `partitionQueries` rejects a query that already holds `:aws_dbe_partition` with `ValidationException`
- Status: approved
- Decided: by the operator, 2026-12-14, answering run 2026-12-12-1's combined decision list with "as recommended".
  Answers that report's decision 2.
- Recorded: 2026-12-14, by the dbesdk-native-java agent (run 2026-12-14-2), from the assignment

## Decision
Operator's reply: "as recommended". The recommendation in runs/2026-12-12-1.md, decision 2: (a) reject with `ValidationException`, D-053's no silent replacement.

The assignment's words for this decision: "Decision 2: `partitionQueries` given a query that already holds `:aws_dbe_partition` is rejected with `ValidationException` (D-053)."
