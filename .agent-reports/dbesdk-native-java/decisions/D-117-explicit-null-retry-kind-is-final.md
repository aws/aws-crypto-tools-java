# D-117: An explicit null retry kind on `NoMatchingDataKeyException.Builder` is final
- Status: approved
- Decided: by the operator, 2026-12-14, answering run 2026-12-12-1's combined decision list with "as recommended".
  Answers that report's decision 16.
- Recorded: 2026-12-14, by the dbesdk-native-java agent (run 2026-12-14-2), from the assignment

## Decision
Operator's reply: "as recommended". The recommendation in runs/2026-12-12-1.md, decision 16: (b) treat an explicit null as final.

The assignment's words for this decision: "Decision 16: an explicit null retry kind on `NoMatchingDataKeyException.Builder` is final (the exception is not retryable); build it with a test."
