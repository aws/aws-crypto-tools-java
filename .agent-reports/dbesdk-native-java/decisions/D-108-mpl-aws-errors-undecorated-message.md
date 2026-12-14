# D-108: MPL `AwsErrors.from` copies the SDK's undecorated message
- Status: approved
- Decided: by the operator, 2026-12-14, answering run 2026-12-12-1's combined decision list with "as recommended".
  Answers that report's decision 7.
- Recorded: 2026-12-14, by the dbesdk-native-java agent (run 2026-12-14-2), from the assignment

## Decision
Operator's reply: "as recommended". The recommendation in runs/2026-12-12-1.md, decision 7: (b), use `AwsServiceException.awsErrorDetails().errorMessage()` in `AwsErrors.from`.

The assignment's words for this decision: "Decision 7: use the SDK's undecorated message (`AwsServiceException.awsErrorDetails().errorMessage()`) in the MPL's `AwsErrors.from`, so the service and request ID are not doubled by main's suffix; list under "Actions for the operator" that the MPL owners should be told, since this changes MPL code in this repository."
