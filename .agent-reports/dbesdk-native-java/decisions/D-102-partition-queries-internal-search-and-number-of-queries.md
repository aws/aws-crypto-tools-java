# D-102: `ExpressionTokenizer` and the query count move to a public class in an internal package; `partitionQueries` built on it; `DynamoDbEncryptionTransforms.numberOfQueries(QueryRequest)` added
- Status: approved
- Decided: by the operator, 2026-12-14, answering run 2026-12-12-1's combined decision list with "as recommended".
  Answers that report's decision 1.
- Recorded: 2026-12-14, by the dbesdk-native-java agent (run 2026-12-14-2), from the assignment

## Decision
Operator's reply: "as recommended". The recommendation in runs/2026-12-12-1.md, decision 1: (a) for `partitionQueries`, plus (b) for coverage and B-4.

The assignment's words for this decision: "Decision 1: (a) plus (b). Move `ExpressionTokenizer` and the query count into a public class in an internal package (for example `dynamodb.internal.search`; learned-preferences.md's rule about public classes that reach across packages is answered by this decision, for these classes only), build `DynamoDbTableEncryptionConfig.partitionQueries(QueryRequest)` (D-027) on it, and add `DynamoDbEncryptionTransforms.numberOfQueries(QueryRequest)` (Dafny's public `GetNumberOfQueries`, Smithy coverage) for the test server's B-4 handler."
