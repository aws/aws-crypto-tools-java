# D-122: `PartitionSelector` and `ItemBranchKeyIdSupplier` are documented as called from several threads
- Status: approved
- Decided: by the operator, 2026-12-14, answering run 2026-12-12-1's combined decision list with "as recommended".
  Answers that report's decision 21.
- Recorded: 2026-12-14, by the dbesdk-native-java agent (run 2026-12-14-2), from the assignment

## Decision
Operator's reply: "as recommended". The recommendation in runs/2026-12-12-1.md, decision 21: (a) document that it may be called from several threads; also for `ItemBranchKeyIdSupplier`.

The assignment's words for this decision: "Decision 21: document that `PartitionSelector` and `ItemBranchKeyIdSupplier` may be called from several threads and must be thread-safe, and are called on the thread that makes the DynamoDB call."
