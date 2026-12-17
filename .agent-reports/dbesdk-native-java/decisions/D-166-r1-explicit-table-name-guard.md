# D-166: An explicit table-name guard in every transform, after checking Dafny
- Status: approved
- Decided: by the operator, 2026-12-17. The operator was shown run 2026-12-16-3's report (S1-S3 and the open Q1-Q4 and R1-R5 with a recommendation each) and replied: "as recommended."
- Recorded: 2026-12-17, by the dbesdk-native-java agent (run 2026-12-17-1), from the assignment
- Answers runs/2026-12-16-2.md decision R1.

## Decision
The assignment's wording: R1 (run 2026-12-16-2): option (b), an explicit `Objects.requireNonNull(tableName)`-style guard in every transform, after checking what Dafny does with a request that has no table name (cite the Dafny file and lines; if Dafny fails it with a specific error, use the matching DB-ESDK kind and message, D-053).
