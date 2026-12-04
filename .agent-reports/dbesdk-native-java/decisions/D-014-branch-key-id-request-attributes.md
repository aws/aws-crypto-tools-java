# D-014: The branch key ID request carries attributes() only, as Dafny
- Status: approved
- Proposed: run 2026-11-28-2 ("Decisions waiting on the operator", item 3)
- Decided: 2026-11-30, by the operator, in the assignment for run 2026-11-30-1
- Recorded: 2026-11-30, run 2026-11-30-1

## Decision
Operator's words: "Branch key ID request: keep `attributes()` only, matching Dafny. The examples'
sentence stays as it is: for version-2 items the map already holds `aws_dbe_table_name`,
`aws_dbe_partition_name` and `aws_dbe_sort_name` (Dafny `DynamoDbItemEncryptor/src/Util.dfy:54-56,
147-158`), so make sure `BranchKeyIdRequest`'s Javadoc says plainly that the table and key names
are in `attributes()` under those keys, for version-2 items only. No example change."

- No named accessors for the table and key names. `ExampleBranchKeyIdSupplier.java` is unchanged.
