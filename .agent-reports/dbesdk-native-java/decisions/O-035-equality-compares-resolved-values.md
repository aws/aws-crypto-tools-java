# O-035: `equals`/`hashCode` compare resolved values; `toBuilder()` hands back what was configured
- Status: approved
- Proposed: run 2026-12-02-2 ("Decisions waiting on the operator")
- Decided: 2026-12-02, by the operator, in the assignment for run 2026-12-03-1
- Recorded: 2026-12-03, run 2026-12-03-1 (run 2026-12-02-2's decision 1, option b)

## Decision
Operator's words: "b sounds good." And: "logicalTableName default is a new thing in the examples
which should be implemented."

- `equals` and `hashCode` compare the resolved values, the ones the accessors return.
  `toBuilder()` hands back what was configured, so a defaulted value stays a default in the copy.
- So `StandardBeacon.name("fruit")` and `.name("fruit").location("fruit")` are equal, as in the
  spec and Dafny: `specification/searchable-encryption/beacons.md` 300-301 ("If no terminal
  location is provided, the `name` MUST be used as the terminal location"); Dafny
  `ConfigToInfo.dfy` `GetLocStr` 726-734 at DB-ESDK origin/main 2c5c6d2e resolves the default at
  once and every later check uses only the resolved string.
- The same rule covers every defaulted value: `DynamoDbTableEncryptionConfig.logicalTableName`,
  `ItemEncryptionSchema`'s key actions, and any other. Each class's Javadoc says which values are
  compared resolved.
- `logicalTableName` defaulting to the DynamoDB table name comes from the operator's examples
  (D-010), not from Dafny or the spec (Dafny requires `logicalTableName`). The implementation does
  it everywhere a table configuration is read: the interceptor, the transforms, and the test
  server's builders.
- Consequence accepted: two equal objects can give unequal copies after the same change through
  `toBuilder()` (a defaulted location follows a rename, an explicit one doesn't).
