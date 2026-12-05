# D-027: `partitionQueries` is a method of `DynamoDbTableEncryptionConfig`
- Status: approved
- Decided: 2026-12-04, by the operator, in an interactive review of the beacon partition examples (PR #32)
- Recorded: 2026-12-04

## Decision
Operator's words: "Put partitionQueries on the table config".

`DynamoDbTableEncryptionConfig.partitionQueries(QueryRequest)` returns one `QueryRequest` per
partition that the query's key condition needs, each with its partition number filled in. It makes
no DynamoDB call. The count comes from the configuration alone (the partition counts of the beacons
the key condition uses, as Dafny's `GetNumberOfQueries`, `FilterExpr.dfy:1710`). A query whose
table name is not the configuration's table is rejected with a clear error, as
`itemEncryptor(String)` rejects an unconfigured table.

## Why
- The customer no longer builds a second object (`DynamoDbEncryptionTransforms`) from the same
  configuration just to plan queries, so the two cannot disagree. With different partition counts,
  missed items would be silent.
- An `ExecutionInterceptor` is an SDK hook that the client calls (sdk-core 2.31.48
  `ExecutionInterceptor.java`), so a method customers call does not belong there.
- SDK v2 precedent for a table-description type with behavior: `TableSchema` in dynamodb-enhanced
  2.30.18 (`mapToItem`, `itemToMap`, `attributeValue`, lines 196-267).

## Rejected
- `encryptionInterceptor.partitionQueries(query)`: customers would call an SDK hook.
- Keeping `DynamoDbEncryptionTransforms.partitionQueries` as the customer path: a second object
  from the same configuration.
- A library helper that sends the queries, or a client that fans out one `query()`: the library
  would make DynamoDB calls that Dafny leaves to the customer.

## Not changed
- `DynamoDbEncryptionTransforms` stays public for its other operations (O-026).
- `DynamoDbEncryptionInterceptor.itemEncryptor(String)` (PR #7 decision 6) stays; the operator was
  offered moving it to the table config for consistency and did not choose it.

## Follow-up
- Examples updated on `dbesdk-native-java-examples-beacon-fixes` (PR #32).
- The library and test server on this branch still call `DynamoDbEncryptionTransforms.partitionQueries`
  (`dbesdk/build.gradle.kts:42` comment, `test-server/dbesdk/.../TransformsClientFactory.java`); they
  move when the beacon component is next worked on.
