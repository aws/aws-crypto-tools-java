# B4-NumberOfQueriesServer (beacon component B, part 4: the test server's `GetNumberOfQueries`)

Sources: commons origin/main 2edb0c4e `dbesdk/test-server/model/dbesdk-test-server.smithy` 2208-2240
(`GetNumberOfQueriesRequest { @required clientId, @required sdkInput: QueryInput }`,
`GetNumberOfQueriesResponse { @required numberOfQueries: Integer }`, errors `GenericServerError`, `DBESDKClientError`);
commons tests `tests/search/GetNumberOfQueriesTests.java` (11 rows, each `FeatureGate.require(Set.of("beacon-partitions"))`).
Library behavior: PartitionQueries.md section 2 (Dafny `GetNumberOfQueries.dfy` `Get`, DB-ESDK origin/main 2c5c6d2e).

## 1. Behavior
- Resolve `clientId` to a transforms client, as every transforms handler does (an unknown ID is the guard's error).
- Map `sdkInput` to an SDK `QueryRequest` exactly as `QueryInputTransform` does (table name, key condition, filter,
  names and values when non-empty), then call `DynamoDbEncryptionTransforms.numberOfQueries` and return the count.
- A library failure (an over-long key condition, a value the key condition uses missing from the values) reaches the
  caller as `DBESDKClientError` with the library's message, through `OperationWrapper`.

- `BeaconConfigFactory` maps the model's `maximumNumberOfPartitions`, `defaultNumberOfPartitions` and a standard
  beacon's `numberOfPartitions` onto the public builders when set (before this component it refused them); the library's
  builders and conversion keep Dafny's checks on them. The model has no partition selector, so writes use the default.

## 2. Feature declaration (O-032)
`beacon-partitions` and `searchable-encryption` stay in `unsupportedFeatures`: O-032 declares them together, and
`searchable-encryption` gates 81 rows (CompoundAndVirtualSearchMetadataTests 22, SearchConfigurationValidationTests 22,
SearchMetadataMaterializationAndRewriteTests 24, SearchMetadataPartitioningTests 9, SearchMetadataStyleSemanticsTests 4,
counted by `git grep -c '"searchable-encryption"'` on commons main) that no run has tried against the native server.
`beacon-partitions` gates GetNumberOfQueriesTests (11) and one row of SearchMetadataPartitioningTests. So the handler is
checked by its own unit tests until those features are declared.

## 3. Non-goals
No multi-tenant key source wiring (the commons model has only `single`).
