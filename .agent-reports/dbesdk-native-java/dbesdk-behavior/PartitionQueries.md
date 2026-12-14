# PartitionQueries (beacon component B: `partitionQueries` and `numberOfQueries`)

Dafny DB-ESDK origin/main 2c5c6d2e (fetched 2026-12-14, run 2026-12-14-2):
`DynamoDbEncryptionTransforms/src/GetNumberOfQueries.dfy` `NumberOfQueries.Get` 17-31;
`DynamoDbEncryptionTransforms/src/DynamoDbMiddlewareSupport.dfy` `GetNumberOfQueries` 28-33;
`DynamoDbEncryption/src/DDBSupport.dfy` `GetNumberOfQueries` 59-69 (with `ValidateExpressionLength`);
`DynamoDbEncryption/src/FilterExpr.dfy` `GetNumQueries` 1704-1730; Smithy
`DynamoDbEncryptionTransforms/Model/DynamoDbEncryptionTransforms.smithy` 80-99 (`GetNumberOfQueriesInput { @required
input: QueryInput }`, `GetNumberOfQueriesOutput { @required numberOfQueries: PartitionCount }`); tests
`DynamoDbEncryption/test/BeaconPartition.dfy` 320-345 (one partition: 1), 640-665 (default 3 of maximum 10: 3).
Decisions: D-027 (on the table config), D-102 (internal package, plus `numberOfQueries`), D-103 (existing
`:aws_dbe_partition` rejected), D-104 (count failures stay `UnsupportedRequestException`), D-105 (`#name` quirk kept).
The count itself is B3-PartitionQueryPath.md section 1; this spec does not repeat it.

## 1. Public surface
- `DynamoDbEncryptionTransforms.numberOfQueries(QueryRequest)` -> `int`: Dafny's `GetNumberOfQueries`.
- `DynamoDbTableEncryptionConfig.partitionQueries(QueryRequest)` -> `List<QueryRequest>`: native only (D-027); Dafny has
  no counterpart, and customers built the list from `GetNumberOfQueries` themselves (main's
  `BasicSearchableEncryptionExample.java` shows the loop).
- `internal.search.ExpressionTokenizer` and `internal.search.QueryCount` become public classes in the internal package
  (D-102, for these classes only); no other new public type.

## 2. `numberOfQueries(query)` (Dafny `NumberOfQueries.Get`)
- The query's table is not configured, or its configuration has no beacons: 1. No check of the request at all (not even
  the expression length), as Dafny returns before `GetNumberOfQueries`.
- Otherwise: the key condition's length is checked ("KeyConditionExpression exceeds maximum length of 4096
  characters."), then the count of B3 section 1 with the table's maximum. `:aws_dbe_partition` in the values is ignored
  (it is not referenced by the key condition, and the count has no partition extraction). The filter expression is not
  looked at (not even its length).
- Errors: a value the key condition uses missing from the values ("<name> not found in ExpressionAttributeValueMap") and
  the length check, both `UnsupportedRequestException` (D-104). A null request: `NullPointerException`.
- Contract: the result is in 1..maximum (`GetNumQueries` ensures `ret.value <= bv.numPartitions`).

## 3. `partitionQueries(query)` (native, D-027)
In this order:
1. The query's table name is not this configuration's table: `ValidationException` "No table configuration for table
   <name>", the class and text `itemEncryptor(String)` uses for an unconfigured table. (Dafny's `GetNumberOfQueries`
   returns 1 here; D-027 chose an error, so a typo is not silently one unpartitioned query.)
2. No beacon configuration: the query alone, unchanged.
3. The values already hold `:aws_dbe_partition`: `ValidationException` (D-103, D-053: never overwrite or silently keep a
   caller's value).
4. The beacons are converted from the configuration (the same conversion an interceptor or transforms client runs, so
   a configuration their beacon checks reject fails here with the same `InvalidConfigurationException`). The beacon key
   source is not built, so no key store or cache is touched, and a failure only that would raise (the key store's
   `getKeyStoreInfo`, the default cache's creation) is not raised here. Then the count Q, as section 2.
5. Maximum 1: the query alone, unchanged (Q is 1, and with one partition the query path rejects `:aws_dbe_partition`).
6. Maximum above 1: Q copies, copy p (0 to Q-1) the query with `:aws_dbe_partition` = `N` value `p` added to its values
   (values created when the query had none). Q is 1 when the key condition uses no partitioned beacon; the one copy
   still carries `:aws_dbe_partition` = 0, which the query path then removes (B3 section 2), and which it requires when
   an expression names an encrypted attribute.
- Each copy is the query's `toBuilder()` copy, so its other settings (index, limits, override configuration) are kept.
- Returned list: unmodifiable, in partition order.

## 4. Non-obvious detail
- With a maximum above 1, `partitionQueries` always adds `:aws_dbe_partition`; `numberOfQueries` alone does not tell a
  caller to add it for Q = 1.
- A query whose key condition names the beacon as `#name` counts 1 (D-105), so `partitionQueries` returns one copy and
  items in the beacon's other partitions are not read; kept from Dafny and listed for the DB-ESDK owners.
- `numberOfQueries` ignores the filter's length; the query path checks it later.

## 5. Non-goals
- No DynamoDB call, no sending of the copies (D-027 "Rejected").
- No multi-tenant key ID lookup: the count doesn't need a beacon key.

## 6. Spec prose
`specification/dynamodb-encryption-client/ddb-get-number-of-queries.md` (cited by the Smithy model): input is the
`QueryInput`, output the number of queries. Its "Behavior" counts only "the standard beacons used in the
KeyConditionExpression"; Dafny also counts a compound beacon (its encrypted parts' beacons, CompoundBeacon.dfy
`getNumQueries`). Dafny wins; native counts both (B3 section 1). Its loop adds `:aws_dbe_partition` for every i,
including Q = 1, as `partitionQueries` does with a maximum above 1.
