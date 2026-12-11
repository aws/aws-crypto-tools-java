# B2-PartitionWritePath (beacon component B, part 2)

Dafny DB-ESDK origin/main 2c5c6d2e (fetched 2026-12-11, run 2026-12-11-2),
`DynamoDbEncryption/dafny/DynamoDbEncryptionTransforms/src/`: `DdbMiddlewareConfig.dfy` `GetRandomPartition` 34-58;
callers `PutItemTransform.dfy` 62, `BatchWriteItemTransform.dfy` 58, `TransactWriteItemsTransform.dfy` 93,
`AttributeResolver.dfy` 36; `DynamoDbEncryption/src/ConfigToInfo.dfy` `DefaultPartitionSelector` 276-315.
Shapes and error kinds: O-017 (a), PR #16 `errorhandling/customcomponent/PartitionSelectorErrorsExample.java` 101-127
(selectors), 218-235 (a throwing selector: `CustomComponentException`, its cause the selector's exception, `resource()`
the table as `EncryptedTableResource`), 238-251 (out of range: `ValidationException`); D-034 (a custom component's
failure keeps a library exception's kind, an AWS SDK exception's AWS kind, else `CustomComponentException`).

## 1. Choosing the partition (`GetRandomPartition`)
- A table without a beacon configuration, or whose maximum number of partitions is 1 (the default): partition 0, and
  the selector is not called.
- Otherwise the selector (the configured one, else the default) is called with the item as the request holds it (before
  signed beacons are added or the item is encrypted), the maximum, and the table's logical name.
- Result 0: partition 0. Result `>= maximum`: fails, "Partition Selector returned N which should have been no more than
  M". Result below 0: fails, "Partition Selector returned N which should have been positive." Both are
  `ValidationException` (the example's kind; Dafny has one error type). Otherwise that partition.
- The selector throws: the failure is the selector's exception as a custom component's failure (D-034), with the table
  (`EncryptedTableResource` of the request's table name) as the resource. The write is not sent.
- Default selector: 0 when `numberOfPartitions` is 1, else one random byte modulo `numberOfPartitions` (Dafny's bias is
  kept: with a count that does not divide 256 the low partitions are slightly more likely).

## 2. Where it runs
Per item written: PutItem (after the writable and condition checks, before signed beacons), each BatchWriteItem
`PutRequest` (after its writable check), each TransactWriteItems `Put` (after its writable and condition checks), and
ResolveAttributes (before virtual fields and compound beacons). The same partition is used for the item's signed
beacons and its encrypted beacons. A Delete or Update writes no beacons and calls no selector.

## 3. Effect
Each standard beacon value is hashed with `partition % beaconCount`; a partition of 0 appends nothing, so tables with one
partition write the same values as before. Compound beacons are built from the standard beacons of their encrypted
parts, so they change with them.

## 4. Non-goals
The query path (`:aws_dbe_partition`, fan-out, `GetNumberOfQueries`, `partitionQueries`) is B-3; the test server's
partition settings are B-4.
