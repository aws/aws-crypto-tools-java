# Design proposal: beacon partitions (component B) and the multi-tenant key source

Written in run 2026-12-11-1, before any code (rule 14: every new public type gets a proposal first). Shapes come from
the operator's decisions (O-017 (a) and (e), D-027, O-028, the assignment of 2026-12-11) and the examples; behavior from
Dafny DB-ESDK origin/main 2c5c6d2e. Nothing here is built yet.

## Dafny behavior this has to keep (read this run)
- Types: `PartitionCount` 1..255, `PartitionNumber` 0..254 (`DynamoDbEncryption.smithy` 329-333).
- `BeaconVersion` gets `maximumNumberOfPartitions`, `defaultNumberOfPartitions`, `partitionSelector` (smithy 848-855);
  `StandardBeacon` gets `numberOfPartitions` (718-719).
- Conversion (`ConfigToInfo.dfy` 335-360): max defaults to 1; Dafny's check is `0 <= max < 255` with the message
  "Invalid maximumNumberOfPartitions specified, N, must be 0 < maximumNumberOfPartitions <= 255." (so 255 itself is
  rejected although the message allows it: a Dafny quirk to keep, and to raise with the DB-ESDK owners); 0 means 1.
  Default unset or 0 -> max; otherwise it must be `< max`: "Invalid defaultNumberOfPartitions specified, N, must be 0 <
  defaultNumberOfPartitions < maximumNumberOfPartitions." (also when max is unset, since max is then 1).
- Per beacon (`GetPartitionCount`, 612-627): unset -> default; else must be `< max`: "Constrained numberOfPartitions
  for  NAME is N but it must be less than the maximumNumberOfPartitions M" (two spaces, Dafny's text).
- Hashing (`Beacon.dfy` 151-173): partition X on a beacon with N partitions hashes with `X % N`; partition 0 appends
  nothing. Native `StandardBeaconHasher` already does this; every caller passes 0 today (`transforms/SearchInfo.java` 52,
  121, 136).
- Write (`DdbMiddlewareConfig.dfy` `GetRandomPartition` 34-58): with max <= 1, partition 0 and no selector call; else
  the selector gets (item, max, logical table name); a result >= max fails "Partition Selector returned N which should
  have been no more than M", a negative one "... which should have been positive.". Called for PutItem, each
  BatchWriteItem put and each TransactWriteItems put (`PutItemTransform.dfy` 62, `BatchWriteItemTransform.dfy` 58,
  `TransactWriteItemsTransform.dfy` 93). Default selector: 0 for one partition, else a random byte mod N (284-315).
- Query (`DDBSupport.dfy` 276-360): `:aws_dbe_partition` (an `S` or `N` value naming the partition) is taken out of
  the values; it must be below `GetNumberOfQueries`, "Partition number was X but should have been less than number of
  queries : Q"; no partition given is allowed only when no encrypted field is searched; Scan rejects
  `:aws_dbe_partition` (`TestPartitionForScan`). When fewer queries than partitions are needed, the filter is
  beaconized for every partition that query covers and the results are OR-combined (`FilterExpr.dfy` 1872-1930).
- `GetNumberOfQueries` (`DDBSupport.dfy` 59-69, `FilterExpr.dfy` 1708-1730): the LCM of the partition counts of the
  beacons in the key condition, capped at max; 1 with no partitioned beacon.

## New public API
1. **`PartitionSelector`** (`software.amazon.cryptography.dbencryptionsdk.dynamodb`), as O-017 (a) fixed it:
   ```java
   @FunctionalInterface
   public interface PartitionSelector {
     /** The partition, 0 to numberOfPartitions - 1, to write {@code item} to. */
     int partitionNumber(Map<String, AttributeValue> item, int numberOfPartitions, String logicalTableName);
   }
   ```
   Set with `BeaconConfig.Builder.partitionSelector(PartitionSelector)`; default random as Dafny. A selector that
   throws -> `CustomComponentException` with its exception as the cause and `CustomComponentResource` naming its class
   (D-034, D-067); a result out of range -> `ValidationException` with Dafny's text (O-017 (a)). SDK precedent for a
   functional callback interface: `software.amazon.awssdk.core.retry.conditions.RetryCondition` (sdk-core 2.31.48), not
   re-read this run (verify before building). Checklist: 1 yes (one method), 2 yes, 3 `int` kept (O-017 fixed it; a
   `PartitionNumber` type would cost every caller a wrap), 5 yes, 9 yes.
2. **`StandardBeacon.Builder.numberOfPartitions(int)`** and `StandardBeacon.numberOfPartitions()` as
   `OptionalInt` (empty when it defaults). In `equals`/`hashCode`/`toString`. `build()` rejects values outside 1..255
   (`InvalidConfigurationException`); the `< max` check needs the config, so it stays at conversion, as Dafny.
3. **`BeaconConfig.Builder.maximumNumberOfPartitions(int)`**, **`defaultNumberOfPartitions(int)`**,
   **`partitionSelector(PartitionSelector)`**, with `OptionalInt`/`Optional` accessors. `build()` keeps Dafny's checks
   and messages (above), so the failing inputs are the same; a value of 0 is rejected as outside 1..255 by the builder
   (Dafny treats 0 as unset, but `PartitionCount` is 1..255 in the model, so no Dafny caller can pass it).
4. **`DynamoDbTableEncryptionConfig.partitionQueries(QueryRequest)`** -> `List<QueryRequest>`, one per partition from 0
   to `GetNumberOfQueries - 1`, each with `:aws_dbe_partition` added as an `N` value (D-027). No DynamoDB call. A query
   whose table is not this configuration's table: `ValidationException`, the kind
   `DynamoDbEncryptionInterceptor.itemEncryptor(String)` throws for an unconfigured table (its Javadoc, line 88), as
   D-027 asks. A table with no beacon configuration returns the query alone.
5. **`BeaconKeySource.multipleBeaconKeys(String keyFieldName)`** (O-028): returns a builder with `cacheTtl(Duration)`,
   `cache(...)` and `partitionId(String)` like `singleBeaconKey` (O-017 (b), O-033). Separate component after B.

## Conflict that blocks taking `BasicSearchableEncryptionExample.java` off the exclusion list
The example on origin/main (lines 334-343) calls `DynamoDbEncryptionTransforms.builder().tableConfigs(config).build()
.partitionQueries(queryRequest)`. D-027 put `partitionQueries` on `DynamoDbTableEncryptionConfig` and rejected keeping
it on `DynamoDbEncryptionTransforms`. So the example compiles only after the operator's edit on main (PR #32 had the
review that produced D-027), or if both methods exist. Listed as a decision in run 2026-12-11-1's report.

## Test server
`GetNumberOfQueries` maps to the same calculation. `beacon-partitions` can be declared only together with
`searchable-encryption` (O-032), which stays unsupported until components B2-B4 are done; until then the component is
checked against `ddb-transforms` and the library's own tests.

## Order of work (each its own session)
B-1 configuration (the three builders, the selector type, conversion checks) -> B-2 write path (selector per put) ->
B-3 query path (`:aws_dbe_partition`, the OR fan-out, Scan rejection, `GetNumberOfQueries`, `partitionQueries`) ->
B-4 test-server `GetNumberOfQueries` -> multi-tenant key source.
