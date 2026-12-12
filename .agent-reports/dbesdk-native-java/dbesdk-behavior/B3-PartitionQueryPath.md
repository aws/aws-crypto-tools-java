# B3-PartitionQueryPath (beacon component B, part 3)

Dafny DB-ESDK origin/main 2c5c6d2e (fetched 2026-12-12, run 2026-12-12-1), `DynamoDbEncryption/dafny/DynamoDbEncryption/src/`:
`DDBSupport.dfy` `GetNumberOfQueries` 59-69, `PartitionName`/`GetNumber` 263-272, `TestPartitionForScan` 275-284,
`ExtractPartitionNumber` 288-301, `ExtractPartition` 304-331, `QueryInputForBeacons` 334-365, `ScanInputForBeacons`
415-440; `FilterExpr.dfy` `AttrForValue` 439-479, `FilterResults` 1552-1588, `GetValues` 1662-1685, `GetNumQueries`
1704-1730, `MakeNewName` 1811-1826, `AddContext` 1834-1870, `DoBeaconize` 1873-1935, `UsesEncryptedField` 1995-2010;
`SearchInfo.dfy` `Beacon.getNumQueries` 547-556; `CompoundBeacon.dfy` `getNumQueries` 135-145,
`GetPartitionCountsFromParts` 343-351, `GetPartitionCountsFromValue` 354-363; `Util.dfy` `lcm`, `bmin`, `lcmPartition`,
`lcmSeq` 152-202. `DynamoDbEncryptionTransforms/src/GetNumberOfQueries.dfy` 17-31 and `DynamoDbMiddlewareSupport.dfy` 28-33.
StandardLibrary `String.dfy` `SearchAndReplaceAllWhole` 199-216, `BadMatch` 96-118 (MPL at the DB-ESDK submodule pin
f4beb380). Shapes: D-027 (`partitionQueries` on `DynamoDbTableEncryptionConfig`), `planning/beacon-partitions-proposal.md`
section 4.

## 1. Number of queries (`GetNumQueries`)
- The key condition expression's length is checked first (the length rule every query already has).
- No key condition, or no attribute values: 1.
- Otherwise, for each value token of the parsed key condition, in order: a value name missing from the values fails,
  "<name> not found in ExpressionAttributeValueMap". The attribute it compares against (`AttrForValue`: `value <cmp> A`,
  `A <cmp> value`, `contains|begins_with(A, value`, `A BETWEEN value`, `A BETWEEN x AND value`, `A IN (..., value`) is
  looked up by its token text as written, not through the names map, so `#name` never matches a beacon (Dafny quirk,
  kept). A value whose attribute is a beacon contributes that beacon's count:
  - standard beacon: `min(numberOfPartitions, maximum)`;
  - compound beacon: the value (as a string; a non-`S` value is read as "") split on the beacon's split character, each
    piece matched to a part by prefix and the part order checked against the constructors; if any of that fails, 1;
    otherwise the `lcmSeq` of the encrypted parts' beacon counts, capped at the maximum.
- Counts are combined left to right: a count of 1, or equal to the running result, changes nothing; otherwise
  `lcmPartition(result, count, max)`: if result is 1, or count is max, or they are equal, `min(count, max)`; else if count
  is 1 or result is max, `min(result, max)`; else `lcm(result, count)` if it is below max, else max.

## 2. Query rewrite (`QueryInputForBeacons`, table with beacons)
Order: (1) `ExtractPartition`, (2) number of queries, (3) partition < number of queries, (4) beaconize.
- `ExtractPartition`, maximum <= 1: the values must not hold `:aws_dbe_partition`: "If no partitions are configured, do
  not specify :aws_dbe_partition". Partition 0, values unchanged.
- Maximum > 1 and the values hold `:aws_dbe_partition`: it must be an `N` ("Value of :aws_dbe_partition is not numeric
  (i.e. 'N')"), a decimal integer (Dafny's `StrToInt` failure text), `0 <= n < 2^31` ("Value of :aws_dbe_partition out of
  range."), and `< maximum` (":aws_dbe_partition specified in FilterExpression was N must be less than the number of
  partitions: M"). It is removed from the values; when it was the only value, the values become absent.
- Maximum > 1 and no `:aws_dbe_partition`: allowed only when neither expression names an `ENCRYPT_AND_SIGN` attribute
  (names resolved through the names map), else "When numberOfPartitions is greater than one, Values must contain
  :aws_dbe_partition". Partition 0. A compound beacon is not an encrypted attribute, so querying one needs no partition.
- Partition >= number of queries: "Partition number was P but should have been less than number of queries : Q".
- Beaconize (`DoBeaconize`) with the values left after extraction:
  - (Section 2's "Could not find new name", when all 676 new names hold other values, is reachable from a request, so
  native reports it as `UnsupportedRequestException`.)
- When the number of queries equals the maximum, or `maximum - partition <= queries`, or there is no filter or no
    value: one rewrite for `partition`.
  - Otherwise the filter is rewritten for partitions `partition, partition + Q, partition + 2Q, ...` below the maximum.
    The key condition, names and first values come from the first rewrite. Each later rewrite's values are merged in
    (`AddContext`): if every one of its values already exists with the same value, its filter is kept as is; otherwise
    each value whose name exists with a different value gets a new name (the name plus two letters `AA`..`ZZ`, the first
    not used or already holding that value) and its whole-word occurrences in that filter are renamed (whole word: the
    characters around the match are not letters, digits or `_`). Dafny walks the names in `SortedSets.ComputeSetToSequence` order, a `HashSet`'s order in the Java runtime, so unspecified; native walks them sorted. The order shows only when a generated name collides with another value's name. A filter already in the list is
    not added again. One filter is used as is; several become `(f0) OR (f1) OR ...`.
- The rewritten request's key condition, filter, names and values replace the request's.

## 3. Scan (`ScanInputForBeacons`, table with beacons)
- `:aws_dbe_partition` in the values fails, "A value for :aws_dbe_partition must not be specified for Scan operations.",
  whatever the maximum.
- Otherwise `DoBeaconize(..., partition 0, 1 query)`: with a maximum above 1, a filter and values, the filter is
  rewritten for every partition 0 to maximum - 1 and the rewrites are joined with `OR` (section 2's fan-out).

## 4. Results (`FilterResults`)
Re-filtering decrypted items uses partition 0 and the request's original values, `:aws_dbe_partition` included; it is
not referenced by the expressions, so it has no effect. Unchanged by this component.

## 5. Tables without beacons
Unchanged: `:aws_dbe_partition` is not looked at and reaches DynamoDB.

## 6. `GetNumberOfQueries` and `partitionQueries`
- Dafny's `GetNumberOfQueries(query)`: 1 for a table that isn't configured or has no beacons; else section 1 (no partition
  extraction, so `:aws_dbe_partition` in the values is ignored).
- Native (D-027): `DynamoDbTableEncryptionConfig.partitionQueries(QueryRequest)`. NOT BUILT in this component: the
  number of queries needs the expression parser, which is package-private in `dynamodb.transforms`, and the config is in
  `dynamodb`; reaching it needs a public class in an internal package or a package move, which learned-preferences.md
  says to ask about first (run 2026-12-12-1 decision list). When built: a query for another table fails
  (`ValidationException`); no beacons, or maximum 1: the query alone (with maximum 1 `:aws_dbe_partition` is rejected);
  otherwise Q copies (section 1), copy p holding `:aws_dbe_partition` = `N(p)`; a query that already holds
  `:aws_dbe_partition` is rejected rather than overwritten (D-053; listed for the operator).
- Error kinds (native): every Dafny error above is a request the DB-ESDK can't rewrite, `UnsupportedRequestException`,
  as the query path's other checks (`Query is using encrypted field`, expression lengths) already are.

## 7. Non-goals
Multi-tenant key IDs (`GetBeaconKeyId`) stay out (the multi-tenant key source component). The test server's
`GetNumberOfQueries` is B-4.
