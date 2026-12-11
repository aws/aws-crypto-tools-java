# B1-PartitionConfiguration (beacon component B, part 1)

Dafny DB-ESDK origin/main 2c5c6d2e (fetched 2026-12-11, run 2026-12-11-2):
`DynamoDbEncryption/dafny/DynamoDbEncryption/src/ConfigToInfo.dfy` `ConvertVersionWithSource` 320-415,
`DefaultPartitionSelector` 276-315, `GetPartitionCount` 612-627, `AddStandardBeacons` 629-715 (partition count at 694);
`Util.dfy` `MAX_PARTITION_COUNT` 84, `PartitionCountNone` 110-113; `Beacon.dfy` `constrained_partition` 151-160;
`Model/DynamoDbEncryption.smithy` `PartitionCount` 329-330 (1..255), `PartitionNumber` 332-333 (0..254),
`StandardBeacon.numberOfPartitions` 718-719, `BeaconVersion` 848-855. The Dafny-era Java builders (smithy-generated
`model/StandardBeacon.java` 244-253, `model/BeaconVersion.java` 501-528) reject every count outside 1..255 before Dafny
runs, so 0 (Dafny's "unset", `PartitionCountNone`) never reaches Dafny from Java.

Public shapes: O-017 (a) and (e), the examples (`BasicSearchableEncryptionExample.java` 118, 151, 196-200; PR #16
`PartitionSelectorErrorsExample.java` 101-127), `planning/beacon-partitions-proposal.md`.

## 1. Configuration values
- `StandardBeacon.Builder.numberOfPartitions(int)`; `StandardBeacon.numberOfPartitions()` is an `OptionalInt`, empty
  when unset. `build()` rejects a value outside 1..255 (`InvalidConfigurationException`), as the Dafny-era builder does.
- `BeaconConfig.Builder.maximumNumberOfPartitions(int)`, `defaultNumberOfPartitions(int)`,
  `partitionSelector(PartitionSelector)`; accessors `int maximumNumberOfPartitions()` (1 when unset), `int
  defaultNumberOfPartitions()` (the maximum when unset), `Optional<PartitionSelector>`. The counts are resolved in the
  accessors and in `equals`/`hashCode`, as O-035 requires for every defaulted value (review 2 of this component);
  `toBuilder()` hands back what was set. The proposal's `OptionalInt` for these two is superseded by O-035.
- `PartitionSelector`: `@FunctionalInterface`, `int partitionNumber(Map<String, AttributeValue> item, int
  numberOfPartitions, String logicalTableName)`. Not called by this component (the write path is B-2).

## 2. Checks, and where they run
Dafny order inside `ConvertVersionWithSource`: maximum, then default, then virtual fields, then standard beacons (each:
duplicate name, name allowed, partition count, then the beacon's own checks).
- Maximum (`BeaconConfig.build()`, before the reference checks): unset means 1. A set value must be 1..254: Dafny's
  `0 <= max < 255` rejects 255 although its message says `<= 255`; the builder-level range 1..255 rejects 0 and 256 up.
  One check, one message naming the real bounds.
- Default (`BeaconConfig.build()`): unset means the maximum. A set value must be `< maximum` (so any set value fails when
  the maximum is unset), and 1..255 (the builder range; implied by `< maximum <= 254` except for values below 1).
- Per standard beacon (conversion, `BeaconConfigConverter`, after the duplicate-name and name checks, before the
  hasher): unset means the default; a set value must be `< maximum`. Message names the beacon, its count and the maximum.
- The resolved count goes to `StandardBeaconHasher`, which already applies `partition % count` and appends nothing for
  partition 0; every caller still passes partition 0, so no beacon value changes in this component.

## 3. Equality and printing
`numberOfPartitions` takes part in `StandardBeacon.equals`, `hashCode` and `toString` as set (its default lives in the
beacon configuration, so a beacon alone can't resolve it). `BeaconConfig` compares the two counts resolved and the
selector by identity (a lambda has no value equality, as the key store); `toString` prints the
counts and names the selector by its class.

## 4. Non-obvious
- A beacon that sets `numberOfPartitions(1)` with no maximum fails (1 is not `< 1`); the example sets a maximum of 2.
- With a maximum and no default, every beacon without its own count gets the maximum; the example comments say so.
- Dafny's messages are not kept word for word (the maximum's names a bound Dafny rejects; the beacon's has two spaces).

## 5. Non-goals
No selector call, no partition on writes or queries, no `GetNumberOfQueries` (B-2, B-3, B-4). The test server keeps
rejecting partition settings until B-4.
