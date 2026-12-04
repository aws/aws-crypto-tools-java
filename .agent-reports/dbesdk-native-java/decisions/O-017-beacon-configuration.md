# O-017: Beacon configuration open points (a)-(e)
- Status: approved; (b)'s `cache(CacheType)` superseded by O-033 (2026-12-01)
- Proposed: run 2026-11-30-2 ("Decisions waiting on the operator", item 4)
- Decided: 2026-11-30, by the operator, in the assignment for run 2026-11-30-3
- Recorded: 2026-11-30, run 2026-11-30-3

## Decision
Operator's words: "Decision 4 (beacon configuration), settled from the examples and Dafny:
- (a) `PartitionSelector` is a `@FunctionalInterface` with `int partitionNumber(Map<String,
  AttributeValue> item, int numberOfPartitions, String logicalTableName)`, set with
  `BeaconConfig.Builder.partitionSelector(...)` (`errorhandling/customcomponent/PartitionSelectorErrorsExample.java`
  101-127). A selector that throws gives `CustomComponentException` with the customer's exception
  as the cause (that example, 222-235); a result outside `0..numberOfPartitions-1` gives the
  DB-ESDK `ValidationException` (248). CustomComponentException is in this run's scope only if
  partitions (component B) is reached.
- (b) `BeaconKeySource` single and multi builders get optional `cache(CacheType)` and
  `partitionId(String)`, named as on the hierarchical keyring
  (`keyring/SharedCacheAcrossHierarchicalKeyringsExample.java` 142-143); Dafny
  `SingleKeyStore`/`MultiKeyStore` (smithy 763-796).
- (c) `CompoundBeaconConstructorPart` has `required(...)` and `optional(...)`, each as overloads for
  `EncryptedPart` and `SignedPart` (no common supertype). `optional` covers Dafny's
  `ConstructorPart.required = false` (`specification/searchable-encryption/beacons.md` 185-210).
- (d) an `EncryptedPart`'s beacon must also be listed in `BeaconConfig.standardBeacons`, as Dafny
  requires (`ConfigToInfo.dfy` 844-846) and the examples do
  (`CompoundBeaconSearchableEncryptionExample.java` 185-186); say so in the build error.
- (e) `BeaconConfig.signedParts(...)` (used by
  `searchableencryption/complexexample/ComplexExampleClientSetup.java` 487 and
  `errorhandling/searchableencryption/CompoundBeaconErrorsExample.java` 161) and
  `defaultNumberOfPartitions(int)` (named in `BasicSearchableEncryptionExample.java` 197-200).
  Correct the proposal, which said the general examples don't show these."
