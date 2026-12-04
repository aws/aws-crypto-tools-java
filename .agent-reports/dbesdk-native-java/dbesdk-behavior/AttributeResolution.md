# AttributeResolution (beacon configuration component C)

Read at DB-ESDK `origin/main` 2c5c6d2e (fetched 2026-12-02; unchanged since 2026-11-22). MPL is
not involved: resolution computes keyless ("naked") values and reads no beacon key.

## 1. Public surface
Dafny: one operation, `ResolveAttributes(ResolveAttributesInput{TableName, Item, Version?})
-> ResolveAttributesOutput{VirtualFields: map<string,string>, CompoundBeacons: map<string,string>}`
(`DynamoDbEncryptionTransforms/Model/DynamoDbEncryptionTransforms.smithy` 68-120).

Native (D-010: the examples define it; proposal item 14):
- `DynamoDbEncryptionTransforms.resolveVirtualFields(String tableName, Map<String, AttributeValue> item) -> Map<String, String>`
- `DynamoDbEncryptionTransforms.resolveCompoundBeacons(String tableName, Map<String, AttributeValue> item) -> Map<String, String>`
  (`searchableencryption/CompoundBeaconSearchableEncryptionExample.java` 245-258,
  `searchableencryption/VirtualBeaconSearchableEncryptionExample.java` 316-331).
- No `Version` argument: Dafny accepts only 1 ("Beacon Version Number must be '1'",
  DynamoDbMiddlewareSupport.dfy 242-260), and 1 is the only version a native configuration can
  build, so the failure is unreachable (proposal item 14, recommendation "no").

## 2. Behavior (AttributeResolver.dfy `Resolve`, DynamoDbMiddlewareSupport.dfy 242-260, DDBSupport.dfy 472-533)
1. A table with no configuration, or a configuration without a beacon configuration: both maps
   are empty. Not an error.
2. Otherwise, in this order, the first failure aborts the whole call:
   a. `GetRandomPartition(tableConfig, item)` (DdbMiddlewareConfig.dfy 34-58): with one partition
      (`numPartitions <= 1`) it returns 0 without calling the selector. Native configurations have
      no partitions until component B, so this step is always 0 in C.
   b. Virtual fields: every configured virtual field, in name order (`SortedSets.ComputeSetToOrderedSequence2(..., CharLess)`;
      the DB-ESDK builds with `unicode-char:false`, so this is UTF-16 code-unit order, Java's
      `String.compareTo`), evaluated with `GetVirtField`; a field whose value is absent is left
      out of the map.
   c. Compound beacons: every configured beacon in name order; standard beacons are skipped; each
      compound beacon's `getNaked(item, virtualFields, partition)` (CompoundBeacon.dfy 446-452):
      `TryConstructors` with `DontUseKeys`, so each part contributes `prefix + plaintext`, joined
      on the split character. Absent (no constructor succeeds) is left out.
3. Because (b) runs before (c) in the one Dafny call, a virtual field that fails to evaluate fails
   the call even when the caller only wants compound beacons. Each native method runs the whole
   Dafny sequence (a, b, c) and returns its half, so both have exactly Dafny's error conditions.

## 3. Value of a location as a string (TermLoc.dfy 89-98, 155-170) — parity fix in this component
`TermToString` (used by `GetVirtField` and by compound parts through `VirtToString`,
Virtual.dfy 389-395) is:
- location absent (missing key, index out of range, selector not matching the shape): absent;
- `S` -> the string; `N` -> the number's text as stored (not normalized); `BOOL` -> `"true"` or
  `"false"`; `NULL` -> `"null"`;
- `B`, `SS`, `NS`, `BS`, `L`, `M`: a failure ("Can't convert Binary to string", "Can't convert
  String Set to string.", ... "Can't convert Map to string.").
The native `TermLoc.termToString` returned absent for every non-`S` value. That diverged from
Dafny on writes too: a compound beacon part or virtual field over a number, boolean or null was
left out, and one over a binary, set, list or map was silently absent instead of failing. Fixed
here; the failure is a `BeaconException`, the class the native beacon runtime already throws
(O-034 maps it in the next error-handling run). Dafny raises it as a DynamoDbEncryption error.

## 4. Errors
- Null `tableName` or `item`: `NullPointerException` (Dafny `@required`).
- A located value that contains the compound beacon's split character: failure (CompoundBeacon.dfy
  389); native `BeaconException`, as on the write path.
- `TermToString` failures above: `BeaconException`.
- "Internal Error : Empty beacon created." (CompoundBeacon.dfy 376-378): unreachable with
  non-empty prefixes; ported already.

## 5. Spec prose disagreements (Dafny wins)
- `specification/searchable-encryption/virtual.md` 56-57: "Evaluation MUST return no value if the
  location does not exist, or is not a plain string value." Dafny converts `N`, `BOOL`, `NULL` to
  strings and fails for `B`, sets, `L`, `M` (§3).
- The specification has no section for `ResolveAttributes`; only the Smithy `@javadoc` describes
  it ("Given an Item, show the intermediate values").

## 6. Non-goals
- Partition selection (component B): when B adds partitions, `resolve*` must call
  `GetRandomPartition` first, so a selector failure or out-of-range result fails the call; the
  naked values themselves don't depend on the partition (`DontUseKeys` ignores it).
- The multi-tenant key source (O-028): resolution reads no key, so nothing here depends on it.
- No commons conformance test exercises `ResolveAttributes` (grep over commons a9ca663f
  `dbesdk/test-server`, 0 hits); adding one is a commons change for the operator.

## 7. Source pointers (DB-ESDK 2c5c6d2e)
- `DynamoDbEncryption/dafny/DynamoDbEncryptionTransforms/src/AttributeResolver.dfy` (whole file)
- `.../DynamoDbEncryptionTransforms/src/DynamoDbMiddlewareSupport.dfy` 242-260
- `.../DynamoDbEncryptionTransforms/src/DdbMiddlewareConfig.dfy` 34-58
- `.../DynamoDbEncryptionTransforms/src/AwsCryptographyDbEncryptionSdkDynamoDbTransformsOperations.dfy` 296-303
- `.../DynamoDbEncryptionTransforms/Model/DynamoDbEncryptionTransforms.smithy` 62-120
- `.../DynamoDbEncryption/src/DDBSupport.dfy` 472-533
- `.../DynamoDbEncryption/src/CompoundBeacon.dfy` 366-452
- `.../DynamoDbEncryption/src/Virtual.dfy` 327-395
- `.../DynamoDbEncryption/src/TermLoc.dfy` 73-98, 155-170
