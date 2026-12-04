# BeaconVirtualFieldMatch (O-042: a standard beacon keeps the `VirtualField` passed to it, and that field must equal the one listed under its name)

Read at DB-ESDK `origin/main` 2c5c6d2e (fetched 2026-12-04). MPL is not involved.

## 1. Public surface
Dafny has no reference from a standard beacon to a virtual field object. `StandardBeacon` has
`name`, `length`, `loc`, `style`, `numberOfPartitions` (`DynamoDbEncryption.smithy` 706-720);
`VirtualField` has `name` and `parts` (401-408). A beacon is over a virtual field when its location's
first segment names one: `IsEncryptedV` (`ConfigToInfo.dfy` 456-460, `loc[0].key in virtualFields`)
and `GetFields` (`Beacon.dfy` 317-320), and the value is computed from the field the
configuration lists under that name (`getHashNonSet` 279-305, `VirtToBytes(loc, item, vf)`).

Native (before this component): `StandardBeacon.Builder.virtualField(VirtualField)` sets the
beacon's name and location to the field's name and drops the object, so the field's parts were
ignored and the listed field of that name was used.

This component (native only, O-042, extending O-029):
- `StandardBeacon` keeps the `VirtualField` passed to `virtualField(...)`. It is package-private
  state (read by `BeaconReferences`); no public accessor (O-010: no example reads it).
- `toBuilder()` copies it (O-035: the copy keeps what was configured).
- A later `location(String)` call drops it: the last setter wins, and the beacon then refers to
  whatever its location names, by name, as a beacon built with `name` and `location` does (Dafny
  decides by the location's first segment). That includes a location that still names the field
  (review 2 noted it; listed for the operator). `name(String)` keeps it (the location stays the
  field's name).
- `equals`, `hashCode` and `toString` don't include it (2.4).

## 2. Behavior
1. `BeaconConfig.Builder.build()` checks, with the O-029 checks (`BeaconReferences`), that each
   kept field equals (value equality, O-035: name and parts, parts in order) the `VirtualField` of
   that name in `virtualFields`. A mismatch throws `InvalidConfigurationException`:
   "<Beacon> is given <field passed>, but virtualFields lists <field listed>; they differ in parts.
   Pass the object listed in virtualFields." The names are equal by lookup, so only `parts` can
   differ. The message is built only on a mismatch.
2. Which beacons: each listed standard beacon (referrer "Standard beacon N"), and each beacon object
   passed where a listed beacon is meant, after it matched the listed beacon: a shared or
   shared-set style's beacon, an encrypted part's beacon, and the beacon of an encrypted part passed
   to a constructor, after the part matched the listed part (referrer "Standard beacon N, passed to
   <the O-029 referrer>,"). Added after review 1, which found the constructor path unchecked. A passed beacon's own style's beacon is not checked: that is a share
   chain, which conversion rejects ("Share chains are not allowed.", `ConfigToInfo.dfy` 599-600).
3. Order: for each listed standard beacon, its field, then its style's beacon (that beacon's O-029
   match, then its field); then the shared encrypted parts; then each compound beacon as before,
   with each matched constructor encrypted part's beacon field checked right after its match.
   The first mismatch throws.
4. Equality leaves the field out. Within one `BeaconConfig` every kept field must equal the listed
   field of its name (item 1), so a beacon from `virtualField(f)` and one named after `f` resolve to
   the same beacon, and ModelValueMethods' equal pair "StandardBeacon from a virtual field vs named
   after it" stays equal. Comparing the field in `equals` would make the O-029 match reject a
   beacon passed by name for a listed beacon built from the field.
5. Skipped, so today's error is kept:
   - a field name not in `virtualFields` (O-042: "keeps today's error"): when the name is no
     encrypted attribute, conversion fails ("StandardBeacon N not defined on an encrypted field.",
     701). When the name is also an `ENCRYPT_AND_SIGN` attribute, conversion accepts it and the
     beacon hashes that attribute, so the passed field is ignored with no error (review 3; listed
     for the operator);
   - a field name listed twice in `virtualFields`: conversion fails ("Duplicate VirtualField name
     : N", 561), and matching against one of them would point at the wrong fix.

## 3. Non-obvious detail
- Stricter than Dafny, which has no object (recorded divergence, O-042).
- The check runs before Dafny's checks, which include the virtual field's own ones (signed parts,
  reserved names, same locations as another field, 528-571): O-040's order.
- The test server builds beacons by name and location (`BeaconConfigFactory`), never through
  `virtualField(...)`, so it keeps no field and nothing changes for it.

## 4. Spec prose
`specification/searchable-encryption/virtual.md` and `beacons.md` connect a beacon to a virtual
field only through the terminal location (beacons.md 95-104); nothing about objects. Agrees with
Dafny.

## 5. Non-goals
- No public `virtualField()` accessor (listed for the operator).
- No change to Dafny's checks or their order among themselves.

## 6. Source pointers
DB-ESDK 2c5c6d2e: `DynamoDbEncryption/dafny/DynamoDbEncryption/Model/DynamoDbEncryption.smithy`
401-408, 706-720; `DynamoDbEncryption/dafny/DynamoDbEncryption/src/ConfigToInfo.dfy` 456-460,
528-571, 599-600, 677-714; `DynamoDbEncryption/dafny/DynamoDbEncryption/src/Beacon.dfy` 279-320.
Native: `dynamodb/StandardBeacon.java`, `dynamodb/BeaconReferences.java`.
