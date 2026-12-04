# BeaconObjectMatch (O-029, revised: a beacon or part object passed in configuration must equal the one listed under its name)

Read at DB-ESDK `origin/main` 2c5c6d2e (fetched 2026-12-02). MPL is not involved.

## 1. Public surface
Dafny refers to beacons and parts by name only (`DynamoDbEncryption.smithy` at 2c5c6d2e):
`Shared.other : String` (594-598), `SharedSet.other : String` (606-610), `EncryptedPart.name :
String` "The name of the Standard Beacon, whose value this Part will hold." (635-641),
`ConstructorPart.name : String` "The name of the Encrypted Part or Signed Part for which this
constructor part gets a value." (686-692).

Native takes the object instead of the name (O-017's proposal): `BeaconStyle.shared(StandardBeacon)`,
`BeaconStyle.sharedSet(StandardBeacon)`, `EncryptedPart.Builder.beacon(StandardBeacon)`,
`CompoundBeaconConstructorPart.required/optional(EncryptedPart | SignedPart)`. Before this component
each kept only the object's name, so every other setting of the passed object was ignored.

This component (native only, O-029): each passed object must equal (ModelValueMethods' value
equality) the object listed under its name:
- a shared or shared-set style's beacon, against `BeaconConfig.standardBeacons`;
- an encrypted part's beacon (shared parts in `BeaconConfig.encryptedParts` and a compound beacon's
  own `encrypted` parts), against `BeaconConfig.standardBeacons`;
- a constructor part's part, against the part the constructor's name resolves to: the beacon's own
  signed parts, then the shared signed parts its constructors name, then its own encrypted parts,
  then the shared encrypted parts (the order `BeaconConfigConverter.constructors` searches,
  CreateCompoundBeacon in ConfigToInfo.dfy).
A mismatch throws `InvalidConfigurationException` whose message names both objects.

To keep the passed objects, `BeaconStyle.sharedWith()` returns `Optional<StandardBeacon>` (it
returned the name), and `CompoundBeaconConstructorPart` gains `encryptedPart()` and `signedPart()`
(each `Optional`, exactly one present); its `name()` stays (O-039).

## 2. Behavior
1. The check runs in `BeaconConfig.Builder.build()` (O-040, the operator: "Make it more
   idiomatic"), after the builder's own required-value checks. The message is built only when a
   mismatch throws. It needs only the objects passed to
   that one builder. It throws `InvalidConfigurationException` naming the referring object (the
   standard beacon whose style shares, the part and its prefix, or the compound beacon whose
   constructor names a part), the object passed, the object listed, the fields that differ, and
   what to change ("Pass the ... listed in ...").
2. Dafny's own checks stay where they are (conversion, when an interceptor or transforms client is
   built). The new check may fire before them: deliberately different from Dafny's error order
   (O-040). Commons `origin/main` a9ca663f has no test that compares a beacon-configuration error's
   text or order: `SearchConfigurationValidationTests` asserts only that creating the client throws
   `DBESDKTestServerException` (for example `sharedBeaconToItselfRejected`, 256-273;
   `sharedBeaconChainRejected`, 295-318). The only message checks in the suite are in
   `transforms/SearchInputTransformPassthroughTests` (136-139, 169-172: "exceeds maximum length
   of 4096"), `wire/ItemIntegrityRejectionTests` and `item/ItemEncryptionRuntimeValidationTests`,
   none about beacon configuration. So no case falls back to the later check.
3. What is matched, in this order; the first mismatch throws:
   - each standard beacon's shared or shared-set style, in list order, against the first listed
     standard beacon of that name;
   - each shared encrypted part's beacon (`BeaconConfig.encryptedParts`), in list order, against
     the standard beacons;
   - each compound beacon in list order: its own encrypted parts' beacons, then each constructor's
     parts in order, against the part the name resolves to, searched in the converter's order
     (CreateCompoundBeacon, ConfigToInfo.dfy): the beacon's own signed parts, the shared signed
     parts, its own encrypted parts, the shared encrypted parts. A passed signed part that resolves
     to an encrypted part (or the reverse) is a mismatch.
4. Skipped, so Dafny's own error is kept unchanged:
   - a name with no listed object ("... which is not defined", "Constructor refers to part name N
     but there is no part by that name.", "... refers to standard beacon N which is not
     configured."; a shared style naming a compound beacon, "... is a compound beacon.");
   - a beacon shared to itself (IsValidShare 585-610: "Beacon N is shared to itself."). With
     objects, a beacon can't hold an equal copy of itself, so the match could never pass, and
     Dafny's message says what is wrong.
   - a constructor part whose name conversion rejects for being listed twice: twice in one list
     ("Duplicate part name P in ..."), in the beacon's own parts and the shared parts ("Compound
     beacon N defines signed part P which is already defined as a global part.",
     CheckSignedParts/CheckEncryptedParts, ConfigToInfo.dfy 1104-1126), or in both shared lists
     ("Duplicate part name(s) P between Global Signed Parts List and Global Encrypted Parts List.",
     PartSet.combine 762-766). Matching against one of them would point the caller at the wrong
     fix. A name in both the beacon's own signed and own encrypted parts is not rejected (Dafny
     never combines those two lists; `MakeConstructor2` takes the first of signed + encrypted), so
     it is matched against the own signed part, the one conversion uses.
5. Equality is ModelValueMethods' value equality (O-035): two objects built separately from the
   same settings match, including a beacon whose location defaults to its name against one whose
   location is set to its name; any differing setting (beacon: bit length, resolved location,
   style; part: prefix, location, an encrypted part's beacon) doesn't.

## 3. Non-obvious detail
- The match is stricter than Dafny, which has no object to compare. It removes a silent
  difference between what the caller passed and what the library used.
- A shared style's beacon compares including its own style. So in a share chain a -> b -> c, `a`
  must pass the listed `b` (whose style shares `c`); the match passes and Dafny's chain rule then
  rejects it with its own message. A share cycle (a -> b -> a) can't be built from equal objects,
  so it fails the match.
- The test server builds the model's names into objects, so it must pass the listed objects:
  shared styles reference the built target (built first, recursively; a self-reference, a cycle's
  back edge or an undefined name gets a stand-in), encrypted parts and constructor parts the listed
  part. A stand-in of an unlisted name is skipped by item 4.

## 4. Spec prose
`specification/searchable-encryption/beacons.md` refers by name: an encrypted part's "name MUST be
the name of a configured standard beacon" (148), shared's "other : a beacon name" (343), and a
constructor part's "name MUST match the name of one of the encrypted or signed parts" (quoted in
ConfigToInfo.dfy 927-929). It says nothing about objects. Divergence from Dafny recorded here (O-029)
and the earlier error order (O-040).

## 5. Non-goals
- No change to Dafny's checks or their order among themselves.
- No check that needs the table's schema; those stay at conversion.

## 6. Source pointers
DB-ESDK 2c5c6d2e: `DynamoDbEncryption/dafny/DynamoDbEncryption/Model/DynamoDbEncryption.smithy`
594-692; `DynamoDbEncryption/dafny/DynamoDbEncryption/src/ConfigToInfo.dfy` 585-610 (IsValidShare),
687-691 (share from the style), 831-864 (GetEncryptedParts), 930-1021 (AddConstructors).
Native: `internal/search/BeaconConfigConverter.java`.
