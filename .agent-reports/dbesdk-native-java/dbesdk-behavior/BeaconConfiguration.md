# BeaconConfiguration (beacon configuration component A)

Behavior of turning a table's searchable-encryption configuration into the beacon computation
the transforms run, read from DB-ESDK `origin/main` 2c5c6d2e (fetched 2026-12-01). Partitions
(`maximumNumberOfPartitions`, `defaultNumberOfPartitions`, `numberOfPartitions`,
`PartitionSelector`) are component B and the multi-tenant key source is not in this component
(see §5); this spec states what Dafny does when none of them is configured.

## 1. Public surface (Dafny)

- `DynamoDbTableEncryptionConfig.search : Option<SearchConfig>`; `SearchConfig(versions:
  BeaconVersionList (exactly 1), writeVersion: VersionNumber)`.
- `BeaconVersion(version, keyStore, keySource, standardBeacons (>= 1), compoundBeacons?,
  virtualFields?, encryptedParts?, signedParts?, maximumNumberOfPartitions?,
  defaultNumberOfPartitions?, partitionSelector?)` (`DynamoDbEncryption.smithy` 820-860).
- `StandardBeacon(name, length 1..63, loc?, style?, numberOfPartitions?)`; `BeaconStyle` union
  `partOnly | shared(other) | asSet | sharedSet(other)`.
- `EncryptedPart(name, prefix (len >= 1))`; `SignedPart(name, prefix, loc?)`;
  `ConstructorPart(name, required)`; `Constructor(parts (>= 1))`;
  `CompoundBeacon(name, split (exactly 1 char), encrypted?, signed?, constructors?)`.
- `VirtualField(name, parts (>= 1))`; `VirtualPart(loc (len >= 1), trans?)`; `VirtualTransform`
  union `upper | lower | insert(literal) | prefix(length) | suffix(length) | substring(low, high) |
  segment(split char, index) | segments(split char, low, high)`.
- `BeaconKeySource` union `single(SingleKeyStore(keyId, cacheTTL: Integer, cache?: CacheType,
  partitionId?))` | `multi(MultiKeyStore(keyFieldName, cacheTTL, cache?, partitionId?))`.
- Every list marked `@length(min: 1)` above is rejected empty by the smithy constraint before any
  of the code below runs.

## 2. Contracts (ConfigToInfo.dfy `Convert`, `ConvertVersion`, `MakeKeySource`, `ConvertVersionWithSource`)

In this order (the first failure is the one reported):
1. `writeVersion == 1`, exactly one version, `version == 1` (Convert 64-65, ConvertVersion 266).
2. At least one standard beacon (267).
3. Key source (`MakeKeySource` 117-240): the cache is the configured `CacheType`, else a default
   cache of entry capacity 1 (single) or 1000 (multi); a `Shared` cache is used as is, others are
   created through the MPL. Partition id bytes: UTF-8 of `partitionId`, else 16 random UUID
   bytes. `keyStore.GetKeyStoreInfo()` gives the logical key store name (its failure is the key
   store's error). Then `cacheTTL >= 1` ("Beacon Cache TTL must be at least 1.").
4. (Partitions: with none configured, max = 1, default = 1, every beacon's count = 1.)
5. Virtual fields, in configuration order (`AddVirtualFields` 528-570): unique names; the name
   must not be an attribute in `attributeActionsOnEncrypt` (any action), an allowed-unsigned
   attribute, under the allowed-unsigned prefix, or under `aws_dbe_`; every location of every part
   must be signed (its root attribute has an action other than `DO_NOTHING`); no two virtual
   fields over the same set of locations.
6. Standard beacons, in configuration order (`AddStandardBeacons` 630-716): unique names; name
   allowed (`BeaconNameAllowed` 463-481: not an attribute with an action other than
   `ENCRYPT_AND_SIGN`, not allowed-unsigned, not under the allowed-unsigned prefix, not under
   `aws_dbe_`); location defaults to the name; style: `sharedSet` is shared and asSet; the location
   (or, for a virtual field, one of its locations) must be `ENCRYPT_AND_SIGN`
   ("StandardBeacon X not defined on an encrypted field."); no two standard beacons on the same
   location; no single-location virtual field on that location.
7. Global signed parts (`GetSignedParts` 781-828): location defaults to the name; the location's
   root attribute must be `SIGN_ONLY` or `SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT`; unique names
   and unique prefixes within the list.
8. Global encrypted parts (`GetEncryptedParts` 831-858): the name must be a configured standard
   beacon ("... refers to standard beacon X which is not configured."), not an asSet one; unique
   names and prefixes.
9. Compound beacons, in configuration order (`CreateCompoundBeacon` 1130-1189): global signed and
   encrypted parts together have unique names and prefixes; a local part must not reuse a global
   part's name or prefix; the beacon's parts are its local signed parts plus every global signed
   part a constructor names, then its local encrypted parts plus every global encrypted part a
   constructor names (each list: unique names and prefixes); unique compound name (also distinct
   from every standard beacon); an empty constructor list is rejected; no constructors and no local
   parts is rejected; a compound beacon with no encrypted part is a *signed beacon*, written as
   `NAME`, and its name must not be any attribute in `attributeActionsOnEncrypt` at all; otherwise
   it is written as `aws_dbe_b_NAME` and its name follows `BeaconNameAllowed`; with no constructors
   the default constructor is every part, signed first, all required; each constructor has at least
   one part and at least one required part, names only parts of this beacon, and no two
   constructors have the same set of required parts. `CB.MakeCompoundBeacon` then checks that no
   part's prefix is a prefix of another's.
10. `CheckBeacons` (1263-1304), over beacon names in sorted order: every PartOnly beacon is used
    by some compound beacon; a shared beacon's `other` is a standard beacon that is not itself
    shared, not itself, and has the same length.
11. `MakeBeaconVersion` (SearchInfo.dfy 729-751): `encryptedFields` is every attribute whose
    action is `ENCRYPT_AND_SIGN`.

Then, in the transforms (`DynamoDbEncryptionTransforms/src/Index.dfy` 158-198), per table, after
the duplicate-logical-name check: `Convert`; the signed beacon names (`ListSignedBeacons`) must
not be configured (`IsConfigured` 74-79: an action, an allowed-unsigned name, or under the
allowed-unsigned prefix) ("Signed beacons cannot be configured with CryptoActions or as
unauthenticated : a, b"); each signed beacon gets `SIGN_ONLY` in the item encryptor's actions
(`AddSignedBeaconActions` 60-72); then the item encryptor is built.

## 3. Errors

Every failure above is `DynamoDbEncryptionException(message)` (Dafny `E(...)`), wrapped by the
transforms. The key store's `GetKeyStoreInfo` failure and the MPL cache creation failure are the
key store / MPL errors. Native: configuration failures are `InvalidConfigurationException` (the
operator's `errorhandling/searchableencryption/BeaconConfigurationErrorsExample.java` catches it
for beacon configuration errors, and O-016 uses it for table configuration); a value a builder
can't hold (a bit length outside 1..63, an empty prefix, a sub-second or non-positive TTL) is
rejected by that builder's `build()` with the same class. MPL failures from the key store or the
cache are converted to the DB-ESDK class of their kind (O-020, O-025).

Beacon key reads (SearchInfo.dfy `getKeysCache` 260-470): cache identifier is SHA-384 over
`0x02 0x00 0x03 0x00 partitionId 0x00 logicalKeyStoreName 0x00 utf8(keyId)`; a cache hit is used
only if `now - creationTime <= cacheTTL` (or `now <= creationTime`) and must hold beacon key
materials with HMAC keys for the same key id ("Invalid Material Type."); otherwise
`GetBeaconKey(keyId)`, "beacon key unexpectedly empty" when it has no key, derive the HMAC keys,
put `{hmacKeys, no beacon key}` with expiry `now + TTL` (saturating), and an
`EntryAlreadyExists` put failure is ignored. Every MPL failure in a read becomes its DB-ESDK kind
with no StructuredEncryption level (O-025).

## 4. Non-obvious detail

- Dafny iterates beacons in sorted-name order for `CheckBeacons` and `beaconNames`; native keeps
  configuration order. Only which of several errors is reported, and error-message listing order,
  can differ.
- A `DO_NOTHING` attribute named with `ItemEncryptionSchema.doNothing` is both an action and
  allowed-unsigned natively; Dafny reports "already an unencrypted attribute" for it either way
  (the action check comes first), so the reported condition is the same.
- The key store's logical name is read once, at configuration, as Dafny does.
- `IsConfigured` for a signed beacon uses the caller's actions, before the signed beacons are
  added.
- A signed beacon's location check (`IsSignOnly`) accepts `SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT`.
- A shared (global) part that two constructors of one compound beacon both name fails ("Duplicate
  part name X in Global Parts List."): `GetGlobalPartsFrom` adds it once per mention through
  `PartSet.add`, which rejects a repeated name (ConfigToInfo.dfy 741-748, 1024-1050). Ported as is; it looks
  like an upstream quirk (listed for the operator).
- The signed-beacon `IsConfigured` check in Index.dfy can't fail after `Convert` succeeded:
  `BeaconNameAllowed` with `isSignedBeacon` already rejects a signed beacon named like any
  configured or allowed-unsigned attribute or under the unsigned prefix. The native code doesn't
  repeat it.
- Positions in virtual transforms are unbounded Dafny `int`s; native widens a negated `int` to
  `long`, so `Integer.MIN_VALUE` gives "" as in Dafny.
- An optional list set empty is a configuration error (smithy `@length(min: 1)`); unset means none.
- Native API shapes that follow the examples (D-010): `EncryptedPart.beacon(StandardBeacon)`,
  `BeaconStyle.shared(StandardBeacon)` / `sharedSet(StandardBeacon)` and
  `CompoundBeaconConstructorPart.required/optional(part)` take objects, but only the name is
  used, matched against the configured lists, as Dafny matches names.
  `StandardBeacon.virtualField(field)` sets the beacon's name and location to the field's name.
- `SignedPart.location()` is empty when unset: Dafny reads the attribute of that name without
  parsing it as a path (`GetLoc` -> `TermLocMap`), unlike a standard beacon's default location,
  which is parsed (`GetLocStr` -> `MakeStandardBeacon`).

## 5. Non-goals of this component

- Partitions (component B): no partition setting is accepted; every beacon uses partition 0.
- The multi-tenant key source (`MultiKeyStore`): not built; its key id extraction on write and
  query is not native yet.
- `ResolveAttributes` (component C).
- `CacheType.Shared` has no native counterpart: the native MPL takes a
  `CryptographicMaterialsCache` instance, so a caller shares a cache by passing the same instance.

## 6. Spec disagreement

- `beacons.md` 440 says a signed part "contains anything but SIGN_ONLY fields" fails; Dafny
  (`IsSignOnly`, ConfigToInfo.dfy 437-445) also accepts `SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT`.
  Dafny wins.

## 7. Source pointers (DB-ESDK origin/main 2c5c6d2e)

- `DynamoDbEncryption/dafny/DynamoDbEncryption/src/ConfigToInfo.dfy` (whole file)
- `DynamoDbEncryption/dafny/DynamoDbEncryption/src/SearchInfo.dfy` 140-480, 729-766
- `DynamoDbEncryption/dafny/DynamoDbEncryptionTransforms/src/Index.dfy` 60-79, 158-200
- `DynamoDbEncryption/dafny/DynamoDbEncryption/Model/DynamoDbEncryption.smithy` 323-875
- `DynamoDbEncryption/dafny/DynamoDbEncryption/test/ConfigToInfo.dfy`
- `specification/searchable-encryption/search-config.md`, `beacons.md`
