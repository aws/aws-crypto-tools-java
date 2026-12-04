# BeaconMatchMessages (O-043: the object check leaves two more cases to Dafny's error; test gaps from BeaconObjectMatch's reviews)

Read at DB-ESDK `origin/main` 2c5c6d2e (fetched 2026-12-04). MPL is not involved. Amends
BeaconObjectMatch.md §2.3-2.4 (O-029, O-040) and builds on BeaconVirtualFieldMatch.md (O-042).

## 1. Public surface
No change. `BeaconConfig.Builder.build()` throws `InvalidConfigurationException` in fewer cases.

## 2. Behavior
1. **A standard beacon name listed twice.** Conversion rejects it: AddStandardBeacons,
   "Duplicate StandardBeacon name : N" (`ConfigToInfo.dfy` 678). Before this component the object
   check matched a beacon passed under that name (a shared style's beacon, an encrypted part's
   beacon) against the first listed one and said "Pass the object listed in standardBeacons", which
   can't be followed. Now such a passed beacon is not matched, and its own virtual field is not
   checked either (it is checked only after a match). A listed beacon's own virtual field is still
   checked (BeaconVirtualFieldMatch §2.1): the field listed under its name is unique, so that
   message's fix is right, and Dafny converts virtual fields before standard beacons (362-363).
2. **A constructor part that resolves to one of the compound beacon's own encrypted parts whose
   beacon is not listed in `standardBeacons`** (O-043). Conversion rejects it while converting that
   beacon's parts, before its constructors: GetEncryptedParts called with "Compound beacon " + name
   (1062), "Compound beacon c refers to standard beacon N which is not configured." (864). Before
   this component the constructor part was still matched against that encrypted part, so the
   caller was told to pass it. Now it is not matched, whatever kind of part was passed.
   Not skipped (O-043 doesn't name them; review 1 blocked the first build, which skipped them too):
   a constructor part resolving to a shared encrypted part with an unlisted beacon (conversion
   rejects it before any compound beacon, 371-374, with "Global Parts List refers to ..."), and one
   resolving to an encrypted part over a beacon listed twice ("Duplicate StandardBeacon name", 678).
   Both are still matched, and the mismatch message points at a fix that conversion then rejects.
   Listed for the operator.
3. Everything else in BeaconObjectMatch §2.3-2.4 is unchanged.

## 3. Non-obvious detail
- Item 1 is about the passed beacon's name in `standardBeacons`, not about the beacon that refers
  to it: a listed beacon `shared` with a style sharing `secret` is skipped when `secret` is listed
  twice, and still matched when `shared` is.
- A share cycle still fails the match ("Pass the object listed in standardBeacons.", which a cycle
  of immutable objects can't satisfy; Dafny says "Share chains are not allowed."). Unchanged from
  BeaconObjectMatch; listed for the operator.
- The test server collapses duplicate standard beacon names to one (`BeaconConfigFactory`,
  `modeledByName`/`standard` are maps keyed by name), so item 1 can't be reached through it;
  pre-existing, unchanged (listed for the operator).

## 4. Test gaps closed (reviews/BeaconObjectMatch-5-independent.md)
- Mismatch messages naming two or more differing fields (beacon, signed part, encrypted part).
- `twiceInOneList` for each list: own signed, own encrypted, shared encrypted, and own encrypted
  with shared encrypted.
- A library-level share chain a -> b -> c (passes the match; conversion says "Share chains are not
  allowed.") and a share cycle (fails the match on `style`).
- The converter test for a name in both own part lists asserts the constructor uses the signed
  part (`MakeConstructor2` takes the first of signed + encrypted, 941-945): the compound beacon's
  value is built from the signed part's location and prefix.
- Comment: the test server's cycle comment says the object match rejects a cycle.

## 5. Spec prose
Nothing new: beacons.md refers by name (BeaconObjectMatch.md §4).

## 6. Non-goals
- No change to Dafny's checks or their order.
- The test server's duplicate-name collapse stays.

## 7. Source pointers
DB-ESDK 2c5c6d2e: `DynamoDbEncryption/dafny/DynamoDbEncryption/src/ConfigToInfo.dfy` 362-380,
585-610, 677-680, 831-864, 920-946. Native: `dynamodb/BeaconReferences.java`,
`internal/search/BeaconConfigConverter.java`, test server `config/BeaconConfigFactory.java`.
