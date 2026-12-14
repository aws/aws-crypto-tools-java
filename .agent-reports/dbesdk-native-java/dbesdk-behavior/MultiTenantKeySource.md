# MultiTenantKeySource (the multi key store, `BeaconKeySource.multipleBeaconKeys`)

Dafny DB-ESDK origin/main 2c5c6d2e (fetched 2026-12-14, run 2026-12-14-1; unchanged since run 2026-12-12-1):
- `DynamoDbEncryption/Model/DynamoDbEncryption.smithy` 785-796 `MultiKeyStore` (`keyFieldName`, `cacheTTL`, `cache`,
  `partitionId`), 803-806 `BeaconKeySource` union.
- `DynamoDbEncryption/src/ConfigToInfo.dfy` `ShouldDeleteKeyField` 99-115, `MakeKeySource` 117-236, the name checks
  in `ConvertVersionWithSource` 388-396.
- `DynamoDbEncryption/src/SearchInfo.dfy` `KeyLocation.MultiLoc(keyName, deleteKey)` 151, `KeySource.getKeyMap`
  171-210, `Beacon.hash` / `Beacon.GetBeaconValue` (the "no KeyId found in query" checks).
- `DynamoDbEncryption/src/CompoundBeacon.dfy` `FindAndCalcPart` 309-314, `PartValueCalc` (Encrypted needs keys, 641).
- `DynamoDbEncryption/src/FilterExpr.dfy` `KeyIdFromPart` 1592-1611, `KeyIdFromAttr` 1614-1628, `GetBeaconKeyIds2`
  1631-1660, `GetBeaconKeyIds` 1687-1702, `GetBeaconKeyId` 1736-1787, `Beaconize` 1938-1982 (key map read only when an
  expression exists).
- `DynamoDbEncryption/src/DDBSupport.dfy` `AddSignedBeacons` 198-226, `QueryInputForBeacons` 335-365,
  `ScanInputForBeacons` 416-440.
- `DynamoDbEncryptionTransforms/src/DynamoDbMiddlewareSupport.dfy` `GetKeyIdFromHeader` 140-178; `PutItemTransform.dfy`
  54-70 (same order in `BatchWriteItemTransform.dfy` 63-64 and `TransactWriteItemsTransform.dfy` 100-101);
  `QueryTransform.dfy` / `ScanTransform.dfy` `Output` (the key ID filter, 78-101 / 77-100).
- Tests: `DynamoDbEncryption/test/DDBSupport.dfy` `TestMulti` 41-91; `BeaconTestFixtures.dfy` `GetLotsaBeaconsMulti`
  215-232, `GetMultiSource` 414; `Beacon.dfy` shared-cache multi tests 234-345.

## 1. Public surface (Smithy) and the native shape
`MultiKeyStore` has a required `keyFieldName` (Javadoc: "may be a Virtual Field", but section 2 shows Dafny rejects a
virtual field of that name), a required `cacheTTL`, an optional `cache` and an optional `partitionId`. Native:
`BeaconKeySource.multipleBeaconKeys(String beaconKeyFieldName)`, with the same `cacheTtl`, `cache` and `partitionId`
builder methods as `singleBeaconKey` (O-017 (b), O-033). Design proposal: `decisions/MultiTenantKeySource-open.md`.

## 2. Configuration (`MakeKeySource`, then `ConvertVersionWithSource`)
In Dafny's order, after the version and standard-beacon count checks:
1. The cache: the caller's, or a new one with 1000 entries (1 for a single key).
2. Partition ID bytes: the caller's as UTF-8, or a random UUID's 16 bytes.
3. The key store's logical name (`GetKeyStoreInfo`).
4. `0 < cacheTTL` ("Beacon Cache TTL must be at least 1."; native checks it in `build()`).
5. `ShouldDeleteKeyField`: the key field's action in `attributeActionsOnEncrypt`:
   - absent or `DO_NOTHING`: the field is removed from every written item (`deleteKey = true`);
   - `SIGN_ONLY` or `SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT`: it stays in the item;
   - `ENCRYPT_AND_SIGN`: fails, "Beacon key field name F is configured as ENCRYPT_AND_SIGN which is not allowed."
6. The beacons are converted as for a single key (virtual fields, standard, compound, `CheckBeacons`).
7. Then: a beacon (standard or compound) named F fails, "A beacon key field name of F was configured, but there's also
   a beacon of that name."; a virtual field named F fails, "... but there's also a virtual field of that name."

Every failure is an `InvalidConfigurationException` in native (the converter's kind).

## 3. Writes (PutItem, BatchWriteItem `PutRequest`, TransactWriteItems `Put`)
Order per item: partition, `AddSignedBeacons`, encrypt, `GetKeyIdFromHeader`, `GetEncryptedBeacons`.
- `AddSignedBeacons` computes the signed beacons from the item as given (key field included), checks them against the
  item, then, when `deleteKey`, drops the key field from the item it passes to encryption. The encrypted beacons are
  computed from the original item, key field included.
- `GetKeyIdFromHeader` (multi only), on the encrypt result's parsed header:
  - no header: "In multi-tenant mode, the parsed header is required." Unreachable: a plaintext write
    (`IsPlainWrite`, `PutItemTransform.dfy` 45-46) returns before the beacons, so native reports it as
    `InternalException` (D-090);
  - not exactly one encrypted data key: "Encrypt header has more than one Encrypted Data Key";
  - its key provider ID is not `aws-kms-hierarchy`: "In multi-tenant mode, keyProviderId must be aws-kms-hierarchy";
  - its key provider info is not valid UTF-8: Dafny's UTF-8 decode message;
  - otherwise the provider info, decoded, is the beacon key ID (the branch key ID the hierarchical keyring used).
- The beacon keys for that ID come from the cache or the key store (`getKeysCache`, same cache identifier as a single
  key: partition ID, logical key store name, key ID).

The key field's value in the item is never read on a write.

## 4. Query and Scan input (`GetBeaconKeyId`, first)
Query: `GetBeaconKeyId(key condition, filter)`, then `ExtractPartition`, number of queries, partition check, then
`DoBeaconize(keyId)`. Scan: `GetBeaconKeyId(none, filter)`, then `TestPartitionForScan`, then `DoBeaconize`.
`GetBeaconKeyId`, multi only (single gives "don't use a key ID"):
- No attribute values: "should have a key ID" (no parsing).
- Otherwise the key condition, then the filter, each parsed; for every value token, in order:
  - a name missing from the values fails, "<name> not found in ExpressionAttributeValueMap";
  - only an `S` value counts; its attribute is found as for the number of queries (`AttrForValue`);
  - the attribute's name, resolved through the names map, equals F: the value is a key ID;
  - otherwise, when the attribute's token text as written (not resolved) is a compound beacon with exactly one signed
    part whose location's first key is F, and exactly one piece of the value (split on the beacon's split character)
    starts with that part's prefix: that piece without the prefix is a key ID;
  - new key IDs are collected in order, without duplicates.
- None found: "should have a key ID"; one: that key ID; more: "Multiple values found for F in query : a, b".
- `Beaconize` reads the key map only when the request has a key condition or a filter. With "should have a key ID",
  the key map is "should have keys", and the rewrite fails only where a key is needed:
  - a standard beacon value: "Need KeyId because of beacon B but no KeyId found in query";
  - a compound beacon value with an encrypted part (after the value's parts and order are checked): "Need KeyId for
    beacon B but no KeyId found in query." A compound value of signed parts only needs no key.

## 5. Query and Scan output
Before decrypting, `GetBeaconKeyId` runs again on the original request. With a key ID, for each decrypted item that has
a parsed header: more than one encrypted data key fails, "Query result has more than one Encrypted Data Key" ("Scan
result ..."); an item whose one data key's provider info differs from the key ID's UTF-8 bytes is dropped (the provider
ID is not checked). Items without a header (plaintext under the plaintext policy) are kept. Then the usual re-filter;
`Count` is the number of items left.

## 6. Non-obvious detail
- The key field can be the partition key: Dafny's own `TestMulti` queries `TheKeyField = :value` in the key condition.
- A name in the names map resolves for the direct comparison (`#keyfield = :v` works, `TestMulti`), but not for the
  compound beacon lookup, which uses the token text (the same quirk as `GetValues`, run 2026-12-12-1 decision 4).
- Only `S` values give key IDs; a number-typed tenant ID is ignored.
- The read filter compares raw bytes and drops items silently: a Query by tenant A that reaches tenant B's items
  returns fewer items, not an error.
- The write path ignores the key field value: a hierarchical keyring whose branch key supplier picks tenant B for an
  item whose key field says A computes the beacons with B's key.

## 7. Spec disagreements (Dafny wins)
- `search-config.md` "Get beacon key for query" names only compound-beacon signed parts; Dafny also takes a direct
  comparison with the key field (`KeyIdFromAttr`).
- "Beacon Key Field Name" says the field is stored only when `SIGN_ONLY`; Dafny also keeps it for
  `SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT`.
- The Smithy Javadoc says the key field "may be a Virtual Field"; `ConvertVersionWithSource` rejects a virtual field of
  that name.

## 8. Non-goals
- No check that the key store holds a branch key for the queried key ID beyond the key store read itself.
- The native test server can't receive a multi key store: the commons model's `BeaconKeySource` has only `single`.
- A key ID with a lone UTF-16 surrogate: Dafny's UTF-8 encode fails; native's `getBytes(UTF_8)` substitutes `?`. Not
  ported in this component (the single key source has the same gap today); listed for the operator.
