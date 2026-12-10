# OneErrorFormat (D-016, D-054, D-053, D-039, D-046, D-025)

Only `dynamodb.exceptions` classes leave a public DB-ESDK operation. The four module-specific types
(`itemencryptor.DynamoDbItemEncryptorException`, `transforms.DynamoDbEncryptionTransformsException`,
`dynamodb.DynamoToStructException`, `dynamodb.BeaconException`) are deleted and every throw site converted.

Dafny (DB-ESDK origin/main 2c5c6d2e, fetched 2026-12-10) has one error per module: the four Smithy errors
`DynamoDbItemEncryptorException`, `DynamoDbEncryptionTransformsException`, `DynamoDbEncryptionException`
(DynamoToStruct and beacons are in the `DynamoDbEncryption` module) each with a `message`, so Dafny gives no
finer kind. Parity (D-040) is about failing inputs: every site keeps its condition and its message; only the
class changes. The kind of each site is chosen from what the failure means, using the kinds the
`dynamodb.exceptions` Javadoc defines and PR #16's examples (head 5929f1b) where they show the case.

Rules applied to every site:
- A failure the DB-ESDK detects itself gets its own message (D-046); every message below is the one the site
  had before, which is Dafny's text where the site ports a Dafny check.
- A DB-ESDK exception thrown inside the DB-ESDK reaches the caller unchanged (D-044); a `catch` that only
  rewrapped one of the four old types is removed.
- A null argument stays `NullPointerException` (D-025); no `Objects.requireNonNull` site changed.
- `InternalException` only for a check that no input can fail (Dafny states it as a postcondition or the value
  is built by the library itself).

## 1. `DynamoDbItemEncryptorException` (13 sites)

| Site | Condition (message) | Kind | Why |
|---|---|---|---|
| `DynamoDbItemEncryptor.Builder.build` | both a keyring and a CMM ("Cannot provide both a keyring and a CMM") | `InvalidConfigurationException` | PR #16 `KeyringOrCmmErrorsExample` |
| `DynamoDbItemEncryptor.Builder.build` | neither ("Must provide either a keyring or a CMM") | `InvalidConfigurationException` | same |
| `ItemEncryptorConfig.validateActions` | an action not forward compatible (allowed-unsigned rules) | `InvalidConfigurationException` | the schema the caller built |
| `ItemEncryptorConfig.validateActions` | a reserved attribute name configured | `InvalidConfigurationException` | PR #16 `ReservedNameErrorsExample` |
| `ItemEncryptorConfig.requireKeyAction` | partition or sort key action not the required one | `InvalidConfigurationException` | the schema |
| `ItemEncryptorOperations.makeEncryptionContextForDecrypt` | stored header version not 1 or 2 | `MalformedHeaderOrFooterException` | a stored header that can't be read |
| `ItemEncryptorOperations.configToCryptoSchema` | an attribute in signature scope with no action ("No Crypto Action configured for attribute ...") | `InvalidItemException` | PR #16 `ItemContentErrorsExample` ("an attribute that the schema gives no action") |
| `ItemEncryptorOperations.requireKey` | key attribute missing from the structured item | `InvalidItemException` | as the primary-key check; not reachable after `requireKeysPresent` |
| `ItemEncryptorCore.requireKeysPresent` | partition or sort key missing, on encrypt and decrypt | `InvalidItemException` | PR #16 `MissingPartitionOrSortKeyExample` |
| `ItemEncryptorCore.requireContextAttributesPresent` | a `SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT` attribute missing | `InvalidItemException` | PR #16 `ItemContentErrorsExample` |
| `ItemEncryptorCore.headerBytes` | `aws_dbe_head` absent (footer present) or not binary | `MalformedHeaderOrFooterException` | PR #16 `MissingEncryptionAttributesExample` ("only one of the two attributes", "not a binary value") |
| `ItemEncryptorCore.headerBytes` | `aws_dbe_head` empty | `MalformedHeaderOrFooterException` | same |
| `ItemEncryptorCore.parsedHeader` | crypto schema outside the signature scope | `InternalException` | Dafny `ConvertCryptoSchemaToAttributeActions` (`...ItemEncryptorOperations.dfy:636-645`): the schema is built from the configuration, a postcondition-style check |

`DynamoDbEncryptionTransforms.Builder.itemEncryptor` caught the old type to rewrap it as
`InvalidConfigurationException` with the old exception as the cause; the catch is gone, so the item
encryptor's `InvalidConfigurationException` reaches the caller itself, with no cause.

## 2. `DynamoToStructException` (31 sites: 19 in `DynamoToStruct`, 12 in `NumberNormalizer`)

Every site becomes `InvalidItemException`, with its message unchanged: each converts one attribute value,
which comes from an item, in either direction.
- Serializing (`attrToStructured`, `itemToStructured`, 7 sites in `DynamoToStruct` and all 12 in
  `NumberNormalizer`): an `AttributeValue` with no member set ("Unsupported attribute type: UNKNOWN_TO_SDK_VERSION",
  2 sites; D-054, see section 5), nesting deeper than 32, a duplicate in a set, a map key name of 0 or
  more than 65535 UTF-8 bytes, an invalid number (empty, a bad character, more than 38 significant digits,
  magnitude out of range, a bad exponent). PR #16 `ItemContentErrorsExample` shows the depth and number cases.
- Deserializing (`structuredToAttr`, 12 sites): a decrypted value or a selector-context value whose bytes
  are not a valid encoding (wrong type ID length, trailing bytes, too few bytes, a bad boolean or NULL, a
  map key that is not a string, invalid UTF-8, an over-long length). The bytes are authenticated before
  they are decoded, so only an item written with a wrong encoding reaches these.
- Removed: the catch in `ItemEncryptorCore.toStructured` (rewrapped as `InvalidItemException` with the old
  exception as the cause; the method is gone) and the one in `SelectorContext.attributeValue` (rewrapped as
  `InvalidItemException` with the same message). Before, `structuredToItemDecrypt` and the beacon paths let
  the old exception reach the caller unconverted; now they throw `InvalidItemException`.
- `NumberNormalizer` has no private exception type left; its only exception is `InvalidItemException`.
- Callers outside an item: the filter comparison in `ExpressionEvaluator.compareFloat` (a number in a
  filter expression's values; DynamoDB stores only valid numbers) and beacon hashing of a Query/Scan value
  both reach `NumberNormalizer`/`attrToStructured`. Both convert `InvalidItemException` into
  `UnsupportedRequestException` with the same message and it as the cause (section 3 and section 6 item 4).

## 3. `BeaconException` (37 sites)

Dafny's messages are the ones the sites already had (`Beacon.dfy`, `CompoundBeacon.dfy`, `SearchInfo.dfy`,
`TermLoc.dfy`, `ConfigToInfo.dfy` at 2c5c6d2e); Dafny reports all of them as `DynamoDbEncryptionException`.
The kind follows when the check runs: building the configuration, writing or reading an item, rewriting a
query, or never (a check of the library's own state).

| Site | Condition | Kind |
|---|---|---|
| `StandardBeaconHasher.create` x2 | beacon length outside 1..63; partition count outside 0..255 | `InvalidConfigurationException` |
| `CompoundBeaconAssembler.validatePrefixes` x2 | an empty part prefix; two prefixes where one starts the other | `InvalidConfigurationException` |
| `TermLoc.make` x4 | empty path; `[` not closed; a non-digit or too large list index | `InvalidConfigurationException` |
| `BeaconVersion.create` | two beacons with one name | `InvalidConfigurationException` |
| `TermLoc.attributeToString` x7 | a virtual field or compound part source that is a binary, a set (3), a list, a map, or has no member set (D-054) | `InvalidItemException` |
| `StandardBeaconHasher.valueToSet` | an `asSet` beacon's source is not a set | `InvalidItemException` (write); `UnsupportedRequestException` (query, below) |
| `CompoundBeaconAssembler.tryConstructor` | a part value contains the separator | `InvalidItemException` (PR #16 `CompoundBeaconErrorsExample`) |
| `CompoundBeaconAssembler.getBeaconValue` | a compound query value that is not a string | `UnsupportedRequestException` |
| `CompoundBeaconAssembler.findPart` | a query value piece with no configured prefix (Dafny "No part found in beacon ...") | `UnsupportedRequestException` (the example catches its parent `ValidationException`) |
| `CompoundBeaconAssembler.validatePartOrder` | query pieces in an order no constructor has | `UnsupportedRequestException` |
| `Beacon.Standard.getBeaconValue` | a multi-tenant query with no key ID (Dafny `SearchInfo.dfy:633`) | `UnsupportedRequestException`; not reachable until the multi-tenant key source exists |
| `Beacon.Compound.getBeaconValue` | multi-tenant compound query, "not yet supported on the native read path" | `InternalException`; not reachable (no multi-tenant source can be configured) |
| `Beacon.Standard` x2, `BeaconPart`, `CompoundBeaconAssembler.tryConstructor` ("Empty beacon created"), `findPart` ("Multiple parts ... matched") | a beacon with no key, an empty compound value, two parts for one prefix | `InternalException` (Dafny labels each "Internal error") |
| `StandardBeaconHasher.hash` | partition number outside 0..254 | `InternalException` (the library passes 0; partitions are beacon component B) |
| `BeaconKeyDerivation.deriveHmacKeys` | a beacon name twice (the caller passes a deduplicated list) | `InternalException` |
| `LiteralBeaconKeyProvider`, `KeyStoreBeaconKeyProvider` x2 | a key ID with a literal or single-tenant source; none with a multi-tenant one | `InternalException` (Dafny's `FilterExpr.dfy:1749` ensures the rewrite never asks) |
| `KeyStoreBeaconKeyProvider.keysFor` | a cache hit whose entry has no HMAC keys or another key ID ("Invalid Material Type.") | `InvalidMaterialsException`; only a caller's cache can return one (listed) |
| `MplBeaconKeyMaterials.retrieve` | the key store's beacon materials have no beacon key | `InvalidMaterialsException`; only a caller's key store can return one |
| `StandardBeaconHasher.getHmac`, `KeyStoreBeaconKeyProvider.sha384` | the JCE has no HMAC-SHA384 or SHA-384 | `SecurityProviderException`, JCE message copied, JCE exception the cause (as D-064) |

A value in a Query or Scan goes through the write path's checks (`DynamoToStruct.attrToStructured`,
`valueToSet`), which report `InvalidItemException`. `StandardBeaconHasher.getBeaconValue`, which only
the query rewrite calls, turns that into `UnsupportedRequestException` with the same message and the
`InvalidItemException` as the cause, because the caller has to change the request, not an item. This covers an `AttributeValue` with no member set in
`ExpressionAttributeValues` too.

Removed: `BeaconConfigConverter.converted`, which rewrapped the old type from `StandardBeaconHasher.create`,
`CompoundBeaconAssembler.create` and `TermLoc.make` as `InvalidConfigurationException` with it as the
cause; those now throw `InvalidConfigurationException` themselves, with no cause. `ExpressionTokenizer.makeAttr`
still catches `TermLoc.make`'s failure for a query attribute that is not a path (unchanged).

Not tested: the two `SecurityProviderException` sites (they need a JVM without the algorithm) and the empty
beacon key from a caller's key store.

## 4. `DynamoDbEncryptionTransformsException` (40 sites)

| Site | Condition | Kind |
|---|---|---|
| `DynamoDbEncryptionInterceptor.modifyRequest` x2 | the interceptor on a client of another service; on an async client | `InvalidConfigurationException` (PR #16 `InterceptorConfigurationErrorsExample`: "added to a client for a service other than DynamoDB") |
| `DynamoDbEncryptionInterceptor.modifyRequest` | an operation the interceptor does not know (or none) | `UnsupportedRequestException` |
| `DynamoDbEncryptionTransforms` x15 | legacy parameters (`Expected` x2, `AttributeUpdates`, `ConditionalOperator` x3, `AttributesToGet`, `KeyConditions`/`ScanFilter`, `QueryFilter`); PartiQL on an encrypted table or with no table name (2); a condition expression on an encrypted attribute; an update expression on a signed attribute; a `TransactWriteItems` entry with no operation; an `UpdateItem` response with signed attributes but not the whole item | `UnsupportedRequestException` (PR #16 `UnsupportedRequestErrorsExample`, `ExpressionErrorsExample`) |
| `DynamoDbEncryptionTransforms.requireExpressionLength` | a key condition or filter expression over 4096 characters | `UnsupportedRequestException` (decision 1 below) |
| `DynamoDbEncryptionTransforms.requireWriteable` | an item to write with an `aws_dbe_` attribute name | `InvalidItemException` (PR #16 `ReservedNameErrorsExample`) |
| `DynamoDbEncryptionTransforms` x4 | a response that does not fit its request: `TransactGetItems` count; a `BatchWriteItem` `UnprocessedItems` table, item or partition key not in the request | `ServiceException` ("a service answered in a way the library could not use"; decision 3 below) |
| `SearchInfo.addSignedBeacons` | an item's own value for a signed compound beacon differs from the computed one | `InvalidItemException` (PR #16 `CompoundBeaconErrorsExample`) |
| `SearchInfo.encryptedBeacons` | a multi-tenant write, "not yet supported on the native write path" | `InternalException`; not reachable |
| `QueryBeaconizer` x13 | a name or value missing from the expression maps; a value in two contexts; an encrypted field without a beacon or with a part-only beacon; an operation a standard or compound beacon cannot answer; `BETWEEN` bounds not comparable; a compound value not supplied or not matching; a function on an encrypted field | `UnsupportedRequestException` (PR #16 `BeaconSearchErrorsExample`, which catches the parent `ValidationException`) |
| `ExpressionEvaluator.error` (one factory, 13 call sites) | the filter expression, evaluated over decrypted items, is malformed or compares the wrong types | `UnsupportedRequestException`; the expression is the request's |

## 5. Multi-item reads name the failing item by position (D-039, Q13)

`DynamoDbEncryptionTransforms.decryptAt` decrypts one item of a Query, Scan (both paths, with and without
beacons), `BatchGetItem` or `TransactGetItems` response. When the item's decryption throws a DB-ESDK
exception, it throws a new exception of the same kind (`internal.ExceptionBuilders.located`): message
"Failed to decrypt item at index <i> [for table <name>] of the <Operation> response: " + the item's
message; cause the item's exception (for a `CustomComponentException`, the caller's own exception, as
D-018 requires); `service()`, `resource()`, `retryKind()` and `failures()` copied, and
`errorCode()`/`requestId()` read through the cause. The index is the item's 0-based position in the
response list (for `BatchGetItem`, in that table's list). Key values never appear (Q9 test
`aTamperedItemInAQueryResponseIsNamedByPositionOnly`). A single-item read (`GetItem`, and the returned item
of `PutItem`, `UpdateItem`, `DeleteItem`) throws the item's exception as it is. Filter evaluation failures
are about the expression, not an item, and get no position. Dafny has no position (its message is the
item's); this changes no failing input.

Here, and in the two query-value conversions of section 2, a DB-ESDK exception does not reach the caller
unchanged (D-044): D-039 needs the position, and the message is the only place it fits without new API
(an accessor would be a public API change; listed). The position is message text only, which D-037 says
callers don't parse.

`ExceptionBuilders.forKind` is `MplFailures.builderFor` moved to `internal`, so both use it.

## 6. Decisions made here (listed for the operator)
1. Over-long Query/Scan expression (run 2026-12-04-3 decision 2): `UnsupportedRequestException`. DynamoDB caps
   expressions at 4 KB too and would reject the request; the DB-ESDK rejects it before rewriting, the
   same as its other "can't rewrite this request" checks.
2. `AttributeValue` with no member set (D-054): `InvalidItemException` in an item (attribute serialization,
   virtual field and compound part sources); `UnsupportedRequestException` in a Query/Scan value.
3. A DynamoDB response that does not fit its request (`TransactGetItems` count, `BatchWriteItem`
   `UnprocessedItems`): `ServiceException`. Alternative: `UnsupportedRequestException` (a caller passing
   mismatched request and response to the transforms directly), or `InternalException`.
4. A value in a query rejected by a check shared with the write path: `UnsupportedRequestException`,
   converted in `StandardBeaconHasher.getBeaconValue` and `ExpressionEvaluator.compareFloat`.
5. Unreachable multi-tenant and consistency checks: `InternalException`, except "Need KeyId ... no KeyId
   found in query", which is `UnsupportedRequestException` so it needs no change when multi-tenant lands.
6. A caller's cache or key store returning unusable beacon materials: `InvalidMaterialsException`.
7. Q13's position wraps the item's exception in a new one (section 5).
8. The `UpdateItem` response check (signed attributes without the whole item) is `UnsupportedRequestException`:
   the request's `ReturnValues` causes it, and PR #16 `ExpressionErrorsExample` says it "throws the same
   exception".
