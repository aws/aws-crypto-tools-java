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
- Callers outside an item: the filter comparison in `ExpressionEvaluator` (a number in a filter
  expression's value or in a returned item) and beacon hashing of a Query/Scan value both reach
  `NumberNormalizer`/`attrToStructured`; see section 5 for their kind.
