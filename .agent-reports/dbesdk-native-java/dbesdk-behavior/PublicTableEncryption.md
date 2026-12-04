# PublicTableEncryption: table config, interceptor, transforms builder, enhanced-client schemas

Public surface the examples define (D-010): `dynamodb.DynamoDbTableEncryptionConfig`,
`dynamodb.DynamoDbEncryptionInterceptor`, `transforms.DynamoDbEncryptionTransforms.builder()`,
and `dynamodb.enhancedclient.{EnhancedClientSchemas, DynamoDbEncryptionSignOnly,
DynamoDbEncryptionSignAndIncludeInEncryptionContext, DynamoDbEncryptionDoNothing, SignOnlyTag,
SignAndIncludeInEncryptionContextTag, DoNothingTag, EncryptionAttributeTags}`.

Behavior sources at DB-ESDK `origin/main` `2c5c6d2e`:
- `DynamoDbEncryption/dafny/DynamoDbEncryptionTransforms/src/Index.dfy` (table config to
  per-table item encryptor; duplicate logical table name check, lines ~157-160).
- The Dafny-era hand-written Java (not Dafny, but the only source for these):
  `DynamoDbEncryption/runtimes/java/src/main/java/.../dynamodb/DynamoDbEncryptionInterceptor.java`,
  `SupportedOperations.java`, and `enhancedclient/DynamoDbEnhancedClientEncryption.java` and its tags.
- Per-operation transform behavior: `DynamoDbEncryptionTransforms.md` (unchanged here).

## 1. Table config to Dafny `DynamoDbTableEncryptionConfig`
`tableName` is the map key; `logicalTableName` defaults to it; partition/sort keys, actions,
allowed-unsigned come from the `ItemEncryptionSchema` (PublicItemEncryptor.md §1);
`keyring`/`cmm`/`algorithmSuite`/`plaintextOverride` as on the item encryptor. Not expressible yet:
`search` (beacons, next component), `legacyOverride` (legacy-ddbec unsupported).

## 2. Transforms builder
- Builds one item encryptor per table with the schema; its checks (keyring XOR CMM, key actions)
  fail the build as Dafny's do. Since run 2026-11-28-2 the item encryptor's
  `DynamoDbItemEncryptorException` is wrapped in `InvalidConfigurationException` (cause kept), as
  Dafny maps it into its own error (`Index.dfy`, `itemEncryptorRes.MapFailure(...)`).
- Builds the tables in the caller's order. Dafny's order is unspecified:
  `SortedSets.ComputeSetToSequence` is `{:extern "SetToSequence"}` and the Java extern returns the
  set's iteration order (MPL `origin/main` `StandardLibrary/src/Sets.dfy` 28-37,
  `runtimes/java/src/main/java/SortedSets/__default.java` 38-43), so with several bad tables any
  one may be reported. (Run 2026-11-28-1's review and this run's assignment assumed a sorted order;
  run 2026-11-28-2's second review corrected it.)
- The transforms builder also fails when `tableConfigs` was never set (Dafny's
  `tableEncryptionConfigs` is required).
- The interceptor builder fails when `tableConfigs` was never set ("Missing value for required
  field `tableConfigs`"), as the Dafny-era builder fails with no `config`; an explicitly empty list
  is allowed, as an empty Dafny map is. A null operation name is an unrecognized operation.
- Rejects a second config for the same physical table (new: Dafny's map can't express it) and a
  repeated logical table name with Dafny's message "Duplicate logical table mapped to multiple
  physical tables: <name>". This check was missing natively before.

## 3. Interceptor
- Rejects a non-DynamoDb service, the async client, and any operation outside the Dafny-era
  `SupportedOperations` list, with the Dafny-era messages, in both hooks.
- Routes the 13 item operations to the transforms; other supported operations pass through.
- The Dafny-era interceptor copies override configuration and response metadata, and resets
  `exclusiveStartKey`, because its Java-to-Dafny conversion dropped them. The native transforms
  return `toBuilder()` copies of their input, so nothing is lost and no copy step is needed;
  tests pin it.

## 4. Enhanced-client schemas
Ports `getActionsFromSchema`, `mergeActions`, `getPartitionKeyName`/`getSortKeyName`, and
`scanForIgnoredEncryptionTags`, with these differences, each implied by the examples (D-010):
- The key action comes from `signAndIncludePrimaryKeysInEncryptionContext(true)`, not from
  whether a schema has a signAndInclude attribute (EnhancedPutGetExample says the schema "must
  also include the primary key in the encryption context"). Without the flag, such a schema fails
  in the item encryptor, as Dafny rejects SIGN_ONLY keys in a version-2 config.
- doNothing-marked attributes become allowed-unsigned (SingleTableExample: "is already left
  out"); the Dafny-era code required listing them separately.
- Errors are `InvalidConfigurationException` (O-001; was `IllegalArgumentException` until run
  2026-11-28-2), as are the transforms builder's duplicate-table checks; messages keep the Dafny-era text, naming the bean class where it named the
  table.

## 4a. Run 2026-11-30-2 and 2026-11-30-3 additions
- Getters (O-010 amended by O-014): `ItemEncryptionSchema` exposes `partitionKeyName()`,
  `sortKeyName()` and `doNothingPrefix()` (Optional for the optional two);
  `DynamoDbTableEncryptionConfig` exposes `tableName()`, `logicalTableName()`, `schema()`,
  `keyring()`, `cmm()`, `algorithmSuite()` (Optional for the three optional) and
  `plaintextOverride()`. O-021 (2026-12-01) replaced the `internal.ConfigAccess` bridge: the
  schema's action map is the public read-only `attributeActionsOnEncrypt()` (unmodifiable, in
  configuration order), as Dafny's generated `DynamoDbTableEncryptionConfig.attributeActionsOnEncrypt()`
  returns it (`smithy-generated/.../dynamodb/model/DynamoDbTableEncryptionConfig.java` 128 at
  2c5c6d2e). The do-nothing names have no getter: the item encryptor derives its allowed-unsigned
  set from the map's `DO_NOTHING` entries, which are exactly the names given to `doNothing(...)`.
  `internal.TableItemEncryptors` is gone too: the interceptor and the transforms each build the
  table's item encryptor from the config's public getters with a private method.
- The test server maps Dafny's `allowedUnsignedAttributes` to `doNothing(...)`. An `aws_dbe_`
  name is left out (Dafny and native both treat that prefix as unsigned). An `aws-crypto-` name
  can't be expressed: Dafny checks reserved prefixes only on the attribute-action keys
  (`Index.dfy` at 2c5c6d2e), but `doNothing` puts the name in the action map, which the item
  encryptor rejects as reserved. Listed under O-015 in run 2026-11-30-3; no commons vector found
  that sends one (not checked exhaustively).
- `ItemEncryptorOperations` moved to `dynamodb.internal` with `ItemEncryptorConfig` (O-015).
- `DynamoDbTableEncryptionConfig.Builder.build()` throws `InvalidConfigurationException`
  ("Missing value for required field `tableName`" / "`schema`") (O-016).
- `DynamoDbEncryptionInterceptor.itemEncryptor(String tableName)` returns an item encryptor built
  from that table's configuration on the first call and cached, the same instance on every call;
  it is not the instance the transforms use internally (same configuration, same keyring or CMM
  object). A table no configuration names is the DB-ESDK `ValidationException` (O-011); null is a
  `NullPointerException`. Dafny has no counterpart: the Dafny-era Java interceptor exposes only
  `config()`.
- The item encryptor's ServiceException/VerificationFailedException translation:
  `ServiceAndVerificationErrors.md`.

## 5. Source pointers
Listed above; examples: `BasicPutGetExample`, `MultipleTablesPutGetExample`, `enhanced/*`.
