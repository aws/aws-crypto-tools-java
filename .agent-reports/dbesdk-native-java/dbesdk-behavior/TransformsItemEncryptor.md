# TransformsItemEncryptor (O-026)

Read at DB-ESDK `origin/main` 2c5c6d2e (fetched 2026-12-02). No new encryption behavior: this
component adds a public accessor and removes a second build of the same item encryptor.

## 1. Dafny reference
- Dafny's transforms keep one item encryptor per table inside their internal `TableConfig`
  (`DynamoDbEncryptionTransforms/src/DdbMiddlewareConfig.dfy`, `TableConfig.itemEncryptor`), built
  once in `Index.dfy` from the table's config with `AddSignedBeaconActions` applied.
- Neither Dafny's model nor its hand-written Java interceptor
  (`DynamoDbEncryption/runtimes/java/src/main/java/.../DynamoDbEncryptionInterceptor.java`) exposes
  an item encryptor; `git grep itemEncryptor` over that file at 2c5c6d2e finds nothing. The public
  `itemEncryptor(String)` comes from the operator's examples (`enhanced/TableSchemaBuilderPutGetExample.java`
  235, `enhanced/LombokPutGetExample.java` 185,
  `errorhandling/configuration/InterceptorConfigurationErrorsExample.java` 128) and O-011 / O-026.

## 2. Native shape
- `DynamoDbEncryptionTransforms.itemEncryptor(String tableName)`: public; returns the encryptor the
  builder built for that table (the one `putItemInputTransform` and the read transforms use).
  `NullPointerException` for null, `ValidationException` ("No table configuration for table X")
  for an unconfigured table (O-011). Same instance on every call.
- `DynamoDbEncryptionInterceptor.itemEncryptor(String)` returns `transforms.itemEncryptor(tableName)`.
  The interceptor's own lazy, second build of the encryptor and its per-table config map are
  removed.

## 3. Non-obvious
- Before this change the interceptor handed out a second encryptor built from the same settings;
  both produced and read the same items, so callers see no behavior change except that the
  interceptor's encryptor is now built eagerly with the transforms (which already built one).
- A transforms built through the package-private test constructor has no item encryptors; that
  constructor is only used by `DynamoDbEncryptionTransformsTest` with fake cryptors.

## 4. Non-goals
- No change to how the encryptor is configured (`BeaconConfigConverter.itemEncryptionSchema`).
