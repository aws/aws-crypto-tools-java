# SeOptionalDetails (D-131, D-132)

No Dafny behavior changes. Dafny's StructuredEncryption has one error shape
(`StructuredEncryptionException` with a message, `DynamoDbEncryption/dafny/StructuredEncryption/Model/StructuredEncryption.smithy`
at DB-ESDK origin/main b2ae6f06) and no service details, so these accessors are native-only; the error conditions and kinds
are unchanged.

## 1. What changes
- `StructuredEncryptionException.service()`, `resource()` and `requestId()` return `Optional` (were nullable), as the MPL's
  `MaterialProvidersException` and the DB-ESDK's `DynamoDbEncryptionException` do (D-131).
- `errorCode()` asks the first `MaterialProvidersException` in the cause chain (the walk `retryable()` already used), and the
  builder's `errorCode(String)` setter is removed (D-132). The value is the same as before for every exception
  `CmmMaterialResolver.sameKind` builds, because the MPL exception is that exception's direct cause.
- For a failure StructuredEncryption detected itself, all four are empty.

## 2. Users
- `CmmMaterialResolver.sameKind` no longer copies the error code.
- The DB-ESDK's `MplFailures.fromStructuredEncryption` unwraps `service()` and `resource()`; it never read the SE error code or
  request ID (the DB-ESDK reads those from the AWS SDK exception in its own chain).
- No example or test-server class reads these accessors (`git grep` in `dbesdk/examples` and `test-server/`).

## 3. Non-goals
- `requestId()` stays a copied field: D-132 covers only the error code.
