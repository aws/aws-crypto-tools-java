# ServiceAndVerificationErrors: behavior spec

Source: DB-ESDK `origin/main` 2c5c6d2e (fetched 2026-11-30),
`DynamoDbEncryption/dafny/DynamoDbItemEncryptor/src/AwsCryptographyDbEncryptionSdkDynamoDbItemEncryptorOperations.dfy`.
Run 2026-11-30-2, step 2.

## 1. What Dafny does
- EncryptItem (`.dfy` 868, 891-892) and DecryptItem (1101, 1115-1116): a failure building the
  required-encryption-context CMM is `AwsCryptographyMaterialProviders(e)`; any failure of
  `EncryptStructure`/`DecryptStructure`, including the MPL failures of the CMM calls Dafny's
  StructuredEncryption makes, is
  `AwsCryptographyDbEncryptionSdkDynamoDb(AwsCryptographyDbEncryptionSdkStructuredEncryption(e))`.
  The error condition is unchanged by the wrapping; only the wrapper type is Dafny's.
- So a tampered item (header commitment, recipient tag, signature, AES-GCM) and an AWS service
  failure in the keyring both fail EncryptItem/DecryptItem, wrapped, with the original inside.

## 2. Native behavior (decisions D-002, D-004, O-001, O-006, D-013, O-002 3B, O-013)
- `dynamodb.exceptions.VerificationFailedException` and `dynamodb.exceptions.ServiceException`,
  both direct subclasses of `DynamoDbEncryptionException`, built with `builder()` (O-006).
- The item encryptor (`internal.ItemEncryptorCore`) catches, around the materials and
  StructuredEncryption calls:
  - StructuredEncryption's `VerificationFailedException` on decrypt, rethrown as the DB-ESDK
    `VerificationFailedException`, same message, the SE exception as the cause (D-002);
  - StructuredEncryption's `ServiceException` on encrypt and decrypt, rethrown as the DB-ESDK
    `ServiceException`, same message, the SE exception as the cause, with `service()`,
    `resource()`, `awsErrorCode()` and `requestId()` copied (D-013), in `internal.mpl.MplFailures`
    (D-006; O-018 puts the later classification there too).
- StructuredEncryption (`internal.mpl.CmmMaterialResolver`) wraps every MPL failure from
  `GetEncryptionMaterials`/`DecryptMaterials` in its own exception of the same kind, the MPL
  exception as the cause and the four details copied (O-013, D-002): SERVICE and CONFLICT ->
  `ServiceException` (CONFLICT per O-002 1H), THROTTLING, ACCESS_DENIED, RESOURCE_NOT_FOUND,
  DISPATCH (`NoResponseException`, D-004), NO_MATCHING_DATA_KEY, VALIDATION, INVALID_MATERIALS,
  INTERNAL -> the class of that name. CRYPTOGRAPHIC and ENCRYPTION_CONTEXT_MISMATCH have no
  settled SE kind and pass through unchanged (listed for the operator). So an MPL service failure
  reaches a DB-ESDK caller as DB-ESDK -> SE -> MPL -> AWS SDK, as the operator's
  `errorhandling/FailureHandler.java` 60-68 documents.
- The DB-ESDK converts no other kind yet. Since O-013 (1386ffb), an MPL failure of a kind other
  than SERVICE/CONFLICT reaches a DB-ESDK caller as the StructuredEncryption class of that kind
  (`ThrottlingException`, `AccessDeniedException`, `NoMatchingDataKeyException`, ...) where it
  used to be the MPL class; CRYPTOGRAPHIC and ENCRYPTION_CONTEXT_MISMATCH still reach it as MPL
  classes. Both are interim states that contradict `FailureHandler.java` 55-58 ("a DB-ESDK
  operation never throws them"); the DB-ESDK kinds are O-018, built in a later error-handling run.
- `DynamoDbEncryptionInterceptor.itemEncryptor(String tableName)` (the enhanced examples' call,
  D-010) returns the item encryptor the interceptor built for that table;
  the DB-ESDK `ValidationException` when no configuration names the table, as the operator's
  `errorhandling/configuration/InterceptorConfigurationErrorsExample.java` 127-129 catches it.

## 3. Non-obvious
- Messages are copied unchanged, so the test server, which forwards the top-level message,
  reports the same text as before.
- On the KMS keyrings, an AWS KMS decrypt failure reaches the item encryptor inside the MPL's
  `NoMatchingDataKeyException`, not as an MPL `ServiceException`, so it is not converted;
  `ManipulationUtils.assertProtectedByEncryptionContext` therefore can't succeed at runtime yet
  (its own TODO says the rule is undecided). Listed for the operator.

## 4. Non-goals
- The error-handling examples; any other exception class; unwrapping `NoMatchingDataKeyException`.

## Superseded in run 2026-11-30-3
The two same-kind conversions this component built (StructuredEncryption `VerificationFailed`,
MPL `Service`) are now part of the general conversion in `internal.mpl.MplFailures`
(DbEsdkExceptionBoundary.md, O-020). `MplFailures.serviceException` was replaced by
`fromStructuredEncryption`. The encryption-context mismatch maps to `VerificationFailedException`
by O-020's own words.
