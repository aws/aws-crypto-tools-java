# DbEsdkExceptionBoundary (O-020, with O-018)

What a DB-ESDK item operation throws when StructuredEncryption or the MPL fails. Sources: DB-ESDK
`origin/main` 2c5c6d2e (`DynamoDbItemEncryptor/src/AwsCryptographyDbEncryptionSdkDynamoDbItemEncryptorOperations.dfy`
868-900 and 1101-1126: every StructuredEncryption error is wrapped as
`AwsCryptographyDbEncryptionSdkStructuredEncryption(e)`, so Dafny never lets a StructuredEncryption
error out as itself); native MPL in this worktree's `mpl/`; the operator's examples
(`errorhandling/FailureHandler.java` 55-68, `storeditem/NoMatchingDataKeyExample.java`,
`storeditem/TamperedItemExample.java`, `storeditem/MissingEncryptionAttributesExample.java`);
D-002, D-004, O-001, O-006, O-018, O-019, O-020.

## 1. Behavior
- Every StructuredEncryption failure in `ItemEncryptorCore.encryptItem` / `decryptItem` (the
  materials call and the StructuredEncryption operation) becomes the DB-ESDK exception of the same
  kind (`internal.mpl.MplFailures.fromStructuredEncryption`), with the StructuredEncryption
  exception as the cause and `service`, `resource`, `awsErrorCode`, `requestId` copied, so the
  chain is DB-ESDK -> StructuredEncryption -> MPL -> AWS SDK:

  | StructuredEncryption | DB-ESDK |
  |---|---|
  | `ServiceException` (MPL `SERVICE`, `CONFLICT`) | `ServiceException` |
  | `ThrottlingException`, `AccessDeniedException`, `ResourceNotFoundException`, `NoResponseException`, `InvalidMaterialsException`, `MalformedHeaderOrFooterException`, `SecurityProviderException`, `VerificationFailedException`, `InternalException` | the class of the same name |
  | `ValidationException` | `ValidationException` (the parent class, no subclass) |
  | `EncryptionContextMismatchException` | `VerificationFailedException`, as O-020 directs: "report it as `VerificationFailedException` (D-004: verification failures) and list that choice for the operator"; listed in run 2026-11-30-3 item 5 for confirmation only |
  | `NoMatchingDataKeyException` with an MPL cause | classified (below) |
  | any other (later) kind | `InternalException` |

- Decrypt-materials classification (O-018), over every attempt, nested `NoMatchingDataKeyException`
  failures flattened, by the current native MPL types; the first case any attempt is in decides:
  (1) a `CryptographicException` attempt (a data key failed to decrypt):
  `VerificationFailedException`; (2) an error AWS answered with (an MPL exception with an
  `AwsServiceException` among its causes, or a bare `AwsServiceException` a custom keyring let
  through): `ServiceException` with the first such attempt's details; (3) another MPL attempt:
  the DB-ESDK class of that attempt's kind, its details copied. Examples: a branch key the key
  store doesn't have (`ResourceNotFoundException`, `KeyStoreTable.java:157`, no AWS cause); missing
  credentials or Region (MPL `ValidationException` caused by a client-side `SdkClientException`,
  `AwsErrors.java:76-79`, `KeyStoreTable.java:139-143`), which encrypt also reports as
  `ValidationException`; a call AWS never answered (`DispatchException` -> `NoResponseException`);
  an attempt that is not an MPL exception (a caller's keyring inside a multi keyring failing with
  its own exception, `MultiKeyring.java:189-194`) is thrown unchanged, as when a caller's materials
  manager throws it directly (pending decision item 4);
  (4) "for another key": an MPL `NoMatchingDataKeyException` with no failures
  (`KmsDataKeys.java:267`) or an MPL `ValidationException` with no cause and no service, which is
  how the raw keyrings report an encrypted data key for another key (`RawAesKeyring.java:166`):
  `NoMatchingDataKeyException`. A malformed EDK under the raw AES keyring's own key is also a
  causeless `ValidationException` (`RawAesKeyring.java:209-211`), so it is reported as (4) until
  the MPL tells them apart.
- `isRetryable()`: the MPL exception's `isRetryable()`, which is true when any attempt is
  retryable (`NoMatchingDataKeyException.isRetryable`); false for failures the DB-ESDK or
  StructuredEncryption detected.
- A plaintext item read under a policy that forbids it: `MissingEncryptionAttributesException`
  (Dafny message kept: "Encrypted item missing expected header and footer attributes").
- Hierarchy (O-001, O-006): every class is a direct `final` subclass of
  `DynamoDbEncryptionException` (the `ValidationException` subclasses stay under it); each has
  `builder()` returning a narrowing `Builder` with `message`, `cause`, `service`, `resource`,
  `awsErrorCode`, `requestId`, `retryable`. The four details and `isRetryable()` are on the parent,
  as on the StructuredEncryption and MPL parents.

## 2. Non-obvious
- A wrong logical table name, a changed partition key or a wrong key under the right name makes the
  raw AES keyring's AES-GCM unwrap fail (the name and key values are in the encryption context the
  EDK binds), so those are `VerificationFailedException`, not `NoMatchingDataKeyException`.
- Decrypt drops `aws_dbe_` attributes (Dafny `DynamoToStruct.dfy:120`).

## 3. Not covered (listed for the operator, run 2026-11-30-3)
- `NoMatchingDataKeyException.encryptedDataKeys()`: needs the public `EncryptedDataKeyDescription`
  (D-012 gates its operation) or another element type.
- `DynamoDbItemEncryptorException` (not under `DynamoDbEncryptionException`) still reports the
  item encryptor's own checks (missing key attribute, configuration).
- The beacon key read lets MPL exceptions out; fixed by beacon component A (O-025): `internal.mpl.MplBeaconKeyMaterials` converts every MPL failure with `MplFailures.fromMpl`.
- `retryKind()` and `AccessDeniedException.isCredentialsFailure()` (FailureHandler) are not built.
- A customer CMM or keyring's own non-MPL exception passes through, directly or as a keyring
  attempt (decision item 4: `CustomComponentException`, O-002 4D / D-015).
