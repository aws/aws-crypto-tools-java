# MergeMain (D-095): origin/main's MPL base exception on this branch

Taking main's `ErrorKind` also supersedes D-022's MPL split (`VerificationFailedException`,
`SecurityProviderException`, `IncorrectDataKeyException`, `NoResponseException`) for the MPL classes; the DB-ESDK
keeps its own kinds.

origin/main eb51b79e (#34) adds the MPL's `exceptions/` base: `ErrorKind` (13 kinds), `MaterialProvidersException`
(builder constructor, `Optional` accessors, `retryKind()`, `getMessage()` with details), `Resource` (`type()`, abstract
`toString()`), `ResourceType`, `RetryKind`, `Service` (display names). The branch had its own versions of five of these
files. D-095: take main's side and adapt the branch's subclasses, StructuredEncryption and the DB-ESDK.

There is no Dafny behavior to port: Dafny's MPL reports `AwsCryptographicMaterialProvidersException`,
`CollectionOfErrors` and opaque errors, with no kinds, services or retry information
(`AwsCryptographicMaterialProviders/dafny/AwsCryptographicMaterialProviders/Model/*.smithy`, MPL origin/main
dab800a2). What must stay is the DB-ESDK's observable behavior on every path, which the branch's tests pin.

## 1. Files taken from main
`ErrorKind`, `MaterialProvidersException`, `Resource`, `ResourceType`, `RetryKind`, `Service`, `package-info`, and
main's two tests, byte for byte. `mpl/build.gradle.kts` and `mpl/gradle.properties`: main's change (the `aws-core`
dependency and `awsSdkVersion`) on top of the branch's file, because main's whole file has no KMS, DynamoDB,
Bouncy Castle, examples or reference-MPL setup and the branch's MPL does not build without them.

## 2. One final subclass per main kind
Main's `ErrorKind` has `CRYPTOGRAPHIC`, `DISPATCH` and `CUSTOM_COMPONENT` and lacks the branch's
`INCORRECT_DATA_KEY`, `VERIFICATION_FAILED`, `SECURITY_PROVIDER`, `NO_RESPONSE` ("Each kind has exactly one exception
class", main's `ErrorKind` Javadoc). So:
- `VerificationFailedException` and `SecurityProviderException` become `CryptographicException`, the name the MPL
  work branch uses (origin/mpl-native-java-unverified 9693d71, `exceptions/CryptographicException.java`).
- `NoResponseException` becomes `DispatchException` (same source).
- `IncorrectDataKeyException`, the raw AES and raw RSA keyrings' "EncryptedDataKey i did not match" attempt, becomes a
  `NoMatchingDataKeyException` with no failures. The MPL work branch uses `ValidationException` there; that would
  change the DB-ESDK's kind for a raw keyring that finds no key from `NoMatchingDataKeyException` to
  `ValidationException`, so it is listed for the operator instead (decision list).
- `CustomComponentException` is added for main's `CUSTOM_COMPONENT`, so every kind has its class (main's `ErrorKind`
  and `package-info` Javadoc) and a customer's component can throw it (main's `AbstractBuilder` Javadoc). The MPL
  itself still passes a caller's component's exceptions through unchanged; wrapping them is the MPL owners' call
  (listed).
Each subclass keeps its public constructors (message; message, cause; message, cause, service, resource) and adds
`builder()` (main's `AbstractBuilder`). The constructors build through the builder, so both set the retry kind the
same way.

## 3. Retry kind
Main fixes the retry kind when the exception is built: the class's default, overridden per instance; empty when an
`InterruptedException` is among the causes. The branch computed `retryable()` on each call from the chain. Kept
equal for every producer:
- Class defaults: `ThrottlingException` `THROTTLING`, `DispatchException` `TRANSIENT`, every other class none.
- `AwsErrors.from` sets it from the SDK exception: `THROTTLING` for a `ThrottlingException`; otherwise, when
  `isRetryable(e)`, `THROTTLING` if `RetryUtils.isThrottlingException(e)`, `SERVER` for an `SdkServiceException`,
  else `TRANSIENT` (the rule `MplFailures.retryKind(SdkException)` used); none when not retryable. This is
  `AwsErrors.retryKind(SdkException)`.
- Every other class's builder, when given a cause and no explicit retry kind, takes it from the first AWS SDK
  exception among the cause, its causes and its suppressed exceptions (`AwsErrors.retryKindOf(cause, default)`,
  searched as `findCause` searches), else the class default. This is the branch's old `retryable()`: own kind
  (`THROTTLING`, `NO_RESPONSE`), else the first `SdkException` in the chain. MPL exceptions in the chain are not
  consulted, as before. `ThrottlingException` is `THROTTLING` whatever the cause.
- `NoMatchingDataKeyException.retryKind()`: its own (its builder takes it from a cause as the others do), else the
  first attempt's that has one: an MPL attempt's `retryKind()`, or for any other attempt the first AWS SDK exception
  in its chain per the rule above (the branch searched the whole chain too); empty when interrupted. A changed
  order of preference (first attempt with a kind, where the old DB-ESDK rule took the first SDK exception anywhere)
  reaches only `MplFailures.fromMpl`/`fromComponent` with an MPL no-match failure; listed.

## 4. Resources
Each branch resource implements `type()` (`KmsKeyResource` `KMS_KEY`, `BranchKeyResource` `BRANCH_KEY`,
`KeyStoreTableResource` `DYNAMODB_TABLE`, `KeyringResource` `KEYRING`) and prints as main's Javadoc shows:
`KMS key <id>`, `branch key <id>`, `DynamoDB table <name>`, `keyring <name>` (main `Resource.toString` Javadoc;
main's test `SampleResource` prints `keyring my-keyring`). Identifiers only (D-036).

## 5. Accessors (main supersedes D-077 for the MPL)
`service()`, `resource()`, `errorCode()`, `requestId()` return `Optional`; `awsErrorCode()` is gone (main's name is
`errorCode()`), and both read the first `AwsServiceException` that `findCause` finds instead of the direct cause only
(supersedes D-049 for the MPL). StructuredEncryption copies them with `.orElse(null)` into its own nullable fields.

## 6. StructuredEncryption and DB-ESDK kinds
- `CRYPTOGRAPHIC` is told apart by its cause (StructuredEncryption `internal.mpl.MplCryptographicFailures`, used by
  both libraries), which keeps every branch kind: no cause (the ECDH commitment check), an `AEADBadTagException`, or
  Bouncy Castle's `InvalidCipherTextException`/`DataLengthException` (the RSA unwrap, matched by class name because
  StructuredEncryption doesn't depend on Bouncy Castle) is `VerificationFailedException`; any other cause (the former
  `SecurityProviderException` sites, all with a JCA `GeneralSecurityException` or a Bouncy Castle `RuntimeException`
  cause) is `SecurityProviderException`. Every former producer was read at 41bf972 (`git grep` over `mpl/src/main`).
- `DISPATCH` maps to `NoResponseException` in both.
- `CUSTOM_COMPONENT` maps to the DB-ESDK's `CustomComponentException`: a caller's component that throws the MPL's
  `CustomComponentException` is reported as the same kind, as D-034 says for a library class. StructuredEncryption
  reports it as its own `CustomComponentException` (D-101, O-019), with the MPL exception as the cause; the DB-ESDK
  turns that into its `CustomComponentException` whose cause is the MPL exception the caller threw (D-018), not
  StructuredEncryption's. This path exists because an MPL keyring or materials manager passes a nested caller
  component's exception through (`MultiKeyring` generator, `DefaultCryptographicMaterialsManager`'s keyring). A
  StructuredEncryption `CustomComponentException` with no cause (only a direct call builds one) keeps
  StructuredEncryption's exception as the cause.
- Retry: StructuredEncryption's `retryable()` and the DB-ESDK's retry kind read the MPL's `retryKind()`, mapped
  constant for constant (`THROTTLING`, `TRANSIENT`, `SERVER`, D-078).
- `KIND_PRIORITY` keeps its order; `SECURITY_PROVIDER` stays in the list for DB-ESDK attempts that are DB-ESDK
  exceptions (a caller's supplier).

## 7. Messages
Main's `getMessage()` is the built message followed by ` (<service>, <resource>, <error code>, Request ID: <id>)` for
the parts present. StructuredEncryption and the DB-ESDK copy `getMessage()` (D-046, D-062), so a converted MPL failure
now carries that suffix too, for example
`<SDK message> (AWS KMS, KMS key arn:aws:kms:us-west-2:111122223333:key/k, AccessDeniedException, Request ID: r)`.
An MPL exception with no service, resource or AWS cause has no suffix, so its message is unchanged. The DB-ESDK
exception's own `getMessage()` adds nothing (unchanged). Values: the resource suffix holds only identifiers, so the
secret-leak test (D-036) is re-run unchanged.

## 8. Source pointers
Main: `mpl/src/main/java/software/amazon/cryptography/materialproviders/exceptions/*` at eb51b79e. Branch:
`internal/AwsErrors.java`, `keyrings/MultiKeyring.java` 129, `internal/keystore/KeyStoreOperations.java` 143,
`keyrings/DefaultClientSupplier.java` 58, `keyrings/RawAesKeyring.java` 168, `keyrings/RawRsaKeyring.java` 196;
StructuredEncryption `exceptions/StructuredEncryptionException.java`, `internal/mpl/CmmMaterialResolver.java`
`sameKind`; DB-ESDK `dynamodb/internal/mpl/MplFailures.java`; test server `server/error/ErrorClassifier.java`.
