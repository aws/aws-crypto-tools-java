# MultiAttemptKind (D-031, D-023, D-038; run 2026-12-04-2 decisions 2, 4, 5, 6)

Which DB-ESDK kind a failed decrypt-materials call with several keyring attempts gets, and
`failures()`. Sources: DB-ESDK `origin/main` 2c5c6d2e and MPL `origin/main` dab800a2a (fetched
2026-12-08). Dafny reports the attempts as an opaque `CollectionOfErrors` (MPL
`Keyrings/MultiKeyring.dfy`, `AwsKmsKeyring.dfy` OnDecrypt) with no kind, so the failing inputs are
Dafny's (D-040) and only the native kind is new: D-031's rule and the provisional order from the
assignment (the native Rust ESDK's, operator doc cKbsHyYF0upr section 5).

## 1. Rule (`internal.mpl.MplFailures.decryptMaterialsFailure`)
- Attempts: the MPL `NoMatchingDataKeyException.failures()`, nested ones expanded in place (flat, in
  the order tried). Each becomes the DB-ESDK exception of its kind (`failures()`), with its own
  service, resource, cause and retry kind:
  - an MPL exception: `sameKind` (INCORRECT_DATA_KEY and NO_MATCHING_DATA_KEY ->
    `NO_MATCHING_DATA_KEY`; CONFLICT -> SERVICE; ENCRYPTION_CONTEXT_MISMATCH -> VERIFICATION_FAILED);
  - an AWS SDK exception a caller's keyring let through: classified by the MPL's `AwsErrors.from`,
    then `sameKind` (D-034's "an AWS SDK error it let through is reported as that error's kind");
  - anything else (a caller's keyring's own exception): `CustomComponentException`, cause the
    caller's exception. When it decides, the caller's exception is thrown unchanged (as before,
    until CustomComponentErrors).
- Deciding attempt: the only one; else the first retryable one; else the first of the first kind in
  `KIND_PRIORITY` = ACCESS_DENIED, RESOURCE_NOT_FOUND, THROTTLING, NO_RESPONSE, SERVICE,
  INVALID_MATERIALS, VERIFICATION_FAILED, SECURITY_PROVIDER, NO_MATCHING_DATA_KEY; else the first.
  D-031 step 2 ("the kind all share") is implied: the order then picks the first of them.
- The thrown exception: the deciding attempt's kind, service, resource, cause and retry kind, so it
  is retryable exactly when an attempt is. A caller's exception that wraps a retryable AWS SDK
  exception is not a retryable attempt (the MPL's own `isRetryable()` still says the MPL call is,
  because its `findCause` searches suppressed exceptions); listed for the operator.
  `failures()` = every attempt; the StructuredEncryption exception suppressed. No attempts at all
  (the keyring found no encrypted data key for it): `NoMatchingDataKeyException`, empty `failures()`.
- `failures()` on every other exception: empty, unmodifiable. Builders gain `failures(List)`.

## 2. Retry (D-038, MPL)
- `AwsErrors.isRetryable(SdkException)`: aws-core 2.31.48 `AwsRetryStrategy.configure` over sdk-core
  `SdkDefaultRetryStrategy.configure`: `RetryUtils.isThrottlingException`, `isClockSkewException`,
  `isRetryableException`; status 500/502/503/504 (`SdkDefaultRetrySetting.RETRYABLE_STATUS_CODES`);
  error codes PriorRequestNotComplete, RequestTimeout, RequestTimeoutException, InternalError
  (`AwsErrorCode.RETRYABLE_ERROR_CODES`, `@SdkInternalApi`, so copied); the exception or a cause is a
  `RetryableException`, `IOException` or `ApiCallAttemptTimeoutException` (`UncheckedIOException`
  always has an `IOException` cause).
- `MaterialProvidersException.isRetryable()`: interrupted -> false; THROTTLING -> true; with an SDK
  cause -> the rule above; else NO_RESPONSE -> true. Changes: a 5xx answer is retryable (was not);
  an `ApiCallTimeoutException` is not (was). `NoMatchingDataKeyException` uses the rule for raw SDK
  attempts. The DB-ESDK's `RetryKind`: throttling -> THROTTLING; another answer -> SERVER; no answer
  -> TRANSIENT.

## 3. MPL `Rsa.decrypt`
- `InvalidCipherTextException` or `DataLengthException` (the ciphertext is not one the key and
  padding produce) -> `VerificationFailedException`; any other `RuntimeException` ->
  `SecurityProviderException` (was: everything VerificationFailed).

## 4. Consequences of the provisional order (listed for the operator)
- A malformed encrypted data key under the keyring's own key (VALIDATION) next to an encrypted data
  key for another key is now `NoMatchingDataKeyException` (VALIDATION is unlisted). Alone it is
  still `ValidationException`.
- A caller's keyring failure next to an encrypted data key for another key is
  `NoMatchingDataKeyException` (CUSTOM_COMPONENT is unlisted); it was the caller's exception.
- An AWS error next to a failed decryption is the AWS error's kind (was VerificationFailed, D-020).
- A SECURITY_PROVIDER attempt is `SecurityProviderException` (was VerificationFailed).

## 5. Source pointers
- `dbesdk/.../internal/mpl/MplFailures.java`, `dbesdk/.../exceptions/DynamoDbEncryptionException.java`
- `mpl/.../internal/AwsErrors.java`, `mpl/.../exceptions/{MaterialProvidersException,NoMatchingDataKeyException}.java`, `mpl/.../internal/primitives/Rsa.java`
