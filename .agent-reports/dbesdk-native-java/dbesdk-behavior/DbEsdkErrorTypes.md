# DbEsdkErrorTypes (D-021, with D-013, O-024)

The DB-ESDK's own error metadata types, and how a DB-ESDK exception fills them in from the MPL.
Sources: DB-ESDK `origin/main` 2c5c6d2e and MPL `origin/main` dab800a2a (fetched 2026-12-04): no
Smithy model or `.dfy` file in `DynamoDbEncryption/dafny/` declares a service, resource or retry
field (`git grep -n "retry\|Retry" origin/main -- 'DynamoDbEncryption/dafny/**/*.smithy'` finds
nothing), so Dafny has no behavior to port here; the shape comes from D-021 and the operator's
PR #16 examples (9196b40: `errorhandling/FailureHandler.java`,
`customcomponent/CustomKeyringErrorsExample.java` 247-256,
`customcomponent/PartitionSelectorErrorsExample.java` 226-236) and `examples/ManipulationUtils.java`
on this branch (65-70). Native MPL: this worktree's `mpl/` (`exceptions/`, `internal/AwsErrors.java`).

## 1. Public surface (`dynamodb.exceptions`)
- `Service`: `KMS`, `DYNAMODB` (the MPL's two values).
- `RetryKind`: `THROTTLING`, `TRANSIENT` (no answer: transport failure or timeout), `SERVER` (AWS
  answered with an error its SDK marks retryable). Names from the error-handling proposal
  (`proposed-error-api-names.md` 54); listed for the operator.
- `Resource`: sealed interface, `Serializable`, permits `KmsKeyResource` (`keyId()`, `region()`),
  `BranchKeyResource` (`id()`), `KeyStoreTableResource` (`name()`), `KeyringResource` (`name()`),
  `EncryptedTableResource` (`name()`). Each is a final class with `of(String)`, value equality and
  `toString`, as in the MPL.
- `DynamoDbEncryptionException`: `service()`, `resource()`, `awsErrorCode()`, `requestId()`,
  `isRetryable()`, `retryKind()`; each layer holds its own copy. `isRetryable()` is
  `retryKind() != null`. Builders take `retryKind(RetryKind)` (replacing `retryable(boolean)`, so
  no exception can be retryable with no kind).

## 2. Conversion (`internal.mpl.MplFailures`)
- MPL `Service` -> same-named DB-ESDK `Service` (exhaustive switch: a new MPL value fails to
  compile until mapped).
- MPL resource -> DB-ESDK resource of the same name and value; `KmsKeyResource.of(mpl.arn())`. An
  MPL resource type the DB-ESDK doesn't know -> null.
- `retryKind`: null unless the MPL failure `isRetryable()` (which is false whenever an
  `InterruptedException` is a cause). Then: MPL `THROTTLING` -> `THROTTLING`; `DISPATCH` ->
  `TRANSIENT`; a decrypt-materials `NoMatchingDataKeyException` -> the kind of its first retryable
  attempt, recursively, or of a bare retryable `SdkException` attempt; otherwise from the first
  `SdkException` cause: an `SdkServiceException` that is a throttling exception -> `THROTTLING`,
  any other `SdkServiceException` -> `SERVER`, a client-side one -> `TRANSIENT`.
- StructuredEncryption failures: the kind of the MPL exception that is the SE exception's cause;
  null when there is none (a failure SE or the DB-ESDK detected).

## 3. Non-obvious
- The MPL marks a 5xx answer retryable only if the AWS SDK exception's `retryable()` is true, which
  `SdkServiceException` returns false for by default (sdk-core 2.31.48
  `SdkServiceException.java` 95-103, `SdkException.java` 84-86). So a KMS `KMSInternalException`
  is not retryable today, and `SERVER` is reached only for SDK subclasses that override
  `retryable()`. FailureHandler's comment ("One check covers throttling, timeouts and server
  errors") expects server errors to be retryable: listed for the operator.
- `AwsErrors.from` classifies throttling by code before `isThrottlingException()`, so the MPL
  exception's kind is already `THROTTLING` for a throttled answer.

## 4. Non-goals
- StructuredEncryption keeps the MPL's types on its own exceptions (O-013); D-021 covers only the
  DB-ESDK. Listed for the operator.
- `isCredentialsFailure()` and the decrypt kind rule (D-020) are later components.

## 5. Source pointers
- `mpl/src/main/java/software/amazon/cryptography/materialproviders/exceptions/{Service,Resource,KmsKeyResource,BranchKeyResource,KeyStoreTableResource,KeyringResource,MaterialProvidersException,NoMatchingDataKeyException}.java`
- `mpl/src/main/java/software/amazon/cryptography/materialproviders/internal/AwsErrors.java` 61-99
- PR #16 head 9196b40, files named above.
