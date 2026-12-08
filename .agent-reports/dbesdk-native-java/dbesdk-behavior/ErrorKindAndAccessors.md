# ErrorKindAndAccessors (D-028, D-029, D-041, D-040's Javadoc rule)

`ErrorKind`, `kind()`, and the `Optional` accessors on `DynamoDbEncryptionException`.
Sources: DB-ESDK `origin/main` 2c5c6d2e and MPL `origin/main` dab800a2a (fetched 2026-12-08). Dafny
has no error kinds or metadata accessors: each module raises its own error datatype
(`DynamoDbEncryption/dafny/*/Model/*.smithy` error structures carry only `message`), so there is no
Dafny behavior to port. The shape comes from D-028, D-029 and PR #16 head 32a723e
(`errorhandling/FailureHandler.java`, `examples/ManipulationUtils.java`).

## 1. Public surface (`dynamodb.exceptions`)
- `ErrorKind`: the 17 constants of D-028's table, in that order. Javadoc: a `switch` needs a
  `default` branch (D-040, doc Q15).
- `DynamoDbEncryptionException.kind()`: abstract; each class returns its own constant, named after
  the class (`NoMatchingDataKeyException` -> `NO_MATCHING_DATA_KEY`). `ValidationException` is not
  final; its three subclasses override `kind()`.
- `service()` -> `Optional<Service>`, `resource()` -> `Optional<Resource>`, `retryKind()` ->
  `Optional<RetryKind>`: stored, set by the builders.
- `errorCode()`, `requestId()` -> `Optional<String>`: not stored; read from
  `findCause(AwsServiceException.class)` (`awsErrorDetails().errorCode()`, `requestId()`). The
  builders lose `awsErrorCode(String)` and `requestId(String)`.
- `findCause(Class<T>)` -> `Optional<T>`: the first match walking `getCause()` from this exception's
  cause; stops on a cycle. Suppressed exceptions are not searched (D-029: "in the cause chain").
- `AccessDeniedException.isCredentials()`: true when `errorCode()` is one of the codes with which
  AWS KMS and DynamoDB reject the credentials: `UnrecognizedClientException`,
  `InvalidSignatureException`, `IncompleteSignature`, `IncompleteSignatureException`,
  `MissingAuthenticationTokenException`, `ExpiredTokenException` (the credentials subset of the MPL's
  `AwsErrors.ACCESS_DENIED_CODES`, `mpl/.../internal/AwsErrors.java` 38-48).
- `CustomComponentException` (kind `CUSTOM_COMPONENT`): the class only, so that every kind has a
  class; component 4 (CustomComponentErrors) builds the conversion.

## 2. Conversion (`internal.mpl.MplFailures`)
- No longer copies `awsErrorCode`/`requestId`; they come from the cause chain, which still runs
  DB-ESDK -> StructuredEncryption -> MPL -> AWS SDK until FlatCauses (component 2).
- One exception: a decrypt-materials `ServiceException` (an AWS answer among several attempts)
  used to copy the first AWS-answered attempt's code and request ID, which the cause chain doesn't
  reach (the attempts are the MPL `NoMatchingDataKeyException`'s `failures()`, not its cause). Its
  cause is now that attempt's AWS SDK exception, and the StructuredEncryption exception is
  suppressed: D-030's shape, applied early on this path.

## 3. Non-obvious
- A missing-credentials failure is an SDK client exception, which the MPL classifies as
  `VALIDATION` (`AwsErrors.java` 74-78), so it is a DB-ESDK `ValidationException` and never reaches
  `isCredentials()`. The SDK has no distinct class for it (`SdkClientException`, message only).
  Listed for the operator.
- `errorCode()` is empty for an AWS answer with no error details, and the request ID is still
  present.

## 4. Non-goals
- MPL and StructuredEncryption accessors stay nullable and keep `awsErrorCode()`. D-029 replaces
  D-022's "nullable accessors", which could mean the MPL too; listed for the operator.
- Kind names may change in code review (D-041); they live only in `ErrorKind`.

## 5. Source pointers
- `dbesdk/src/main/java/.../dynamodb/exceptions/{ErrorKind,DynamoDbEncryptionException,AccessDeniedException,CustomComponentException}.java`
- `dbesdk/src/main/java/.../dynamodb/internal/mpl/MplFailures.java`
- sdk-core 2.31.48 `SdkRequest.java` 35, 48 (`Optional` accessors for optional values); aws-core
  2.31.48 `AwsServiceException.awsErrorDetails()`, `SdkServiceException.requestId()`.
