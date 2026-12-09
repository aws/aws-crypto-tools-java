# FullCauseChain (D-044, replaces D-030)

Each library sets the exception it caught as the cause, as the AWS SDK for Java v2 does, and the
whole chain is kept. Sources: DB-ESDK `origin/main` 2c5c6d2e and MPL `origin/main` dab800a2a
(fetched 2026-12-09, unchanged since 2026-12-08). Dafny has no causes: an error wraps the inner
error as a datatype value (`AwsCryptographyMaterialProviders(e)`,
`AwsCryptographyDbEncryptionSdkStructuredEncryption(e)`), so nothing here is Dafny behavior to
port. The shape is D-044 and PR #16 head 5929f1b `errorhandling/FailureHandler.java` ("DB-ESDK
AccessDeniedException / caused by: a StructuredEncryption exception / caused by: an MPL exception /
caused by: KmsException").

AWS SDK reference (sdk-core 2.31.48 sources jar in the Gradle cache): `SdkException.Builder.cause`
"Specifies the exception that caused this exception to occur" (`SdkException.java:111`), stored as
given; `messageFromBuilder` (`:59-67`); D-044 cites `ThrowableUtils`, `AmazonSyncHttpClient`,
`CombinedResponseHandler`, `RetryableStageHelper` for one level per wrap.

## 1. The rule, one place per library
- MPL: `MaterialProvidersException`'s constructor stores the cause as given (undoes FlatCauses).
  `awsErrorCode()`/`requestId()` read the direct cause again, so a multi keyring's
  `InvalidMaterialsException` for a child KMS failure again has a null `awsErrorCode()` (its cause
  is the child's MPL exception), as before FlatCauses.
- MPL `NoMatchingDataKeyException`: `failures()` lists every attempt. With exactly one attempt that
  attempt is the cause (not also suppressed, which would print it twice); with several, each is a
  suppressed exception and there is no cause, because none alone caused it (the SDK's retry stage
  keeps earlier attempts as suppressed too). Without this, a decrypt failure's chain would stop at
  the MPL's `NoMatchingDataKeyException`, and D-044's KMS example (a single KMS keyring on decrypt)
  could not reach `KmsException` through causes. Rust collapses a one-error collection to the error
  itself (`aws-crypto-tools-rust` origin/main ffed590e, `mpl/src/error.rs:335-339`, local ref read,
  not fetched); the Java MPL keeps its kind and makes the error the cause instead.
- StructuredEncryption: `CmmMaterialResolver.sameKind` and `undecodableKey` set the MPL exception as
  the cause.
- DB-ESDK: `DynamoDbEncryptionException`'s constructor stores the builder's cause as given.
  `MplFailures`: `fromStructuredEncryption`/`fromMpl` set the caught exception as the cause; a
  decrypt-materials failure's thrown exception has the StructuredEncryption exception as the cause;
  each `failures()` entry has its attempt (the MPL exception, or the AWS SDK exception a caller's
  keyring let through) as the cause; a DB-ESDK exception a caller's keyring threw is kept as the
  attempt unchanged.

## 2. Observable
- KMS AccessDenied on decrypt with one KMS keyring: DB-ESDK `AccessDeniedException` -> SE
  `NoMatchingDataKeyException` -> MPL `NoMatchingDataKeyException` -> MPL `AccessDeniedException`
  -> `KmsException`. On encrypt: DB-ESDK X -> SE X -> MPL X -> `KmsException`.
- `errorCode()`/`requestId()` find the AWS exception through the chain for a single attempt. With
  several attempts the MPL exception has no cause, so they are empty until SharedDetails (D-043).
- `printStackTrace` reaches the bottom exception's own frames ("Caused by: ...KmsException").
- Kinds and messages are unchanged.
- Test server `ErrorClassifier` searches causes and suppressed for the MPL attempts; unchanged code.

## 3. Non-obvious
- MPL old-API adapter (`mpl/src/test/.../oldapi/.../internal/Errors.java`): 6a403d4 reverted; a
  `NoMatchingDataKeyException` whose only attempt is a raw `SdkException` must still map to a
  collection, so the "surface the SDK exception" rule skips `NoMatchingDataKeyException`.
- The module-specific types (`DynamoToStructException`, ...) are causes as before; OneErrorFormat
  deletes them.

## 4. Non-goals
- Shared details for several attempts (SharedDetails). Wrapped messages (WrappedMessages).

## 5. Source pointers
- `mpl/.../exceptions/MaterialProvidersException.java`, `NoMatchingDataKeyException.java`
- `structured-encryption/.../internal/mpl/CmmMaterialResolver.java`
- `dbesdk/.../exceptions/DynamoDbEncryptionException.java`, `dbesdk/.../internal/mpl/MplFailures.java`
