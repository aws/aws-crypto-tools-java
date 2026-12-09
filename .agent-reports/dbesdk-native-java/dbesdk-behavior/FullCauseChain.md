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
- MPL `NoMatchingDataKeyException`: unchanged from before FlatCauses. No cause; every attempt is in
  `failures()` and is a suppressed exception, so a printed trace shows each attempt with its own
  chain. Review 1 found that making a single attempt the cause (the first session's draft) is an
  unapproved change to a public MPL exception; it is listed as a decision instead.
- StructuredEncryption: `CmmMaterialResolver.sameKind` and `undecodableKey` set the MPL exception as
  the cause.
- DB-ESDK: `DynamoDbEncryptionException`'s constructor stores the builder's cause as given.
  `MplFailures`: `fromStructuredEncryption`/`fromMpl` set the caught exception as the cause; a
  decrypt-materials failure's thrown exception has the StructuredEncryption exception as the cause;
  each `failures()` entry has its attempt (the MPL exception, or the AWS SDK exception a caller's
  keyring let through) as the cause. A caller's own exception (a DB-ESDK one included) is a
  `CustomComponentException` in `failures()` and, when it decides, is thrown unchanged, as before.
- DB-ESDK `errorCode()`/`requestId()`: for an exception with `failures()`, the value every attempt
  has, else empty (D-043's rule for these two, built here because the attempts are no longer in the
  cause chain; without it a single-attempt decrypt failure would lose its error code). Otherwise
  read from the cause chain (D-029).

## 2. Observable
- KMS AccessDenied on encrypt: DB-ESDK X -> SE X -> MPL X -> `KmsException`.
- KMS AccessDenied on decrypt with one KMS keyring: DB-ESDK `AccessDeniedException` -> SE
  `NoMatchingDataKeyException` -> MPL `NoMatchingDataKeyException`, which holds the MPL
  `AccessDeniedException` (cause `KmsException`) as a suppressed exception and in `failures()`.
  D-044's decrypt example chain therefore holds for the encrypt leg; on decrypt the attempt is one
  suppressed level down. Listed for the operator.
- `printStackTrace` reaches the bottom exception's own frames on both legs ("Caused by:
  ...KmsException", under "Suppressed:" on decrypt).
- Kinds and messages are unchanged.
- Test server `ErrorClassifier.findAttempts` walks the cause chain only (the MPL holder is in it).

## 3. Non-obvious
- MPL old-API adapter (`mpl/src/test/.../oldapi/.../internal/Errors.java`): 6a403d4 reverted; with
  a child's MPL exception as the cause, a multi keyring's exception has no SDK cause, so the
  adapter reports it as it did before FlatCauses.
- The module-specific types (`DynamoToStructException`, ...) are causes as before; OneErrorFormat
  deletes them.

## 4. Non-goals
- `service()`/`resource()` shared rule (SharedDetails). Wrapped messages (WrappedMessages).

## 5. Source pointers
- `mpl/.../exceptions/MaterialProvidersException.java`, `NoMatchingDataKeyException.java`
- `structured-encryption/.../internal/mpl/CmmMaterialResolver.java`
- `dbesdk/.../exceptions/DynamoDbEncryptionException.java`, `dbesdk/.../internal/mpl/MplFailures.java`
