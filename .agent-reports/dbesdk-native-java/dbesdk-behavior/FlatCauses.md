# FlatCauses (D-030, D-033)

A library exception's cause is the original outside exception, or none; the library exceptions in
between are suppressed. Sources: DB-ESDK `origin/main` 2c5c6d2e and MPL `origin/main` dab800a2a
(fetched 2026-12-08). Dafny has no causes: an error wraps the inner error as a datatype value
(`AwsCryptographyMaterialProviders(e)`, `AwsCryptographyDbEncryptionSdkStructuredEncryption(e)`),
and the transpiled Java chains them, so nothing here is Dafny behavior to port; the shape is D-030
and PR #16 head 32a723e `errorhandling/FailureHandler.java` (class Javadoc: "DB-ESDK
AccessDeniedException ... cause: KmsException ... suppressed: the exceptions from StructuredEncryption
and the MPL").

## 1. The rule, one place per library
- MPL: `MaterialProvidersException`'s constructor. A `cause` that is a `MaterialProvidersException`
  is added with `addSuppressed`, and its cause (already outside or null) becomes the cause.
  `awsErrorCode()`/`requestId()` read the resulting cause, so a multi keyring's
  `InvalidMaterialsException` for a child KMS failure now carries the child's AWS code. Reached in
  main code by `MultiKeyring.onEncrypt` (child failure) and `EcKeys` 108 (point decode); public
  constructors given an MPL cause by a caller behave the same.
- StructuredEncryption: `CmmMaterialResolver.withMplBelow` (the only places SE wraps an MPL
  exception: `sameKind`, `undecodableKey`). SE's exceptions package may not depend on MPL
  exception types (SE `ArchitectureTest`), so the rule lives in `internal.mpl`, not in the builder.
- DB-ESDK: `DynamoDbEncryptionException`'s constructor. A cause that is a DB-ESDK,
  StructuredEncryption or MPL exception is suppressed and its cause taken.
- `MplFailures` reads the MPL exception from the SE exception's suppressed list (`mplBelow`), not
  its cause. For a decrypt-materials failure the deciding attempt's cause is the cause (an MPL
  attempt's AWS SDK exception, or none) and the SE exception is suppressed.

## 2. Observable
- `getCause()` on a DB-ESDK exception: the AWS SDK exception (KMS/DynamoDB answer or client
  failure), a JCE exception (`AEADBadTagException` from a field decryption, an undecodable key's
  JCE failure), or null. Library exceptions are reachable only through `getSuppressed()`.
- A printed stack trace has no "Caused by:" naming an encryption-library class; the repeated
  outside exception prints as Java's `[CIRCULAR REFERENCE: ...]`.
- Kinds, messages and metadata other than the MPL `awsErrorCode` above are unchanged.
- The test server's `ErrorClassifier` lists the attempts of the first MPL
  `NoMatchingDataKeyException` it finds through causes and suppressed exceptions (it used to take
  the first exception with suppressed exceptions on the cause chain). Its `[encountered: ...]` text
  is unchanged except for a decrypt where an AWS answer was among the attempts: there it used to
  list the StructuredEncryption message (already suppressed at this component's base) and now lists
  the attempts.

## 3. Non-obvious
- StructuredEncryption's public builders keep a library cause as given; only `CmmMaterialResolver`
  flattens, because SE's `ArchitectureTest` keeps MPL types out of its exceptions package. Every
  other SE `.cause(` passes a JCE exception.
- The module-specific types (`DynamoToStructException`, `BeaconException`, ...) are not treated as
  library exceptions; OneErrorFormat (component 5) deletes them. Until then the nesting-depth
  `InvalidItemException` keeps a `DynamoToStructException` cause.
- A field's `AEADBadTagException` is not reachable by changing an item: the footer's HMAC fails
  first, with no cause.

## 4. Non-goals
- No change to which kind a failure gets (MultiAttemptKind, component 3).

## 5. Source pointers
- `mpl/.../exceptions/MaterialProvidersException.java`, `mpl/.../keyrings/MultiKeyring.java` 125-129
- `structured-encryption/.../internal/mpl/CmmMaterialResolver.java` (`sameKind`, `withMplBelow`)
- `dbesdk/.../exceptions/DynamoDbEncryptionException.java`, `dbesdk/.../internal/mpl/MplFailures.java`
- `test-server/dbesdk/.../error/ErrorClassifier.java`
