# RetryableRename (D-045, D-047)

`isRetryable()` becomes `retryable()` on every native exception that has it, as the AWS SDK's
`SdkException.retryable()` (sdk-core 2.31.48 `SdkException.java:84`, cited by D-045). A rename only:
the value each exception returns does not change. Dafny DB-ESDK 2c5c6d2e and MPL dab800a2a have no
retry accessor (`git grep -i retryable origin/main -- '*.dfy'` finds nothing in either), so there is
no Dafny behavior to port and no failing input changes (D-040).

## 1. Renamed
- DB-ESDK `DynamoDbEncryptionException.isRetryable()` and every reference (`MplFailures`,
  `VerificationFailedException` Javadoc, tests).
- Native MPL `MaterialProvidersException.isRetryable()` and its override in
  `NoMatchingDataKeyException`, every caller and test (including the native-API tests under
  `mpl/src/test/.../oldapi/`, which call the native exceptions), the MPL ESDK example
  `ErrorHandlingExample`, `mpl/build.gradle.kts`'s comment, `mpl/docs/api-and-migration.md`.

## 2. Not renamed, and why
- StructuredEncryption: its exceptions (`StructuredEncryptionException` and subclasses) have no
  `isRetryable()` today, so there is nothing to rename. Adding a `retryable()` would be new API,
  listed for the operator.
- `mpl/.../internal/AwsErrors.isRetryable(SdkException)`: a static predicate on an argument, not an
  exception accessor; it keeps the `is` form, as the SDK's own `RetryUtils.isRetryableException(e)`
  does.
- The old-API adapter (`mpl/src/test/.../oldapi/.../internal/Errors.java`) mirrors the Dafny-compiled
  API, which has no retry accessor, so the adapter has none to keep.
- No example on this branch outside `mpl/src/examples` calls it; PR #16 already uses `retryable()`.

## 3. Source pointers
- `dbesdk/.../dynamodb/exceptions/DynamoDbEncryptionException.java`
- `mpl/.../materialproviders/exceptions/MaterialProvidersException.java`, `NoMatchingDataKeyException.java`
