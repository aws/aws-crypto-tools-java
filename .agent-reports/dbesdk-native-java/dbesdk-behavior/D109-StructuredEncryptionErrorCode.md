# D109-StructuredEncryptionErrorCode (D-109; run 2026-12-12-1 decision 8)

Public API shape only; no Dafny behavior changes. Dafny DB-ESDK origin/main b2ae6f06 (no `.dfy` or `.smithy` change
since 2c5c6d2e): `StructuredEncryption/Model/StructuredEncryption.smithy` has one `StructuredEncryptionException` with a
message only, so the AWS error code is native-only (it is read from the MPL exception the materials manager threw).

## Behavior
- `StructuredEncryptionException.errorCode()` returns `Optional<String>`: the AWS error code copied from the MPL
  exception (`MaterialProvidersException.errorCode()`) that `CmmMaterialResolver` translated, or empty for a failure
  StructuredEncryption detected itself and for an MPL failure without an AWS answer. It replaces the nullable
  `awsErrorCode()`, matching the MPL's and the DB-ESDK's `Optional<String> errorCode()`.
- The builder setter `awsErrorCode(String)` becomes `errorCode(String)`; null leaves it empty.
- Unchanged: which kind is thrown, the message, the cause, `service()`, `resource()`, `requestId()` (still nullable; not
  part of D-109) and `retryable()`.

## Callers
`git grep -n awsErrorCode` (at ae871dd7): the exception itself; `internal/mpl/CmmMaterialResolver.java` 254 (the only
setter call); `CmmMaterialResolverRoundTripTest.java` 280 (the only reader). No caller in `dbesdk/`, `test-server/`, or
`dbesdk/examples/` (and none in PR #16's head fa313a00, checked in the scratch compile).

## Discovery checklist
- [x] Dafny Smithy model read for the error shape (message only).
- [x] Every caller and doc listed (above).
- [x] No design decision open for `errorCode()`: D-109 approved. Whether `service()`, `resource()` and `requestId()`
      should also become `Optional` is not decided; listed for the operator, not built.
