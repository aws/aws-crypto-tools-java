# SeRequestIdFromChain (D-160)

`StructuredEncryptionException.requestId()` asks the first MPL exception in the cause chain, as `errorCode()` and
`retryable()` already do (D-132). The builder's `requestId` setter is gone, and `CmmMaterialResolver.sameKind` no longer
copies it.

## 1. Behavior
- A chain whose first `MaterialProvidersException` reads a request ID (the MPL reads it from the first
  `AwsServiceException` in its own chain, `MaterialProvidersException.requestId()`) gives that ID.
- A chain with no MPL exception gives empty, even when an AWS SDK exception is in it: StructuredEncryption makes no AWS
  calls itself, so it reports AWS details only through the MPL.
- This holds for every StructuredEncryption exception with an MPL exception in its chain, not only `sameKind`'s; the
  other one built with an MPL cause, `undecodableKey`'s `SecurityProviderException`, wraps a local key-decoding
  failure with no AWS cause, so its request ID stays empty in practice.
- What a caller sees for a materials-manager failure is unchanged: before, the resolver copied the MPL exception's
  `requestId()`, which is what the chain now returns (`CmmMaterialResolverRoundTripTest.materialsManagerFailuresBecomeTheSameKind`).

## 2. Dafny
- Dafny has no request ID on its errors; the Dafny-compiled Java exposes it only through the AWS SDK cause. This is
  native API shape (D-131, D-132, D-160), not ported behavior.
