# NativeMplKinds (D-022, with D-013, D-020)

Native MPL exception kinds, and how StructuredEncryption and the DB-ESDK read them. Sources: MPL
`origin/main` dab800a2a (fetched 2026-12-04): Dafny reports every primitives failure as
`AwsCryptographicPrimitivesError` / `Opaque` and each encrypted data key for another key in a raw
keyring as `AwsCryptographicMaterialProvidersException(message := IncorrectRawDataKeys(...))`
(`src/Keyrings/RawAESKeyring.dfy` 379-386, `RawRSAKeyring.dfy` 423), so Dafny has no kinds to
port; message texts are unchanged. Native MPL: this worktree's `mpl/`.

## 1. Kinds (`materialproviders.exceptions`, `ErrorKind`)
- `VERIFICATION_FAILED` / `VerificationFailedException`: a check failed. Sites: AES-GCM decrypt
  rejecting the tag (`AesGcm.decryptFailure`, used by `EdkWrapping` unwrap, `EcdhEdkWrapping`
  unwrap, `RawAesKeyring` unwrap; the hierarchical keyring's unwrap keeps its `BranchKeyResource`),
  the ECDH commitment comparison (`EcdhEdkWrapping` 211), an RSA unwrap that fails (`Rsa.decrypt`,
  D-020 case D).
- `SECURITY_PROVIDER` / `SecurityProviderException`: the providers could not run the operation:
  any other `GeneralSecurityException` from AES-GCM decrypt, every wrap, key generation, ECDSA
  sign, the curve lookup.
- `INCORRECT_DATA_KEY` / `IncorrectDataKeyException`: one attempt per encrypted data key whose
  provider ID isn't the raw AES or RSA keyring's (`RawAesKeyring` 167, `RawRsaKeyring` 195),
  inside the keyring's `NoMatchingDataKeyException`. The KMS, hierarchical and ECDH keyrings still
  report "no key matched" as a `NoMatchingDataKeyException` with no failures (unchanged).
- `NO_RESPONSE` / `NoResponseException` replaces `DISPATCH` / `DispatchException`
  (`AwsErrors.from`); retryable as before.
- Public constructors kept; accessors stay nullable.
- `Resource` is an abstract class with a package-private constructor: the MPL targets Java 8
  (`mpl/build.gradle.kts` 21), which has no `sealed`, so this is how no other package can add a
  subclass. The four resources `extend` it. `KmsKeyResource.keyId()` replaces `arn()`.

## 2. Consumers
- StructuredEncryption (`CmmMaterialResolver.sameKind`): `VERIFICATION_FAILED` -> its
  `VerificationFailedException`, `SECURITY_PROVIDER` -> `SecurityProviderException`,
  `NO_RESPONSE` -> `NoResponseException`, `INCORRECT_DATA_KEY` (only from a custom manager) and
  `NO_MATCHING_DATA_KEY` -> `NoMatchingDataKeyException`. The AEAD-cause test is gone.
- DB-ESDK (`MplFailures`): a decrypt attempt is a failed decryption
  (`VerificationFailedException`, ahead of AWS failures) for `VERIFICATION_FAILED` and
  `SECURITY_PROVIDER`, the two halves of the old `CRYPTOGRAPHIC` (independent review 1 blocked
  ranking `SECURITY_PROVIDER` lower without an approval; listed for the operator); "for another key"
  is a `NoMatchingDataKeyException` attempt or an `IncorrectDataKeyException`. A causeless
  `ValidationException` (a malformed encrypted data key under the keyring's own key,
  `RawAesKeyring` 211) is no longer "for another key": it is reported as `ValidationException`,
  as D-020 case E anticipated.

## 3. Non-obvious
- `AEADBadTagException` extends `BadPaddingException`; only the tag subclass is a failed check.
- The old-API differential tests (`oldapi/.../Errors.java`) map both new kinds to the old opaque
  primitives error, as `CryptographicException` was.

## 4. Non-goals
- No change to which failures are retryable, so a KMS 5xx is still not retryable
  (DbEsdkErrorTypes §3).

## 5. Source pointers
- `mpl/src/main/java/software/amazon/cryptography/materialproviders/exceptions/*.java`,
  `internal/primitives/{AesGcm,Rsa,Ecdsa,EcKeys}.java`, `internal/{EdkWrapping,EcdhEdkWrapping,AwsErrors}.java`,
  `keyrings/{RawAesKeyring,RawRsaKeyring,AwsKmsHierarchicalKeyring}.java`.
- MPL Dafny `RawAESKeyring.dfy` 379-386, `RawRSAKeyring.dfy` 423 at dab800a2a.
