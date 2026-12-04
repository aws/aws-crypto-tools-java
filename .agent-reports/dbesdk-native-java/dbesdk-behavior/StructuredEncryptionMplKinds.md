# StructuredEncryptionMplKinds (O-019)

How a materials manager failure leaves native StructuredEncryption. Sources: DB-ESDK `origin/main`
2c5c6d2e (`StructuredEncryption/src/AwsCryptographyDbEncryptionSdkStructuredEncryptionOperations.dfy`,
the CMM calls wrap any MPL error as `AwsCryptographyMaterialProviders(e)`); native MPL in this
worktree's `mpl/` (merged from `origin/mpl-native-java-unverified` 9693d71 and the PR branches
recorded in earlier runs); D-002, D-004, O-013, O-019.

## 1. Behavior
- Dafny: every CMM failure is StructuredEncryption's `AwsCryptographyMaterialProviders` wrapper
  around the MPL error; no MPL error reaches a StructuredEncryption caller unwrapped. Native
  (D-002): the StructuredEncryption exception of the same kind, the MPL exception as the cause,
  message and service details (`service`, `resource`, `awsErrorCode`, `requestId`) copied.
- Kinds (`CmmMaterialResolver.sameKind`):

  | MPL `ErrorKind` | StructuredEncryption class |
  |---|---|
  | `SERVICE`, `CONFLICT` | `ServiceException` (O-002 1H) |
  | `THROTTLING` | `ThrottlingException` |
  | `ACCESS_DENIED` | `AccessDeniedException` |
  | `RESOURCE_NOT_FOUND` | `ResourceNotFoundException` |
  | `DISPATCH` | `NoResponseException` |
  | `NO_MATCHING_DATA_KEY` | `NoMatchingDataKeyException` |
  | `VALIDATION` | `ValidationException` |
  | `INVALID_MATERIALS` | `InvalidMaterialsException` |
  | `INTERNAL` | `InternalException` |
  | `ENCRYPTION_CONTEXT_MISMATCH` | `EncryptionContextMismatchException` (new, O-019) |
  | `CRYPTOGRAPHIC`, an authentication check failed | `VerificationFailedException` |
  | `CRYPTOGRAPHIC`, a primitive or provider failed | `SecurityProviderException` |
  | any later kind (`default`) | `InternalException` |

- `CRYPTOGRAPHIC` split (D-004 retired that name): `VerificationFailedException` when the cause
  chain or suppressed exceptions hold a `javax.crypto.AEADBadTagException` (`findCause`);
  otherwise `SecurityProviderException`. The MPL's own failed checks (ECDH commitment,
  `EcdhEdkWrapping.java:211`, the only causeless site) run inside a keyring's `onDecrypt` and
  arrive nested in `NoMatchingDataKeyException` (`RawEcdhKeyring.java:197,209`), so they never
  reach this split. A causeless `CryptographicException` can only come from a customer component;
  it is `SecurityProviderException` (listed for the operator).
- The MPL decodes the ECDSA key bytes when StructuredEncryption reads the key
  (`signingPrivateKey()` / `verificationPublicKey()`, `EcKeys.java:64-114`, MPL
  `ValidationException`). Dafny touches those bytes only in the signature primitive at the footer
  (`Footer.dfy` sign/verify, `AwsCryptographyPrimitives(e)`), after every other check
  (`Operations.dfy:243-251`, `830-845`, `1211-1250`). Native reads the key while the MPL materials
  exist but holds a decode failure in the materials' key supplier until the footer signs or
  verifies, and reports it there as `SecurityProviderException` (D-004 primitive failures), the
  MPL exception as the cause. So the check order matches Dafny for every combination.
- A non-MPL `RuntimeException` from a customer CMM passes through unchanged (decision list,
  run 2026-11-30-3): Dafny wraps it as MPL `Opaque` (smithy-dafny native wrapper), so a Dafny Java
  caller gets the MPL `OpaqueError` holding it (MPL `origin/main` dab800a2a, smithy-generated
  `CryptographicMaterialsManager.java` 121-127 and 157-163 catch it; `ToDafny.Error` falls back to
  `Error.create_Opaque`; `ToNative.Error(Error_Opaque)` builds `OpaqueError` with `obj`).

## 2. Every `new CryptographicException` site in `mpl/src/main`

| Site | Path | Reaches StructuredEncryption | Maps to |
|---|---|---|---|
| `internal/primitives/EcKeys.java:46` (no provider has the curve) | encrypt and decrypt (materials getters, ECDH) | unwrapped | `SecurityProviderException` |
| `internal/primitives/Ecdsa.java:47` (key pair generation) | encrypt, Default CMM for a signing suite | unwrapped | `SecurityProviderException` |
| `internal/primitives/Ecdsa.java:74` (signing) | not called on StructuredEncryption's path (SE signs itself) | no | `SecurityProviderException` if it did |
| `internal/primitives/Ecdsa.java:139` (no `NONEwithECDSA`) | as :74 | no | `SecurityProviderException` |
| `internal/primitives/Rsa.java:75` (RSA unwrap) | decrypt, raw RSA keyring | nested in `NoMatchingDataKeyException` | decryption failure (O-018) |
| `internal/EcdhEdkWrapping.java:211` (commitment keys differ) | decrypt | nested | decryption failure (O-018) |
| `internal/EcdhEdkWrapping.java:238` (AES-GCM unwrap) | decrypt | nested | by cause |
| `internal/EcdhEdkWrapping.java:297` (AES-GCM wrap) | encrypt | unwrapped | `SecurityProviderException` |
| `internal/EdkWrapping.java:300` (intermediate unwrap) | decrypt | nested | by cause |
| `internal/EdkWrapping.java:351` (intermediate wrap) | encrypt | unwrapped | `SecurityProviderException` |
| `keyrings/RawAesKeyring.java:202` (wrap) | encrypt | unwrapped | `SecurityProviderException` |
| `keyrings/RawAesKeyring.java:229` (unwrap) | decrypt | nested | by cause |
| `keyrings/AwsKmsHierarchicalKeyring.java:413` (wrap) | encrypt | unwrapped | `SecurityProviderException` |
| `keyrings/AwsKmsHierarchicalKeyring.java:440` (unwrap) | decrypt | nested | by cause |

Every keyring's `onDecrypt` collects its attempts' failures into `NoMatchingDataKeyException`
(`KmsDataKeys.java:287-303`, `RawAesKeyring.java:157-173`, `MultiKeyring.java:189-214`, ...), so a
decrypt-side `CryptographicException` reaches StructuredEncryption only inside one. No site fits
neither way. "Rsa.java:75" catches every `Exception` from the BouncyCastle block cipher, which
mixes a padding failure (an authentication check) with provider failures; inside
`NoMatchingDataKeyException` it counts as a decryption failure (O-018), so the split doesn't arise.

## 3. Non-obvious
- `ENCRYPTION_CONTEXT_MISMATCH` is reachable on decrypt from
  `RequiredEncryptionContextCryptographicMaterialsManager.java:134` and
  `DefaultCryptographicMaterialsManager.java:269`; StructuredEncryption always passes a reproduced
  context when it has one, so a changed SIGN_AND_INCLUDE attribute can raise it.
- `keyrings/AwsKmsRsaKeyring.java:257` raises `ENCRYPTION_CONTEXT_MISMATCH` inside the keyring's
  decrypt attempt, so it arrives nested in `NoMatchingDataKeyException`.
- `default` must wrap, not pass through: MPL's `ErrorKind` Javadoc says more kinds may be added.

## 4. Non-goals
- How the DB-ESDK reports these kinds (O-020).
- Changing native MPL.
