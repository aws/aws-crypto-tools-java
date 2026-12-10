# ErrorFollowups (D-062, D-063, D-064, D-065)

Follow-ups from run 2026-12-09-2. Dafny DB-ESDK 2c5c6d2e and MPL dab800a2a (fetched 2026-12-10) have no
retry accessor and their message text is not parity (D-040), so no failing input changes kind.

## 1. A dependency's message is copied as is (D-062)
- `MplFailures.attempt` builds each `failures()` entry with the attempt's own message: a caller's keyring
  exception (`CustomComponentException`) and an AWS SDK exception copy `leaf.getMessage()` unfiltered.
- Documented on `DynamoDbEncryptionException` and `CustomComponentException`; pinned by
  `SecretsStayOutOfExceptionsTest.aDependencysMessageIsCopiedAsItIsButReachesNoAccessor`.

## 2. `StructuredEncryptionException.retryable()` (D-063)
- The first `MaterialProvidersException` in the cause chain answers (`MaterialProvidersException.retryable()`);
  false when there is none. Cycles in the chain are cut by identity (tested). Suppressed exceptions are not
  searched, unlike `MaterialProvidersException.findCause`; StructuredEncryption adds none today.
- `CmmMaterialResolver` sets the MPL exception as the direct cause, so the value equals the MPL's.
- The MPL-confinement ArchUnit rule now lets `StructuredEncryptionException` (only it) name
  `MaterialProvidersException` (only it). The alternative, copying a boolean at conversion time, needs a
  public `retryable(boolean)` builder setter; not built.

## 3. JCE messages (D-064)
- Nine sites convert a `GeneralSecurityException` to `SecurityProviderException` and now copy its message:
  `TerminalCryptor` encrypt and decrypt, `FieldKeyDerivation` keystream, `Hkdf.deriveKey`, `Footer` sign,
  verify, `sha384`, `hmac`, `Header` commitment HMAC. The run 2026-12-09-2 list said ten; the grep finds nine.
- Kept as the library's own message: `TerminalCryptor`'s `AEADBadTagException` -> `VerificationFailedException`
  ("Terminal value failed authenticated decryption."), because the JCE exception is the signal of the
  library's tag check, not a provider failure; `V2EncryptionContext`'s `CharacterCodingException` (a UTF-8
  check); and every check with no JCE exception (`Footer` signature length, HKDF length).
- Tested: TerminalCryptor encrypt/decrypt (7-byte AES key), `Hkdf.deriveKey` and `Header.commitment` (unknown
  MAC). The other five sites (`FieldKeyDerivation`, and `Footer`'s four) take no algorithm name or key length
  from the caller, so a test needs a provider that fails on a supported algorithm; not reached by any test.

## 4. Tested SDK version (D-065)
- `dbesdk/README.md` (new) and `dynamodb/exceptions/package-info.java` (new) say 2.31.48;
  `dbesdk/gradle.properties` points at both.

## 5. Source pointers
- `dbesdk/.../internal/mpl/MplFailures.java` `attempt`
- `structured-encryption/.../exceptions/StructuredEncryptionException.java`
- `structured-encryption/.../crypto/{TerminalCryptor,FieldKeyDerivation,Hkdf}.java`, `.../wire/{Footer,Header}.java`
