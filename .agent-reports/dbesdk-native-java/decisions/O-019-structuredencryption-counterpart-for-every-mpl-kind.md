# O-019: StructuredEncryption has a counterpart for every MPL kind that can reach it
- Status: approved
- Proposed: by the operator, after run 2026-11-30-3 started
- Decided: 2026-11-30, by the operator, in the resumed assignment for run 2026-11-30-3
- Recorded: 2026-11-30, run 2026-11-30-3

## Decision
Operator's words: "O-019, StructuredEncryption has a counterpart for every MPL kind that can reach
it. Today `CmmMaterialResolver.sameKind`'s `default -> null` lets `ENCRYPTION_CONTEXT_MISMATCH` and
`CRYPTOGRAPHIC` escape as MPL classes (reachable:
`RequiredEncryptionContextCryptographicMaterialsManager.java:134` and
`DefaultCryptographicMaterialsManager.java:269` on decrypt; `EcKeys.java:46` and `Ecdsa.java` on
encrypt). Add `structuredencryption.exceptions.EncryptionContextMismatchException` (one name per kind
across the libraries, D-004). For MPL's `CryptographicException` use D-004's split, which retired that
name: `VerificationFailedException` when an authentication check failed (an `AEADBadTagException`
cause, a commitment mismatch, a signature that doesn't verify), `SecurityProviderException` for a
primitive or provider failure (key generation, signing, unsupported algorithm). Go through each
`new CryptographicException` site in `mpl/src/main` that can reach StructuredEncryption unwrapped and
list which way it maps; a site that fits neither goes on the decision list, not a guess. A customer
CMM's non-MPL `RuntimeException` gets the same treatment as the DB-ESDK's custom components: list how
Dafny handles it and propose. The `default` arm stays for future MPL kinds (MPL's `ErrorKind` Javadoc
requires it) and must wrap, not pass through: `InternalException` with the MPL failure as the cause."
