# FooterSignatureEncoding

The ECDSA P-384 signature in `aws_dbe_foot`. Sources: DB-ESDK `origin/main` 2c5c6d2e (fetched
2026-12-04), spec `specification/structured-encryption/footer.md` at the same commit, native
`structured-encryption/.../wire/Footer.java`.

## 1. What Dafny writes and reads
- `StructuredEncryption/src/Footer.dfy` 39: `const SignatureSize : uint64 := 103`; 41: `type Signature
  = x : Bytes | |x| == SignatureSize`; 49: the footer table says "0 or 103".
- Encrypt (`Footer.dfy` 397-410): `ECDSASign` from MPL primitives, then
  `Need(|sig| == SignatureSize, "Signature is N bytes, should have been 103 bytes.")`. The primitives
  return a DER signature of fixed length (103 for P-384); native MPL `Ecdsa.fixedLengthSignature` does
  the same (re-sign or negate s until the DER is 103 bytes).
- Decrypt: the footer is parsed as `48 * k` tag bytes then exactly 103 signature bytes; a footer of
  any other length is rejected before verification.

## 2. The spec disagrees; Dafny wins
- `footer.md` 27: `| [Signature](#signature) | 0 or 96 | ...`. Dafny writes 103. Constraint 1: Dafny
  wins; recorded here and in the commons ledger as
  `footer-ecdsa-signature-length-spec-96-implementation-103` (commons `config/bug-list.json`), which
  the java-v3, net-v4 and rust-v1 servers declare in their `bug-config.json`.

## 3. Native
- `Footer.SIGNATURE_SIZE = 103`; `Footer.sign` re-signs until the DER encoding is 103 bytes;
  `Footer.deserialize` requires `(length - 103) % 48 == 0` and `length >= 48 + 103` for a signing
  suite. A one-key footer with the spec's 96-byte signature (144 bytes) is rejected as "Footer too
  short." (Dafny `Footer.dfy` 458-462 and native `Footer.java` 196-200 alike); with two or more keys
  the same form is "Mangled signed footer has strange size". So native already writes and reads exactly what Dafny does; no code change.
- The conformance row `ItemIntegrityRejectionTests#signingFooterSignatureLengthMatchesSpec` asserts
  the spec's 96. It is gated through `KnownBugGate` on the encrypt target; the native server did not
  declare the bug (`test-server/dbesdk/bug-config.json` was `[]`), so the row failed instead of
  skipping. Fix: declare the id there.

## 4. Non-goals
- Changing the signature to the spec's fixed 96-byte form: it would break every reader in every
  language. The spec should change (operator action).
