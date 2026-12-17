# Phase2LocalCorrectness — Behavior Spec (CDD Phase 2 tests for sel and dbesdk, D-181)

> Read 2026-12-17 against DB-ESDK `origin/main` `b2ae6f06`.

## 0. Scope
Tests only, no library change: properties the shared suite cannot observe (dbesdk-native-java-overview, Phase 2).

## 1. What Dafny fixes and the tests check
- Nonce uniqueness (StructuredEncryption `Crypt.dfy`): each encrypted field's AES-GCM key and nonce come from the
  field root key (HKDF over the data key and the record's random 32-byte message ID, info `AWS_DBE_DERIVE_KEY`) and the
  field's position among the encrypted fields (offset * 3 as the CTR counter). So a (key, nonce) pair repeats only if
  a message ID repeats or two positions derive the same key. `StructuredEncryptionConcurrencyTest`:
  512 encrypts on 8 threads under one set of materials give 512 distinct message IDs (header bytes 2..34) and each
  record decrypts to its own value; 64 ENCRYPT_AND_SIGN fields of one record with one plaintext give 64 different
  ciphertext bodies (a shared key and nonce would give the same counter-mode body).
- Round trip and storage form (`DynamoToStruct.dfy`, `Crypt.dfy`, ddb-attribute-serialization.md):
  `DynamoDbItemEncryptorPropertyTest` over 200 generated items (0 to 8 attributes plus the partition key; S, N, B,
  BOOL, NULL, lists and maps; every crypto action): decrypt returns the item; an ENCRYPT_AND_SIGN attribute is a binary
  of the 2-byte original type ID, ciphertext and a 16-byte tag, whose ciphertext differs from a plaintext of 16 bytes or more (a shorter one can match by chance);
  other attributes are stored unchanged; the encrypted item has exactly the item's names plus `aws_dbe_head` and
  `aws_dbe_foot`. Numbers are generated in canonical form only: an ENCRYPT_AND_SIGN number comes back normalized
  (NormalizeNumber.dfy) while other actions pass the original through, so a non-canonical number would not round trip
  by design. Not generated: sets, nesting past one level, sort keys, the ECDSA suite.

## 2. Not covered here, and why
- Beacon determinism: already pinned by known values from Dafny's tests in the beacon tests.
- Zeroization and RNG wiring: recorded in Phase 6 as `type=implication`, per the overview.
- Resource behavior: the library holds no closeable resources of its own in these paths.
- jqwik is not a dependency of sel; the sel tests use JUnit and fixed counts instead of adding one.
