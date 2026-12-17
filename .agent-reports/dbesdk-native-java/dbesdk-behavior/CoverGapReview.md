# CoverGapReview — Behavior Spec (whole-file review of files no done review covered)

> Read 2026-12-17 against DB-ESDK `origin/main` `b2ae6f06` and MPL `origin/main` `e22395add`.

## 0. Why this component exists
Decision D-182 (B1) closes the 11 stale November progress entries as superseded by the done components that carried
their work on. To show the cover, every main source file of sel and dbesdk was matched against the review records of
done components (`reviews/*`). These files are named in no done component's review, or only in a mechanical one
(NamingSweep, MainMergePort, DecisionIdSweep: renames and merges reviewed by commit):

| File | Scope (stale entry) | Behavior spec that defines it | Dafny source |
|---|---|---|---|
| `sel/.../crypto/ConstantTime.java` | StructuredEncryption | `StructuredEncryption.md` (header commitment and recipient tags compared in constant time) | `StructuredEncryption/src/Header.dfy`, `Footer.dfy` (`ConstantTimeEquals`) |
| `sel/.../wire/ByteReader.java`, `ByteWriter.java` | StructuredEncryption | `StructuredEncryption.md` wire format sections | `Header.dfy`, `Footer.dfy`, `Util.dfy` |
| `sel/.../internal/CanonicalField.java`, `CanonicalAuthField.java` | StructuredEncryption | `StructuredEncryption.md` canonicalization (`Canonize.dfy`, `SortCanon.dfy`) | `Canonize.dfy` |
| `dbesdk/.../exceptions/MissingEncryptionAttributesException.java` | DynamoDbItemEncryptor | `DbEsdkErrorTypes.md` | `DynamoDbItemEncryptor/src/AwsCryptographyDbEncryptionSdkDynamoDbItemEncryptorOperations.dfy` (976: the item must have `aws_dbe_head`) |
| `dbesdk/.../enhancedclient/DynamoDbEncryptionSignAndIncludeInEncryptionContext.java` | DynamoDbItemEncryptor | annotation, Dafny-era hand-written Java (`runtimes/java/.../enhancedclient/`) | none (SDK wiring) |
| `dbesdk/.../itemencryptor/PlaintextOverride.java` | DynamoDbItemEncryptor | `DynamoDbItemEncryptor.md` plaintext policy | `DynamoDbEncryption.smithy` `PlaintextOverride` |
| `dbesdk/.../transforms/PartiqlStatement.java` | DynamoDbEncryptionTransforms | `DynamoDbEncryptionTransforms.md` (PartiQL rejection) | `DynamoDbEncryptionTransforms/src/DdbStatement.dfy` |
| `dbesdk/.../transforms/UpdateExpressionParser.java` | DynamoDbEncryptionTransforms | `DynamoDbEncryptionTransforms.md` (UpdateItem signed attributes) | `DynamoDbEncryption/src/UpdateExpr.dfy` |
| `dbesdk/.../internal/search/TerminalLocation.java` | BeaconValueLocation | `BeaconValueLocation.md` | `DynamoDbEncryption/src/TermLoc.dfy` |
| `dbesdk/.../internal/search/MaybeKeyMap.java` | B4-KeyStoreRetrieval | `B4-KeyStoreRetrieval.md` | `DynamoDbEncryption/src/Util.dfy` 33 (`MaybeKeyMap`) |

## 1. What the review checks
Each file as a whole (the review diff adds the files to a tree without them): behavior against the Dafny source and the
named behavior spec, the conventions, and code quality. No code is planned; a blocking finding becomes a fix with a
failing test first.

## 2. Non-goals
Files already named in a substantive done review; the searchable-encryption feature declaration (O-032).
