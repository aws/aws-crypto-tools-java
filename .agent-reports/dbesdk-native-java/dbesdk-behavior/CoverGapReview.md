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

## 0b. Second set (added in run 2026-12-17-4)
A stricter match, over the diffs (`Base..Head` in each `reviews/*-independent.md`) of done components that are not
mechanical (also leaving out PluginSetSel and PluginSetDbesdk, which only reformatted files for spotless), finds these
files besides the ones in §0. They get the same whole-file review as review 2 (`CoverGapReview-2*`):

| File | Scope (stale entry) | Behavior spec | Dafny source |
|---|---|---|---|
| `dbesdk/.../internal/ImmutableCopies.java` | DynamoDbItemEncryptor, DynamoDbEncryptionTransforms | none (Java 8 replacement for `List.copyOf`/`Map.copyOf`; reviewed in MainMergePort slices) | none |
| `dbesdk/.../transforms/ExpressionContext.java` | DynamoDbEncryptionTransforms | `DynamoDbEncryptionTransforms.md` (expression attribute names and values) | `DynamoDbEncryption/src/FilterExpr.dfy`, `UpdateExpr.dfy` |
| `sel/.../crypto/CanonicalPath.java`, `CanonicalPathComparator.java` | StructuredEncryption | `StructuredEncryption.md` canonical path | `StructuredEncryption/src/Paths.dfy`, `SortCanon.dfy` |
| `sel/.../internal/AuthItem.java`, `AuthenticateAction.java`, `Terminal.java`, `EncryptedDataKey.java`, `UnsignedBytes.java` | StructuredEncryption | `StructuredEncryption.md` | `Canonize.dfy`, `Header.dfy`, `Util.dfy` |
| `sel/.../wire/PartialHeader.java` | StructuredEncryption | `StructuredEncryption.md` header format | `Header.dfy` |

## 1. What the review checks
Each file as a whole (the review diff adds the files to a tree without them): behavior against the Dafny source and the
named behavior spec, the conventions, and code quality. No code is planned; a blocking finding becomes a fix with a
failing test first.

## 2. Non-goals
Files already named in a substantive done review; the searchable-encryption feature declaration (O-032).

## 3. Review results and fixes (run 2026-12-17-4)
Review 1 (files of §0) had 5 blocking findings, review 2 (§0b) 1. Fixed, each with a failing test first:
- `TerminalLocation`: a list index of 2^63 or more is compared unsigned, so it is past the end (TermLoc.dfy
  `GetTerminal` compares in uint64) (`TerminalLocationTest.listIndexAtOrAbove2To63IsEmpty`).
- `TerminalLocation`/`ExpressionEvaluator`: a filter's nested map key falls back to its expression attribute name, the
  root key does not (TermLoc.dfy 144-146, FilterExpr.dfy 1086) (`nestedMapKeyResolvesThroughExpressionAttributeNames`,
  `ExpressionEvaluatorTest.nestedIndirectNameResolvesThroughNamesMap`).
- `PartiqlStatement`: a table name is checked for length 3..255 only (MPL `ComAmazonawsDynamodbTypes.dfy` 2586
  `IsValid_TableName`) (`PartiqlStatementTest`).
- `Canonize.makeLegend`: more than 65535 signed fields fail with `ValidationException` "Legend Too Long." (Header.dfy
  `MakeLegend2`) (`CanonizeTest.makeLegendAcceptsAtMost65535SignedFields`).
- `Terminal`: a type ID that is not 2 bytes fails with `ValidationException` (StructuredEncryption.smithy
  `TerminalTypeId`, `@length(min: 2, max: 2)`) (`StructuredEncryptionClientTest.aTerminalTypeIdThatIsNotTwoBytesIsRejected`).
Recorded, not changed: Dafny main's `GetNumber` digit regression (O-044, open; the native parse stays correct).
