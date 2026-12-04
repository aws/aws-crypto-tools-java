# ExpressionLengthLimit

The 4096-character limit on Query and Scan expressions. Sources: DB-ESDK `origin/main` 2c5c6d2e
(fetched 2026-12-04); native `dbesdk/.../dynamodb/transforms/DynamoDbEncryptionTransforms.java`.

## 1. Dafny
- `DynamoDbEncryption/src/DDBSupport.dfy` 41: `const MAX_EXPRESSION_LENGTH : nat := 4096`; 46-57
  `ValidateExpressionLength(expr, name)`: absent or `|expr| <= 4096` passes, otherwise
  `E(name + " exceeds maximum length of 4096 characters.")` (kind `DynamoDbEncryptionException`).
  `|expr|` counts Dafny string characters, UTF-16 code units in this build (`DafnyCharUTF16` in
  `releases/rust/.../implementation_from_dafny.rs`), so Java `String.length()` counts the same.
- Call sites: `QueryInputForBeacons` 339-340 (key condition, then filter) and `ScanInputForBeacons`
  420 (filter), first thing, with or without beacons; `QueryOutputForBeacons` 375-376 and
  `ScanOutputForBeacons` 449, after the transform decrypted the items (`QueryTransform.dfy` 76-107,
  `ScanTransform.dfy` 106), on the original request; `ExtractPartition` 309-310 and
  `GetNumberOfQueries` 62 (search paths, reached after the input check).
- Order in the input transforms: unconfigured table passes through; the legacy-parameter `Need`s
  (`QueryTransform.dfy` 42-45, `ScanTransform.dfy` 41-43) come first; then the length check.
- Tests: `test/DDBSupport.dfy` 100-147 (`ValidateExpressionLength` at 4096 and 4097;
  `TestQueryInputForBeaconsRejectsLongKeyExpression`, `TestScanInputForBeaconsRejectsLongFilterExpression`
  with `search := None`).

## 2. Native before
- `queryInputTransform`/`scanInputTransform` returned the request unchanged when the table had no
  beacons, and nothing checked the length anywhere.

## 3. Native after
- `requireExpressionLengths(keyCondition, filter)` after the legacy-parameter checks on input, and
  after decrypting on output (both no-beacon branches and `filterAndStrip`). Same message as Dafny.
  Kind: `DynamoDbEncryptionTransformsException`, like the neighbouring legacy-parameter rejections;
  D-016 removes that class in OneErrorFormat (out of scope), which picks the DB-ESDK kind for every
  such site at once. Listed for the operator.

## 4. Found, not fixed (out of scope)
- Dafny's no-beacon Query/Scan input runs `Filter.TestBeaconize` (`DDBSupport.dfy` 342-347, 422-427;
  `FilterExpr.dfy` 2013-2043): an expression that reads an `ENCRYPT_AND_SIGN` attribute fails with
  "Query is using encrypted field : <name>.". Native's no-beacon branch returns the request without
  that check. No commons test covers it (`grep "using encrypted field"` in the suite: nothing).
- Dafny's no-beacon Query/Scan output removes beacon attributes (`DoRemoveBeacons`, 378, 451);
  native's no-beacon output branch only decrypts. Not verified whether an item can carry beacon
  attributes on a table without beacons.
