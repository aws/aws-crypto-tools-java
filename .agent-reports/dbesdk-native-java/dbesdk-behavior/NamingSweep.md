# NamingSweep (D-059, with D-098)

No behavior change. Dafny DB-ESDK origin/main b2ae6f06 (no `.dfy` or `.smithy` change since 2c5c6d2e); the Dafny
names stay in comments that cite Dafny (`TermLoc.dfy`, `{@code ExprContext}`, `AttrForValue`, ...).

## What changes
- Identifiers with abbreviated words are spelled out (D-059): `loc` -> `location`, `attr` -> `attribute`, `expr` ->
  `expression`, `pos` -> `position`, `len` -> `length`, `ctx` -> `context`, `edk` -> `encryptedDataKey`, `idx` -> `index`,
  `ddb`/`Ddb` -> `dynamoDb`/`DynamoDb`, `cur` -> `current`, `str` -> `string`, `op` -> `operation`, `fn` -> `function`,
  `ch` -> `character`, `acc` -> a name for what it holds (`value`, `parsedSelectors`, `beaconValue`), `pc` ->
  `parsed`, `eb` -> `equalityBeacon`, `cmd` -> `command`, `ss`/`ns`/`bs` -> `stringSet`/`numberSet`/`binarySet`, `buf` -> `buffer`, `av` -> `attributeValue`, `eval` -> `evaluate`, plus
  whole-name choices: `TermLoc` -> `TerminalLocation` (file renamed), `ExprContext` -> `ExpressionContext` (file renamed),
  `StrValue` -> `AttributeStackValue`, `getStr` -> `attributeValueOf`, `strCmp` -> `compareStrings`, `numArgs` ->
  `argumentCount`, `isVar` -> `isVariable`, `varOrSize` -> `variableOrSize`, `VirtualTransforms.position` ->
  `clampIndex` (Dafny `GetPos`), `orig` -> `original`, `termToString` -> `terminalToString`, `LENGTH_LEN` -> `LENGTH_FIELD_LENGTH`, `TYPEID_LEN` -> `TYPE_ID_LENGTH`, `DDB_NAME` ->
  `DYNAMODB_SERVICE_NAME`, `isComp` -> `isComparison`, `DdbItemCodec` -> `DynamoDbItemCodec` (test server, file renamed).
- Kept: single-letter locals and two-letter pattern variables in short scopes (`i`, `j`, `e`, `s`, `t`, `x`, `sx`, `bx`, ...), `pk`/`sk` (DynamoDB terms), acronyms
  D-059 keeps (`cmm`, `KMS`, `ID`, ...), names declared outside this code (SDK `fromS`/`getS`, the commons model's
  `getLoc`/`getDdbTableName`, the MPL's `ddbTableName`/`ddbClient`/`EdkWrapping`), and string contents (messages, wire
  names, the `aws-crypto-attr.` prefix).
- D-098: every behavior-spec citation in shipped code (45 "behavior spec §N" lines in 33 files, plus the wrapped and
  short forms such as "Beacon spec §6" that review -1 found) names the Dafny file and function
  instead, or is dropped where the sentence already names its Dafny source.
- Comment nits: `BeaconReferences` (one failure per sentence, `ConvertConfig` by name), `ExpressionTokenizer`'s
  not-a-path example, the MPL exceptions' "an {@link ...}" articles.
- License header (origin/main's `.github/not-grep.toml` text) on the 198 Java files that lacked it (not the examples).

## Public renames
Outside `internal` packages: `DynamoToStruct.attrToStructured` -> `attributeToStructured`,
`DynamoToStruct.structuredToAttr` -> `structuredToAttribute`, and the parameters `orig` -> `original` and `s` -> `structured` of
`structuredToItemEncrypt` and `structuredToItemDecrypt`. Public members of `internal` packages:
`internal.search.TermLoc` -> `TerminalLocation` (`termToAttr` -> `terminalToAttribute`, `termToBytes` ->
`terminalToBytes`, `make(String location)`), `StandardBeaconHasher.loc()` -> `location()`, `Beacon.*.attrHash` ->
`attributeHash`, `ExpressionTokenizer.Token.Attr` -> `Token.Attribute` (components `s` -> `text`, `loc` -> `location`;
`Token.Value`'s `s` -> `text`), `TerminalLocation.termToString` -> `terminalToString` (package-private),
`BeaconPart.Signed.loc` -> `location`, `TerminalLocation.ListIndex.pos` -> `position`. No example uses any of them
(`git grep` of the old names in `dbesdk/examples` and PR #16's head finds none; every example on the branch compiles).
