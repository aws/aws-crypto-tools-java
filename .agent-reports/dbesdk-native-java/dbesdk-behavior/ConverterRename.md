# ConverterRename (D-136)

No behavior change. The public class `software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoToStruct` becomes
`DynamoDbStructuredConverter`, the name the operator chose: it converts DynamoDB items and attributes to and from the
structured data format. Its methods (`itemToStructured`, `structuredToItemEncrypt`, `structuredToItemDecrypt`,
`attributeToStructured`, `structuredToAttribute`) keep their names (D-059 already spelled them out).

## 1. What changes
- The class and its file; the two test classes (`DynamoDbStructuredConverterTest`,
  `DynamoDbStructuredConverterItemLayerTest`) and every main and test caller in `dbesdk/`; two comments in
  `dbesdk/build.gradle.kts`.
- Comments that cite the Dafny source keep `DynamoToStruct.dfy` (DB-ESDK origin/main b2ae6f06,
  `DynamoDbEncryption/dafny/DynamoDbEncryption/src/DynamoToStruct.dfy`).

## 2. Users outside `dbesdk/`
- None: `git grep DynamoToStruct` finds no use in `dbesdk/examples`, `test-server/`, `sel/` or `mpl/`.
