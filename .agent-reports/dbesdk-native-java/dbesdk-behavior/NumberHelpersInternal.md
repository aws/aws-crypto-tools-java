# NumberHelpersInternal (D-171)

No behavior change. `NumberNormalizer` and `FloatCompare` move from the public package
`software.amazon.cryptography.dbencryptionsdk.dynamodb` to `software.amazon.cryptography.dbencryptionsdk.dynamodb.internal`
(run 2026-12-17-1 decision T1). Only the converter (`dynamodb.internal`) and the expression evaluator
(`dynamodb.transforms`) use them, and no example does.

## 1. What changes
- The two classes and their test classes move to `dynamodb.internal`; `DynamoDbStructuredConverter` drops its import,
  `ExpressionEvaluator` imports from `internal`.
- Normalization (`NormalizeNumber.dfy`) and comparison (MPL StandardLibrary `FloatCompare`) are unchanged.

## 2. Users outside `dbesdk/src`
- None: `git grep -e NumberNormalizer -e FloatCompare` finds no use in `dbesdk/examples`, `test-server/`, `sel/` or `mpl/`.
