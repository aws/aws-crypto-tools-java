# TransactWriteDelete

TransactWriteItems actions other than Put. Sources: DB-ESDK `origin/main` 2c5c6d2e (fetched
2026-12-04); native `dbesdk/.../transforms/DynamoDbEncryptionTransforms.java`, test server
`test-server/dbesdk/.../handler/TransactWriteItems*TransformHandler.java`; commons model
`dbesdk/test-server/model` (`TransactWriteItem` has `put`, `delete`, `update`, `conditionCheck`).

## 1. Dafny (`DynamoDbEncryptionTransforms/src/TransactWriteItemsTransform.dfy`)
- `IsValid(item)`: at least one of Put, Update, Delete, ConditionCheck is set. Input first requires
  every item valid ("Each item in TransactWriteItems must specify at least one supported
  operation"), before looking at any item.
- Then per item, on a configured table: ConditionCheck -> `TestConditionExpression`; Delete ->
  `TestConditionExpression`; Update -> `TestUpdateExpression` then `TestConditionExpression`; Put
  (not a plain write) -> `IsWriteable`, `TestConditionExpression`, beacons, encrypt. Only Put changes;
  every other item is returned as is. Output passes through.
- Dafny test: `TestTransactWriteItemsInputPassthrough` (a Delete with no beacons passes unchanged).

## 2. Native
- The library already did all of §1 per item, except that it rejected an empty item inside the
  loop: a request whose first item has a bad condition expression and whose second item is empty
  reported the condition error where Dafny reports the empty item. Fixed: validate every item first.
- The failing conformance row was the test server, not the library:
  `TransactWriteItemsInputTransformHandler.toSdkTransactWriteItem` threw
  `IllegalArgumentException("TransactWriteItem must set a put action (only Put is modeled)")` for any
  item without a Put, and the output handler did the same; the model has carried Delete, Update and
  ConditionCheck for a while. Fixed: `TransactWriteItemCodec` maps all four actions both ways and
  keeps absent optional fields absent, so a pass-through item compares equal to its input.

## 3. Non-goals
- The output transform (Dafny passes it through; native too).
