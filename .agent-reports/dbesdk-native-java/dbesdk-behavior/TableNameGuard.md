# TableNameGuard (D-166)

Every transform of a single-table request, input and output, and `numberOfQueries`, throws
`NullPointerException("tableName must not be null.")` for a request with no table name, before any table lookup.
TransactGetItems checks each item's `Get`, on output before it reads the response; BatchGetItem and BatchWriteItem, input and output, check every key of `requestItems` (the
SDK's copy of the map keeps a null key; review 2). TransactWriteItems checks the table name of every action of every item
before its check that each item names an action, and on output (which otherwise returns the response unchanged)
checks them too, as the Dafny-compiled output transform converts the original request (review 3). Before this change most of these requests failed through the table map's
null-key rejection, with no message, and the GetItem, BatchGetItem, TransactGetItems input and TransactWriteItems output
transforms passed them through (run 2026-12-16-2 decision R1).

## 1. What Dafny does (checked as D-166 asks)
- Dafny can't express the request: `TableName` is a required member, e.g. `datatype PutItemInput` with
  `nameonly TableName: TableArn` (MPL origin/main e22395add, `ComAmazonawsDynamodb/Model/ComAmazonawsDynamodbTypes.dfy`
  2170-2171; `GetItemInput` 1707-1708). So no DB-ESDK error kind or message exists for it.
- The Dafny-compiled Java converts the whole request first: `ToDafny.PutItemInput` calls
  `ToDafny.Simple.CharacterSequence(nativeValue.tableName())` (MPL e22395add,
  `ComAmazonawsDynamodb/runtimes/java/src/main/smithy-generated/.../dynamodb/internaldafny/ToDafny.java` 7119-7124), which
  is `DafnySequence.asString(aString)` (smithy-dafny conversion 0.1.1, `ToDafny.java` 114-116) and throws
  `NullPointerException` for null. That happens before any Dafny check, which is why TransactWriteItems checks table
  names first.
- `NullPointerException` with `"<name> must not be null."` is the SDK v2 form (`Validate.paramNotNull`, utils 2.31.48,
  `Validate.java` 154-159).

`itemEncryptor(tableName)`, `resolveVirtualFields` and `resolveCompoundBeacons` now give the same message (it was
`"tableName"`).

## 2. Not covered
- Other members the DynamoDB model marks required (for example `ConditionCheck.ConditionExpression`), which the
  Dafny-compiled conversion would also reject with `NullPointerException`: outside D-166, which names the table name.
