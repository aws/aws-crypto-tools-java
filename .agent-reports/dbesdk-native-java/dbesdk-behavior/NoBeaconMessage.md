# NoBeaconMessage (D-146, for D-084)

Same error condition and kind as Dafny; only the message text changes. A Query or Scan on a table with no beacons whose
key condition or filter reads an `ENCRYPT_AND_SIGN` attribute is refused (Dafny `FilterExpr.dfy` `TestParsedExpr`, line 2022, reached from `TestBeaconize`,
DB-ESDK origin/main b2ae6f06, message "Query is using encrypted field : <name>."). The native refusal is
`UnsupportedRequestException` (D-084).

## 1. What changes
- The message becomes "Field <name> is encrypted, and cannot be searched without a beacon.", the operator's choice
  (D-146, run 2026-12-12-1 item 32 option (b)). It matches the text `QueryBeaconizer` already uses for an encrypted field
  without a beacon on a table that has beacons.

## 2. Users
- `DynamoDbEncryptionTransformsTest` pins the text. No example, test-server test or commons test reads it
  (`git grep` of both texts in `dbesdk/examples`, `test-server/` and commons `dbesdk/test-server/tests`).

## 3. Non-goals
- The kind (`UnsupportedRequestException`) and the check order (length first) are unchanged.
