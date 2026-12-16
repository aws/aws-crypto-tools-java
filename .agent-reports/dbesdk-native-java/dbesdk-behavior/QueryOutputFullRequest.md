# QueryOutputFullRequest (D-141)

Test-server mapping only; the library is unchanged. Dafny's `QueryTransform.Output`
(`DynamoDbEncryption/dafny/DynamoDbEncryptionTransforms/src/QueryTransform.dfy`, DB-ESDK origin/main b2ae6f06, lines 71-107)
reads `input.originalInput`'s table name, key condition and filter expressions, and value and name maps: to pick the beacon
key (`GetBeaconKeyId`) and to filter the decrypted items again (`QueryOutputForBeacons`). The native
`DynamoDbEncryptionTransforms.queryOutputTransform` reads the same members, and with no search configuration still checks the
expression lengths.

## 1. What changes
- `QueryOutputTransformHandler` builds the original request with `QueryRequests.toSdk`, the mapping
  `QueryInputTransform` and `GetNumberOfQueries` already use: table, key condition, filter, and the name and value maps
  when not empty (D-140). Before, it passed only the table name, so the conformance suite could not observe the output
  re-filtering.

## 2. Tests
- `QueryOutputTransformHandlerTest`: with short expressions an item comes back decrypted (the baseline); a key condition
  or a filter over 4096 characters fails as `DBESDKClientError` with the library's length message, which needs that
  expression to reach the library.

## 3. Non-goals
- Beacon key selection and re-filtering are not tested here (not tried offline); the conformance suite covers them where
  its tests run.
