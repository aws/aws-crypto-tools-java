# EncryptedDataKeyDescriptionServer (test server's GetEncryptedDataKeyDescription)

The operation's behavior is `EncryptedDataKeyDescription.md` (Dafny DB-ESDK origin/main 2c5c6d2e, re-fetched
2026-12-11, unchanged). This spec covers only the test-server mapping. Reference adapter: DB-ESDK origin/main
`test-server/java-v3-server/.../handler/GetEncryptedDataKeyDescriptionHandler.java`; wire model: commons
`dbesdk/test-server/model/dbesdk-test-server.smithy` 2142-2205 (branch dbesdk-native-java-unverified 9f7c2ad7);
conformance tests: commons `tests/.../wire/EncryptedDataKeyDescriptionTests.java`.

## 1. Input
- Union `EncryptedDataKeyDescriptionSource`: `header` (Blob) -> `EncryptedDataKeyDescription.fromHeader(bytes)`;
  `item` (DDBItem) -> the item codec's `toDdb`, then `fromItem`.
- Neither member (an unknown member) is a framework failure (`GenericServerError`), as java-v3's
  `IllegalArgumentException` is.

## 2. Output
- One wire description per library description, in header order. `keyProviderId` always set; `keyProviderInfo`,
  `branchKeyId`, `branchKeyVersion` set when the library's `Optional` is present, else absent (java-v3 copies
  Dafny's `Option` the same way).

## 3. Errors
- A DB-ESDK exception (`DynamoDbEncryptionException`) becomes `DBESDKClientError` whose message is the library's
  (the shared classifier through `DbesdkClientException`). The commons test `itemWithoutHeaderRejected` needs the
  message to contain "Header not found in the DynamoDB item." (the library's `fromItem` text).
- Any other exception is a framework failure (`GenericServerError`).

## 4. Non-goals
No client ID, keyring or registry: the operation is stateless. No change to the listening socket, bind address or
authentication of the server.
