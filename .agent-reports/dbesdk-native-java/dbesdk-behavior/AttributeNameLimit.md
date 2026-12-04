# AttributeNameLimit

The length limit on attribute names. Sources: DB-ESDK `origin/main` 2c5c6d2e (fetched 2026-12-04);
native `dbesdk/.../dynamodb/DynamoToStruct.java`, `internal/ItemEncryptorCore.java`.

## 1. Dafny: two checks
- **Map keys inside a value (bytes).** `DynamoToStruct.dfy` 285 `MAX_ATTR_NAME_LEN64 := 65535`; 952
  (serialize) and 1271 (deserialize): `Need(1 <= |UTF-8 name| <= 65535, "Attribute name must be
  between 1 and 65535 UTF-8 bytes")`, kind `DynamoDbEncryptionException`. Tests:
  `test/DynamoToStruct.dfy` 572 `TestAttributeNameTooLongBytes`, 585 `TestDecodeAttributeNameTooLongBytes`,
  `DynamoDbEncryptionTransforms/test/PutItemTransform.dfy` 33 `TestPutItemAttributeNameTooLongBytes`
  (a nested key). Native already has both (`DynamoToStruct.mapToBytes`, map decoding).
- **Top-level attribute names (UTF-16 code units).** `DynamoDbItemEncryptor/src/
  AwsCryptographyDbEncryptionSdkDynamoDbItemEncryptorOperations.dfy` 894 (encrypt, after
  `EncryptStructure` and before `StructuredToItemEncrypt`) and 1118 (decrypt, after
  `DecryptStructure`): `Need(forall k <- data :: DDB.IsValid_AttributeName(k), E(""))`.
  `IsValid_AttributeName` is `0 <= |x| <= 65535` over UTF-16 code units
  (`ComAmazonawsDynamodbTypes.dfy` 39; `releases/rust/.../implementation_from_dafny.rs` 29782), so an
  empty name passes and a 65535-character name of two-byte characters passes. Kind:
  `DynamoDbItemEncryptorException` with an empty message. `DynamoToStruct.ItemToStructured` does not
  check top-level names.

## 2. Native before this component
- No top-level check: a 65536-character name encrypted. The comment on
  `ItemEncryptorCore.parsedHeader` said Dafny's input type had already validated the names; the
  Dafny check is the explicit `Need` above, and nothing in the native input does it.

## 3. Native after
- `ItemEncryptorCore` checks every name of the structure StructuredEncryption returns on encrypt,
  at Dafny's point (894), with `String.length()` (UTF-16 code units, like Dafny's string). Kind
  `InvalidItemException` (D-016 maps the item encryptor's item-content failures there); message
  "Attribute name must be at most 65535 characters long." (Dafny's is empty; messages need not
  match). The transforms' `PutItemInputTransform` reaches it through the item encryptor.
- Order: like Dafny, the check runs after the materials call, so a CMM failure wins over a bad name.

- Decrypt (Dafny 1118) is not ported: the check runs after the signature is verified, and every
  writer (native now, Dafny 894) refuses such a name, so only a writer without the check could
  produce an item that reaches it. Listed for the operator.

## 4. Non-goals
- A byte-based top-level limit (DynamoDB's own rule): Dafny counts characters there.
