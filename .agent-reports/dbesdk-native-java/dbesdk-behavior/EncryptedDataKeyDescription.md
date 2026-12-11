# EncryptedDataKeyDescription (D-094, D-012)

Dafny DB-ESDK origin/main 2c5c6d2e (fetched 2026-12-10, run 2026-12-10-4):
`DynamoDbEncryption/dafny/DynamoDbEncryption/src/AwsCryptographyDbEncryptionSdkDynamoDbOperations.dfy`
`GetEncryptedDataKeyDescription` (lines 50-115), `StructuredEncryption/src/Header.dfy` `PartialDeserialize` (297-345),
test `DynamoDbEncryption/test/DynamoDbGetEncryptedDataKeyDescriptionTest.dfy`; spec
`specification/dynamodb-encryption-client/ddb-get-encrypted-data-key-description.md`. Design:
`planning/encrypted-data-key-description-proposal.md`.

## 1. Input
- Item: `aws_dbe_head` must be present and binary, else "Header not found in the DynamoDB item." Native splits the
  kind as PR #16 expects: missing -> `MissingEncryptionAttributesException`; not binary ->
  `MalformedHeaderOrFooterException` (same failing inputs, D-040).
- Header bytes: deserialized as `PartialDeserialize` (version 1|2, flavor 0|1, message ID, legend, context, data keys,
  exactly 32 trailing bytes, commitment not checked), including UTF-8 checks on each context key and value
  (`GetOneKVPair`, Header.dfy 576, 581) and each key provider ID (`GetOneDataKey`, 724): "Invalid UTF8 found in
  header.". Native StructuredEncryption `wire.Header.deserialize` lacked the three UTF-8 checks until this component
  (found by independent review 1); it now has them, which also makes the decrypt path reject such headers as Dafny
  does. Its `StructuredEncryptionException` becomes the DB-ESDK kind (`MalformedHeaderOrFooterException`).
- So the per-key decode of the provider ID in the operation can't fail; only the provider info decode can.

## 2. Per data key, in header order
- Key provider ID decoded as UTF-8; invalid -> failure (`MalformedHeaderOrFooterException`).
- If the ID starts with `aws-kms` (Dafny `"aws-kms" <= id`, a prefix test): flavor picks the suite (0: HMAC only,
  1: ECDSA); provider info decoded as UTF-8 becomes `keyProviderInfo` and `branchKeyId` (both, also for `aws-kms`
  and `aws-kms-rsa`); if the ID equals `aws-kms-hierarchy`: provider-wrapped material is the ciphertext after the
  suite's intermediate-wrapped data key (MPL `EdkWrapping.GetProviderWrappedMaterial`; too short is the MPL's
  validation error), it must be at least 44 bytes ("Incorrect ciphertext structure length."), and bytes 28..44
  (salt 16 + IV 12, then 16) are the branch key version UUID.
- Otherwise `keyProviderInfo`, `branchKeyId` and `branchKeyVersion` are empty.
- Any failure fails the whole call.

## 3. `NoMatchingDataKeyException.encryptedDataKeys()` (native only)
Dafny has no such accessor. Native fills it when an item decrypt fails with `NoMatchingDataKeyException`, from that
item's header; empty when it can't be described or no item is involved. A failure re-thrown with an item position
keeps it.

## 4. Known values (Dafny test)
The `aws-kms-hierarchy` key `testAwsKmsHDataKey` with flavor 0 and flavor 1 decodes to branch key version
`155b7a3d-7625-4826-4302-113d1179075a`; provider info "keyproviderInfo".

## 5. Non-goals
No key material is decoded or returned; the commitment and footer are not checked.
