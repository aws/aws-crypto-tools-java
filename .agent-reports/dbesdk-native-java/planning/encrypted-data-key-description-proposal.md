# Design proposal: `EncryptedDataKeyDescription` and `NoMatchingDataKeyException.encryptedDataKeys()` (D-094)

Status: the shape is approved (D-094, from run 2026-12-10-2 decision 9); this file records the details before the
code. Written 2026-12-10, run 2026-12-10-4. Behavior: Dafny DB-ESDK origin/main 2c5c6d2e,
`DynamoDbEncryption/src/AwsCryptographyDbEncryptionSdkDynamoDbOperations.dfy` `GetEncryptedDataKeyDescription`.

## Shape

```java
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

public final class EncryptedDataKeyDescription implements Serializable {
  public static List<EncryptedDataKeyDescription> fromItem(Map<String, AttributeValue> item);
  public static List<EncryptedDataKeyDescription> fromHeader(byte[] header);

  public String keyProviderId();
  public boolean hasAwsKmsKeyProviderId();        // keyProviderId starts with "aws-kms"
  public boolean hasAwsKmsHierarchyKeyProviderId(); // keyProviderId equals "aws-kms-hierarchy"
  public Optional<String> keyProviderInfo();       // present exactly when hasAwsKmsKeyProviderId()
  public Optional<String> branchKeyId();           // the same value as keyProviderInfo (Dafny sets both)
  public Optional<String> branchKeyVersion();      // present exactly when hasAwsKmsHierarchyKeyProviderId()
  equals / hashCode / toString over the four values
}
```

`NoMatchingDataKeyException.encryptedDataKeys()` returns `List<EncryptedDataKeyDescription>`, and its builder takes
`encryptedDataKeys(List<EncryptedDataKeyDescription>)`.

## Behavior (from the Dafny operation)
- `fromItem`: `aws_dbe_head` missing -> `MissingEncryptionAttributesException`; present but not binary ->
  `MalformedHeaderOrFooterException` (PR #16 `MissingEncryptionAttributesExample` expects these two kinds; Dafny has one
  message, "Header not found in the DynamoDB item.", for both). Then as `fromHeader`.
- `fromHeader`: StructuredEncryption's header deserialization (same checks and messages as Dafny
  `Header.PartialDeserialize`): `MalformedHeaderOrFooterException`. The commitment is not checked, as in Dafny.
- Per data key, in order: key provider ID decoded as UTF-8 (invalid: `MalformedHeaderOrFooterException`). When it
  starts with `aws-kms`: the provider info decoded as UTF-8 is `keyProviderInfo` and `branchKeyId`; when it equals
  `aws-kms-hierarchy`: the branch key version is the UUID in the provider-wrapped material at bytes 28..44 (salt 16,
  IV 12, version 16), from the ciphertext minus the suite's encrypted-data-key trailer; too short:
  `MalformedHeaderOrFooterException` "Incorrect ciphertext structure length.". The flavor picks the suite, as in Dafny.
- The list keeps the header's order. No key material is read or exposed.

## `encryptedDataKeys()`
Set when the item encryptor's decrypt fails with `NoMatchingDataKeyException`: the descriptions of that item's header.
Empty when no item header is known (a failure not from decrypting one item), and when the descriptions can't be read
(a malformed hierarchy key); describing must never replace the decrypt failure. A failure re-thrown with an item's
position keeps them (`ExceptionBuilders.located`).

## Why this shape (api-conventions section 7)
1. Two static factories for the two inputs a caller has (an item from a plain client; header bytes). 2. Nothing for
the caller to set. 3. `Optional<String>` per D-029/D-077, with `has...` predicates for the provider ID cases the
examples branch on. 5. Names from Dafny's `EncryptedDataKeyDescription` members, which are full words. 6. One type
for both the operation and the exception, so a caller handles them the same way. 9. Coverage: Dafny's input union
(item | header) is the two factories; its output list is the return value.

`Serializable` because `NoMatchingDataKeyException` is (`DynamoDbEncryptionException` extends `RuntimeException`),
and its fields must serialize; `AttributeValue` in AWS SDK v2 is `Serializable` for the same reason.
