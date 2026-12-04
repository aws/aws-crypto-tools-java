# Design proposal: `ParsedHeader` on the item-encryptor responses (O-005)

- Run 2026-11-28-2. Decision O-005 (approved, option (a)) says to expose it; this file is the
  public-model-class proposal that api-conventions §5 requires before the class is written.
- Dafny read at DB-ESDK `origin/main` 2c5c6d2e:
  `DynamoDbEncryption/dafny/DynamoDbItemEncryptor/src/AwsCryptographyDbEncryptionSdkDynamoDbItemEncryptorOperations.dfy`
  897-912 (EncryptItem) and 1123-1141 (DecryptItem); `Util.dfy` 81-171 (`ConvertContextForSelector`);
  Smithy shape `Model/DynamoDbItemEncryptor.smithy` 134-153.
- No example reads it (D-010 does not settle its shape), so every name below is proposed.

## Proposed Java shape

```java
package software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor;

/** What an encrypted item's header says, as the item encryptor read or wrote it. Immutable. */
public final class ParsedHeader {
  public static Builder builder();
  public Builder toBuilder();

  /** Each signed attribute's action when the item was encrypted; DO_NOTHING attributes are absent. */
  public Map<String, CryptoAction> signedAttributeActions();
  public DbeAlgorithmSuite algorithmSuite();
  public List<EncryptedDataKey> encryptedDataKeys();
  /** The encryption context written in the header. */
  public EncryptionContext storedEncryptionContext();
  /** The full encryption context, including entries a required-encryption-context CMM held back. */
  public EncryptionContext encryptionContext();
  /** The encryption context as a branch key ID supplier sees it (DynamoDB attribute values). */
  public Map<String, AttributeValue> selectorContext();
  // equals, hashCode, toString (toString omits values: the contexts can hold key attribute values)
}

// on EncryptItemResponse and DecryptItemResponse:
public Optional<ParsedHeader> parsedHeader();   // empty on plaintext passthrough
```

## Coverage of the Dafny Smithy shape (§4)

| Smithy member | Java | Note |
|---|---|---|
| `attributeActionsOnEncrypt: AttributeActions` | `signedAttributeActions()` | Renamed per §7 item 5: it holds only the signed (non-DO_NOTHING) actions, and Dafny's name suggests the configured actions. Value type is the same `CryptoAction` as `ItemEncryptionSchema.attributeActionsOnEncrypt()` (open point, below). |
| `algorithmSuiteId: DBEAlgorithmSuiteId` | `algorithmSuite()` as MPL `DbeAlgorithmSuite` | The enum, not the id (§7 item 3). |
| `encryptedDataKeys` | `List<EncryptedDataKey>` (MPL) | Unmodifiable. |
| `storedEncryptionContext`, `encryptionContext` | MPL `EncryptionContext` | A `Map<String, String>`; Dafny's UTF-8 bytes decoded. |
| `selectorContext: Key` | `Map<String, AttributeValue>` | DynamoDB's own key type. |

All six are required in Dafny and always set when a header exists, so none is `Optional`.

## Behavior to keep

- Encrypt and decrypt both build it after StructuredEncryption returns, from SE's parsed header and
  crypto schema (`.dfy` 897-912, 1123-1141). Empty when the item is passed through as plaintext
  (FORCE_PLAINTEXT_WRITE on encrypt; a plaintext item read under an ALLOW_PLAINTEXT_READ policy on
  decrypt), as Dafny returns `parsedHeader := None` on those paths.
- `ConvertContextForSelector` can fail the whole call, after encryption or decryption succeeded:
  missing partition name ("Invalid encryption context: Missing partition name"), missing partition
  value, missing sort value, a bad legend or literal value. Dafny maps the failure to
  `DynamoDbItemEncryptorException` (`E(e)`). Native keeps the condition and raises the item
  encryptor's current exception type (the interim kind, until the error-handling run maps it).
- `ConvertCryptoSchemaToAttributeActions` fails if SE's schema has a name outside the signature
  scope or an invalid attribute name ("Received unexpected Crypto Schema: ..."). Unreachable through
  native SE, which returns only the names it was given; native keeps the scope check.

## §7 checklist

1. Common case simple: a getter on the response; callers who don't need it ignore it. Yes.
2. Callers set nothing: it's output only. Yes.
3. Value types: suite enum, MPL `EncryptionContext`, `AttributeValue`. Yes.
4. Pass the object: n/a.
5. Names in full: `signedAttributeActions` instead of Dafny's `attributeActionsOnEncrypt`. Yes.
6. No near-duplicates: one type for both responses, not one per operation (Dafny also shares one). Yes.
7. Required means required: output type; the builder requires every field. Yes.
8. No internal workflow: n/a.
9. Coverage kept: every Smithy member is present (table above).

## Open points (listed for the operator, not blocking O-005)

- `CryptoAction` is StructuredEncryption's `internal.CryptoAction`, the same type
  `ItemEncryptionSchema.attributeActionsOnEncrypt()` already returns (kept as is this run, per the
  assignment). Whatever replaces it there replaces it here.
- The public builder exists for tests and SDK v2 symmetry (`toBuilder`); if you'd rather keep
  `ParsedHeader` construction internal, drop `builder()` and `toBuilder()`.
- Package: `itemencryptor`, beside the responses that carry it.
