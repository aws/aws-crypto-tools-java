# ConfigAccessRemoval (O-021)

Read at DB-ESDK `origin/main` 2c5c6d2e. No new behavior: this component changes how the library
reads its own configuration, not what it does.

## 1. Dafny reference
- Dafny's generated Java config exposes the action map as a plain getter:
  `DynamoDbEncryption/runtimes/java/src/main/smithy-generated/software/amazon/cryptography/dbencryptionsdk/dynamodb/model/DynamoDbTableEncryptionConfig.java`
  128 `public Map<String, CryptoAction> attributeActionsOnEncrypt()`, and `allowedUnsignedAttributes()`
  next to it (136).
- The item encryptor accepts `DO_NOTHING` only for allowed-unsigned attributes
  (DynamoDbItemEncryptor.md §2, `ForwardCompatibleAttributeAction`).

## 2. Native shape
- `ItemEncryptionSchema.attributeActionsOnEncrypt()`: public, returns the unmodifiable map the
  constructor built (keys first, then attributes in configuration order). No copy per call.
- No getter for the do-nothing names. The schema puts `DO_NOTHING` in the map only for names
  passed to `doNothing(...)` (the builder's `add` is the only writer, and the keys get `SIGN_ONLY`
  or `SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT` unless named in a list), so
  `DynamoDbItemEncryptor.Builder.build()` derives the allowed-unsigned set from the map. The result
  is the same set the deleted `ConfigAccess.doNothingAttributes` returned.
- Deleted: `internal.ConfigAccess`, `ItemEncryptionSchema`'s static registration, `ConfigAccessTest`,
  and `internal.TableItemEncryptors` (a public class in `internal` that the interceptor and the
  transforms, in two packages, shared). Each now builds the item encryptor from the table config's
  public getters with a private method.

## 3. Non-obvious
- A primary key named in `doNothing(...)` keeps `DO_NOTHING` in the map and is allowed-unsigned,
  as before; the item encryptor then rejects the key's action, as Dafny does.

## 4. Non-goals
- Other `internal` classes (`ItemEncryptorConfig`, `ItemEncryptorCore`, `ItemEncryptorOperations`,
  `SelectorContext`, `internal.mpl.*`) are implementation, not bridges that expose hidden state;
  left as they are.
