# PublicItemEncryptor: the public item-encryption API

Public surface the examples define (D-010): `dynamodb.ItemEncryptionSchema`,
`dynamodb.itemencryptor.DynamoDbItemEncryptor` with `EncryptItemResponse` and
`DecryptItemResponse`. Behavior is Dafny `DynamoDbItemEncryptor` at DB-ESDK `origin/main`
`2c5c6d2e`, as described in `DynamoDbItemEncryptor.md` (re-verified 2026-11-27 against that
commit; no `.dfy` change since, `git log 2c5c6d2e..origin/main` is empty on 2026-11-28). This
file records only how the public types map onto it.

## 1. Mapping onto Dafny's `DynamoDbItemEncryptorConfig`
| Dafny config member | Public API |
|---|---|
| `logicalTableName` (required) | `DynamoDbItemEncryptor.Builder.logicalTableName` |
| `partitionKeyName`, `sortKeyName` | `ItemEncryptionSchema.partitionKeyName/sortKeyName` |
| `attributeActionsOnEncrypt` | the schema's lists; the keys get `SIGN_ONLY`, or `SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT` with `signAndIncludePrimaryKeysInEncryptionContext(true)`, unless a list names them |
| `allowedUnsignedAttributes` | `doNothing(...)` (also sets `DO_NOTHING` for them) |
| `allowedUnsignedAttributePrefix` | `doNothingPrefix` |
| `algorithmSuiteId` | `algorithmSuite(DbeAlgorithmSuite)` |
| `keyring` XOR `cmm` | `keyring(...)` / `cmm(...)`; a keyring is wrapped in a default CMM (§2 item 7) |
| `plaintextOverride` | `plaintextOverride(...)`, default `FORBID_PLAINTEXT_WRITE_FORBID_PLAINTEXT_READ` |
| `legacyOverride` | not expressible yet; `legacy-ddbec` is unsupported natively |
| any action map, including ones the schema can't build | not public; `dynamodb.internal.ItemEncryptorCore` over `ItemEncryptorConfig` serves the transforms and the test server |

## 2. Non-obvious
- Keys named in a list keep that action, so Dafny's "Partition key attribute action MUST be ..."
  rejection still fires; the schema never silently overrides a caller's choice.
- `signAndIncludeInEncryptionContext` without the key flag makes a version-2 config whose keys are
  `SIGN_ONLY`; Dafny rejects it with the partition-key message.
- An attribute given two different actions is rejected when the second is added
  (`InvalidConfigurationException` since run 2026-11-28-2); Dafny's map can't express this.
- The primary-key check (Dafny `KeyMissingMsg`) and, on encrypt, the context-attribute check
  (`ContextMissingMsg`, every missing name sorted) run before any plaintext passthrough
  (`.dfy` 811-816, 1039-1042).
- `EncryptItemResponse`/`DecryptItemResponse` carry the item (unmodifiable) and, since run
  2026-11-28-2 (O-005), `Optional<ParsedHeader> parsedHeader()`; shape in
  `../planning/parsed-header-proposal.md`.

## 2a. ParsedHeader (O-005)
- Built after StructuredEncryption returns, on encrypt and decrypt (`.dfy` 897-912, 1123-1141),
  from SE's parsed header and crypto schema (signed actions only). Empty on FORCE_PLAINTEXT_WRITE
  and on a plaintext read that the policy allows.
- `ConvertContextForSelector` (`Util.dfy` 81-171) can fail the call after encryption or
  decryption succeeded: missing partition name, partition value, or sort value; for a context with
  `aws-crypto-legend`, a legend shorter or longer than the `aws-crypto-attr.` entries (sorted by
  UTF-8 bytes), an unknown legend character, a bad literal; a value that is not base64 of a type
  ID and a serialized value. Each becomes `DynamoDbItemEncryptorException` with Dafny's message.
  Version 1 contexts give the key values; version 2 contexts give every `aws-crypto-attr.` entry
  plus `aws_dbe_table_name`, `aws_dbe_partition_name` and, when present, `aws_dbe_sort_name`.
- `ConvertCryptoSchemaToAttributeActions`: a signed name outside the signature scope fails with
  "Received unexpected Crypto Schema: mismatch with signature scope". Unreachable through native
  SE; the check is kept.
- `storedEncryptionContext` is empty for items this library writes: the item encryptor passes
  its whole base context as required keys, so none is stored in the header.

## 3. Source pointers
- `DynamoDbEncryption/dafny/DynamoDbItemEncryptor/src/Index.dfy`, `AwsCryptographyDbEncryptionSdkDynamoDbItemEncryptorOperations.dfy`, `Model/DynamoDbItemEncryptor.smithy` at `2c5c6d2e`.
- Examples: `itemencryptor/ItemEncryptDecryptExample.java`, `BasicPutGetExample.java` (schema).
