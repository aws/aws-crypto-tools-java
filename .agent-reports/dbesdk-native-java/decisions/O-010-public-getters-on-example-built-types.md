# O-010: Public getters on the types the examples build: keep only what an example reads or Dafny outputs
- Status: approved
- Decided: 2026-11-30, by the operator, in the assignment for run 2026-11-30-2
- Recorded: 2026-11-30, run 2026-11-30-2

## Decision
Operator's words: "the examples configure attribute actions through the `ItemEncryptionSchema`
object and its builder (`encryptAndSign(...)`, `signOnly(...)`,
`signAndIncludeInEncryptionContext(...)`, `doNothingPrefix(...)`), and no example reads an action
map. So remove the public `Map<String, CryptoAction> attributeActionsOnEncrypt()` getter from
`ItemEncryptionSchema`; the internal code reads the actions through an `internal` accessor. Check
every other public getter on the types the examples build (`ItemEncryptionSchema`,
`DynamoDbTableEncryptionConfig`, the item-encryptor and interceptor builders) the same way: keep
what an example reads or what Dafny's model exposes as output, and make the rest non-public; list
each change. For `ParsedHeader.signedAttributeActions()`, which no example reads but Dafny returns
as output: write a short proposal (keep a `Map<String, CryptoAction>` with the public SE enum, or a
small value object) with a recommendation, keep the map meanwhile, and list it."

- The rule for a public getter on an example-built type: public only if an example reads it or
  Dafny's model returns it as output; otherwise non-public (an `internal` accessor where code in
  another package needs it).
- `ParsedHeader.signedAttributeActions()` stays a `Map<String, CryptoAction>` until the operator
  picks from the proposal.

## Amended 2026-11-30 by O-014
Single-value settings on the configuration types (`tableName()`, `logicalTableName()`,
`partitionKeyName()`, `sortKeyName()`, `keyring()`, `cmm()`, `algorithmSuite()`,
`plaintextOverride()`, and the like) have plain public getters again, following AWS SDK v2. The
removal of the collection getters (`attributeActionsOnEncrypt()` and similar) stays. The
`internal.ConfigAccess` accessor is removed; see O-014.

## Amended 2026-12-01 by O-021
The collection getters come back as public read-only getters returning unmodifiable collections
(`ItemEncryptionSchema.attributeActionsOnEncrypt()` first, then every other collection setting the
library reads). `internal.ConfigAccess` is deleted. See O-021.
