# O-021: `ConfigAccess` is removed; collection settings get public read-only getters
- Status: approved
- Proposed: run 2026-11-30-3 ("Decisions waiting on the operator", item 1, option a)
- Decided: 2026-12-01, by the operator, in the assignment for run 2026-12-01-1
- Recorded: 2026-12-01, run 2026-12-01-1

## Decision
Operator's words: "ConfigAccess should be removed. It should never exist in the first place."
"Single getters sounds good."

From the assignment:
- `ItemEncryptionSchema` gets a public read-only `attributeActionsOnEncrypt()` returning an
  unmodifiable `Map<String, CryptoAction>`. Precedent: AWS SDK v2
  `ClientOverrideConfiguration.headers()` ("An unmodifiable representation of the set of HTTP
  headers"), and Dafny's generated Java `DynamoDbTableEncryptionConfig.attributeActionsOnEncrypt()`
  (`DynamoDbEncryption/runtimes/java/src/main/smithy-generated/.../dynamodb/model/DynamoDbTableEncryptionConfig.java`
  128 at 2c5c6d2e).
- The other collection settings the library reads get the same treatment: unmodifiable, read-only.
- Configuration still goes only through the builders.
- The single-value getters stay (O-014).
- Delete `internal.ConfigAccess`, its readers, every static-initializer registration, and the tests
  that exist only for it. The transforms' item-encryptor lookup gets a route that needs no public
  bridge (for example a package-private method, or the interceptor holding the encryptors it
  built).
- Correct `PublicTableEncryption.md` and every Javadoc that mentions `ConfigAccess`.

Supersedes O-010's removal of the collection getters and O-014's "package-level route" for the
action map.
