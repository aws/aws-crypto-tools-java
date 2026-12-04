# O-022: `aws-crypto-` names are reserved and unsupported everywhere, allowed-unsigned included
- Status: approved
- Proposed: run 2026-11-30-3 ("Decisions waiting on the operator", item 2, option a)
- Decided: 2026-12-01, by the operator, in the resumed assignment for run 2026-12-01-1
- Recorded: 2026-12-01, run 2026-12-01-1

## Decision
Operator's words: "aws-crypto- names should be reserved and unsupported."

From the assignment: names with the `aws-crypto-` prefix stay rejected everywhere,
`allowedUnsignedAttributes` included; the test server rejects such a configuration.

## Deliberate divergence from Dafny
Dafny accepts an `aws-crypto-` name in `allowedUnsignedAttributes`. Evidence, DB-ESDK `origin/main`
2c5c6d2e (fetched 2026-12-01), `DynamoDbEncryption/dafny/DynamoDbItemEncryptor/src/Index.dfy`:
- 40-44: `UnreservedPrefix(attr)` is `!(ReservedPrefix <= attr) && !(SE.ReservedCryptoContextPrefixString <= attr)`.
- 105-131: the only call of `UnreservedPrefix` runs over `attributeNames`, which line 105 builds
  from `config.attributeActionsOnEncrypt.Keys`; nothing checks `allowedUnsignedAttributes` for a
  reserved prefix.

Native: `ItemEncryptionSchema.Builder.doNothing(...)` puts the name in the action map, and the item
encryptor rejects a reserved name there. So `doNothing("aws-crypto-x")` is rejected, and a wire
configuration with an `aws-crypto-` allowed-unsigned name can't be expressed and is rejected by
the test server. Run 2026-11-30-3 found no commons test that sends one (`grep -rn
allowedUnsignedAttributes` over commons `dbesdk/test-server/tests/src` at a9ca663f; one grep, not a
run).
