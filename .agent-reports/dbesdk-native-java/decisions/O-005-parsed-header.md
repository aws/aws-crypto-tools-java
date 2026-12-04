# O-005: Expose ParsedHeader on the item-encryptor responses
- Status: approved, option (a)
- Proposed: run 2026-11-28-1 ("Decisions waiting on the operator", ParsedHeader)
- Decided: 2026-11-28, by the operator, in the assignment for run 2026-11-28-2 (step 2)
- Recorded: 2026-11-28, run 2026-11-28-2

## Decision
Operator's words: "ParsedHeader (operator decision 2026-11-28: option (a), expose it)."

- A `ParsedHeader` value type (algorithm suite, stored and full encryption context, encrypted data
  keys, selector context, signed attribute actions; Dafny
  `DynamoDbItemEncryptor/src/AwsCryptographyDbEncryptionSdkDynamoDbItemEncryptorOperations.dfy`
  897-912 and 1124-1141), SDK v2 style, immutable, with a builder.
- `Optional<ParsedHeader> parsedHeader()` on `EncryptItemResponse` and `DecryptItemResponse`, empty
  on plaintext passthrough, including the failure Dafny's ParsedHeader construction can raise
  (`ConvertContextForSelector`).
- The design proposal for `ParsedHeader` comes first (`../planning/parsed-header-proposal.md`).
