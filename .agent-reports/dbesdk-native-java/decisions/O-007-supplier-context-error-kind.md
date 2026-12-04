# O-007: Selector-context and branch-key-ID-supplier context failures are InvalidItemException
- Status: approved
- Proposed: run 2026-11-28-2 ("Decisions waiting on the operator", item 2, option (b))
- Decided: 2026-11-30, by the operator, in the assignment for run 2026-11-30-1
- Recorded: 2026-11-30, run 2026-11-30-1

## Decision
Operator's words: "a branch key ID supplier that can't read the encryption context, and the item
encryptor's selector-context failures, throw `InvalidItemException`. Approved."

- `dynamodb.exceptions.InvalidItemException` replaces the interim `DynamoDbItemEncryptorException`
  for both. Dafny raises MPL's generic `AwsCryptographicMaterialProvidersException` for the
  supplier case; the error condition is kept, the kind is the DB-ESDK's own.
- Resolves the blocking finding in `reviews/ItemBranchKeyIdSupplier-2-independent.md`.
