# O-031: `toBuilder()`, `equals`, `hashCode`, `toString` on every public model class, as its own component after C
- Status: approved
- Proposed: run 2026-12-01-1 ("Decisions waiting on the operator", item 7)
- Decided: 2026-12-01, by the operator, in the assignment for run 2026-12-02-1
- Recorded: 2026-12-02, run 2026-12-02-1

## Decision
Operator's words: "Add." Add `toBuilder()`, `equals`, `hashCode` and `toString` to every public
model class (the beacon configuration classes, `ItemEncryptionSchema`,
`DynamoDbTableEncryptionConfig`, and the other public configuration types), as AWS SDK v2 model
classes do (`ToCopyableBuilder`), as its own component after C; `toString` must never print key
material or keyring internals.

## Amended 2026-12-02 by the operator (recorded run 2026-12-03-1): O-036
Operator's words: "toBuilder for now." The model classes get plain `toBuilder()` methods, not
`ToCopyableBuilder`/`CopyableBuilder`; `copy(Consumer)`, `Builder.copy()` and
`applyMutation(Consumer)` are removed. The class stays additive: nothing removes later what can be
added later. Equality compares resolved values (O-035).
