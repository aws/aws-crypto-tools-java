# O-036: Plain `toBuilder()` methods; no `CopyableBuilder`/`ToCopyableBuilder` (amends O-031)
- Status: approved
- Proposed: run 2026-12-02-2 ("Decisions waiting on the operator")
- Decided: 2026-12-02, by the operator, in the assignment for run 2026-12-03-1
- Recorded: 2026-12-03, run 2026-12-03-1 (run 2026-12-02-2's decision 2, option b)

## Decision
Operator's words: "toBuilder for now."

- The model classes get plain `toBuilder()` methods. `CopyableBuilder`/`ToCopyableBuilder` are
  removed from the model classes and their builders, and with them `copy(Consumer)`,
  `Builder.copy()` and `applyMutation(Consumer)`.
- The class stays additive: nothing removes later what can be added later. The SDK interfaces can
  be added in a later change without breaking callers; removing them later could not.
