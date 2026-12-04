# O-014: Single-value settings get plain public getters again; ConfigAccess is removed (amends O-010)
- Status: approved
- Proposed: run 2026-11-30-2 ("Decisions waiting on the operator", item 5)
- Decided: 2026-11-30, by the operator, in the assignment for run 2026-11-30-3
- Recorded: 2026-11-30, run 2026-11-30-3

## Decision
Operator's words (option b): "restore plain public getters for single-value settings on the
configuration types (for example `tableName()`, `logicalTableName()`, `partitionKeyName()`,
`sortKeyName()`, `keyring()`, `cmm()`, `algorithmSuite()`, `plaintextOverride()`), following AWS
SDK v2, whose configuration objects keep read accessors. O-010's removal of the map getters
(`attributeActionsOnEncrypt()` and similar collections) stays. Remove `internal.ConfigAccess` and
its registration readers; internal code reads the single values through the getters, and the action
map through a package-level route that needs no public bridge (if none exists without one, say so
and propose; don't rebuild ConfigAccess). Amend O-010's record to say this."

- Supersedes run 2026-11-30-2's decision 5 (`ConfigAccess` visibility options), which is moot.

## Amended 2026-12-01 by O-021
Run 2026-11-30-3 found no package-level route without a public member, and kept `ConfigAccess`. The
operator chose option (a): the action map (and every other collection setting the library reads) is
a public read-only getter returning an unmodifiable collection, and `ConfigAccess` is deleted. The
single-value getters stay. See O-021.
