# O-033: `BeaconKeySource.cache` takes the native MPL `CryptographicMaterialsCache`; supersedes O-017 (b)'s `cache(CacheType)`
- Status: approved
- Proposed: run 2026-12-01-1 ("Decisions waiting on the operator", item 9)
- Decided: 2026-12-01, by the operator, in the assignment for run 2026-12-02-1
- Recorded: 2026-12-02, run 2026-12-02-1

## Decision
Operator's words: "Yes." `BeaconKeySource.cache` takes the native MPL `CryptographicMaterialsCache`
instance. O-017 (b)'s `cache(CacheType)` is superseded because native MPL has no `CacheType`
(rule 12: adapt to native MPL). `partitionId(String)` from O-017 (b) is unchanged.
