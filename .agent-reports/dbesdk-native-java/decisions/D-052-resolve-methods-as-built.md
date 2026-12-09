# D-052-resolve-methods-as-built: `resolveVirtualFields` and `resolveCompoundBeacons`: no `version` argument; each computes both halves
- Status: approved
- Decided: by the operator, 2026-12-04, answering run 2026-12-02-1's decisions 1 and 2, after asking whether omitting the version would cause problems when versions arrive: "Ok. Do this for now."
- Recorded: 2026-12-09, by the Kiro default agent (the answer was given 2026-12-04)

## Decision
- No `version` argument. A beacon version numbers the customer's own beacon configuration
  (`search-config.md` 150-168); it changes only when the customer adds a version, is always 1 today
  (`search-config.md` 41-43, 73, 144-148), and the native library never changes it. When versioning
  ships, a `(tableName, item, version)` overload meaning "that version", with the two-argument form
  meaning the write version, is additive, as are several versions with a write-version setting on the
  table and beacon configuration.
- Each resolve method computes both halves, as Dafny's single `ResolveAttributes` call does, so it
  fails for exactly the items the other fails for. A third method returning both maps once can be added
  later without breaking anyone.
