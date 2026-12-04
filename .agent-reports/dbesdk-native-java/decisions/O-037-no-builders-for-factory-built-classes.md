# O-037: No builders for `BeaconStyle`, `CompoundBeaconConstructor`, `CompoundBeaconConstructorPart`
- Status: approved
- Proposed: run 2026-12-02-2 ("Decisions waiting on the operator")
- Decided: 2026-12-02, by the operator, in the assignment for run 2026-12-03-1
- Recorded: 2026-12-03, run 2026-12-03-1 (run 2026-12-02-2's decision 3, option a)

## Decision
Operator's words: "Sure."

- These three classes are built by factories only, with no builder and so no `toBuilder()`. They
  have `equals`, `hashCode` and `toString`.
- Reason: the spec's four styles (PartOnly, Shared, AsSet, SharedSet; `beacons.md` 309-316 at
  2c5c6d2e: "the caller MUST provide exactly one of") are exactly one-of, and a builder would allow
  combinations the spec forbids.
