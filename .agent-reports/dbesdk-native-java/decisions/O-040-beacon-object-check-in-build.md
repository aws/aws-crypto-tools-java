# O-040: The beacon object check (O-029) runs in `BeaconConfig.Builder.build()`; differs from Dafny's error order
- Status: approved
- Proposed: run 2026-12-02-2 ("Decisions waiting on the operator")
- Decided: 2026-12-02, by the operator, in the assignment for run 2026-12-03-1
- Recorded: 2026-12-03, run 2026-12-03-1 (run 2026-12-02-2's decision 6, revised by the operator: neither option as written)

## Decision
Operator's words: the object check (O-029) does not have to match Dafny's error order, "since it's
covering more (tighter)". "Make it more idiomatic."

- Run the check where the mistake is made, as early as the builders can know. Checks that need only
  the objects passed to one builder (a part's beacon against the standard beacons listed in the
  same `BeaconConfig`) run in `BeaconConfig.Builder.build()`, which throws
  `InvalidConfigurationException` naming the part, the beacon passed and the beacon listed, and
  what differs (SDK v2 idiom: validate in `build()`, fail with a message that says what to change).
- Keep Dafny's own checks where they are; the new check may fire before them. This deliberately
  differs from Dafny's error order.
- If a conformance test in commons compares error text or order, fall back to the later check for
  that case only, and say which test.

## Skip rules amended, 2026-12-03 (recorded run 2026-12-04-1): O-043
