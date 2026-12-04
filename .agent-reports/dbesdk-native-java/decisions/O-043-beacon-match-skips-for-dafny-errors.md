# O-043: The beacon object check skips a standard beacon name listed twice and a constructor part whose own encrypted part's beacon is unlisted
- Status: approved
- Proposed: run 2026-12-03-1 ("Decisions waiting on the operator", item 4)
- Decided: 2026-12-03, by the operator, in the assignment for run 2026-12-04-1
- Recorded: 2026-12-04, run 2026-12-04-1

## Decision
Operator's words: "Sure", to option (a): "skip a standard beacon name that is listed twice, and a
constructor part whose own encrypted part's beacon is unlisted, so Dafny's error is reported for
those two cases. Do it together with the test gaps the reviews of BeaconObjectMatch list."

- Amends the skip rules of O-040's check (BeaconObjectMatch, spec §2.4).
- Built in run 2026-12-04-1 as component BeaconMatchMessages, with the test gaps from
  `reviews/BeaconObjectMatch-5-independent.md`.
