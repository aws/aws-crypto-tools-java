# O-039: `BeaconStyle.sharedWith()` returns `Optional<StandardBeacon>`; constructor parts expose their part objects
- Status: approved
- Proposed: run 2026-12-02-2 ("Decisions waiting on the operator")
- Decided: 2026-12-02, by the operator, in the assignment for run 2026-12-03-1
- Recorded: 2026-12-03, run 2026-12-03-1 (run 2026-12-02-2's decision 5, option a)

## Decision
Operator's words: "Sure."

- `BeaconStyle.sharedWith()` returns `Optional<StandardBeacon>`, the beacon object
  `shared(...)`/`sharedSet(...)` took, instead of its name.
- `CompoundBeaconConstructorPart` gains `encryptedPart()` and `signedPart()` beside `name()`.
- No example or test called `sharedWith()` at the time of the decision.

## No `type()` discriminator, 2026-12-03 (recorded run 2026-12-04-1): O-041
