# O-041: `CompoundBeaconConstructorPart` keeps `encryptedPart()` and `signedPart()` without a `type()` discriminator
- Status: approved
- Proposed: run 2026-12-03-1 ("Decisions waiting on the operator", item 2)
- Decided: 2026-12-03, by the operator, in the assignment for run 2026-12-04-1
- Recorded: 2026-12-04, run 2026-12-04-1

## Decision
Operator's words: "Sounds good", to option (a), keeping it as is: "keep `encryptedPart()` and
`signedPart()` without `type()`. It can be added later without breaking anyone."

- No `type()` method and no nested enum on `CompoundBeaconConstructorPart` (O-039 stands).
- Adding one later is additive.
