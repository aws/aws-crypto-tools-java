# D-057-beacon-match-skips-widened: The beacon object check skips more cases so Dafny's error is reported
- Status: approved; constructor skip widened by D-097 (2026-12-11)
- Decided: by the operator, 2026-12-04, answering run 2026-12-04-1's decisions 4 and 5 (widen the constructor-part skip; skip the field check for a duplicate beacon name): "sure", "sure"
- Recorded: 2026-12-09, by the Kiro default agent (the answers were given 2026-12-04)

## Decision
- Skip every constructor part of a compound beacon whose own or named shared encrypted parts have a
  beacon not listed exactly once (widens O-043).
- Skip the field check of a beacon name listed twice for a style's or listed part's beacon too, as the
  constructor path already does.
Only the message of a configuration that fails anyway changes.
