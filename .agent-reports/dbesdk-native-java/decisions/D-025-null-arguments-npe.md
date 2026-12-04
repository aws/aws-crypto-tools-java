# D-025: Null arguments stay NullPointerException; a missing builder setting stays InvalidConfigurationException
- Status: approved
- Decided: 2026-11-30 to 2026-12-03 (item 12), by the operator
- Recorded: 2026-12-04, run 2026-12-04-2 (from that run's assignment)

## Decision
Operator's words: "Keeping sounds good."

From the assignment: null arguments to public methods (`Objects.requireNonNull`, 29 sites) stay
`NullPointerException`, the Java and AWS SDK v2 convention; a missing builder setting stays
`InvalidConfigurationException` (O-016).
