# D-055-virtual-field-and-location-rejected: `StandardBeacon.Builder.build()` rejects `virtualField(...)` combined with `location(...)`
- Status: approved
- Decided: by the operator, 2026-12-04, answering run 2026-12-04-1's decision 2 (location after virtualField): "Reject sounds good."
- Recorded: 2026-12-09, by the Kiro default agent (the answer was given 2026-12-04)

## Decision
Setting both throws `InvalidConfigurationException` saying to use one of them. `name(...)` after
`virtualField(...)` stays allowed, because the location still points at the field.
