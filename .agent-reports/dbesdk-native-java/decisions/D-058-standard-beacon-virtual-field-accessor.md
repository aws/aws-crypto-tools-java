# D-058-standard-beacon-virtual-field-accessor: `StandardBeacon` gets `Optional<VirtualField> virtualField()`
- Status: approved
- Decided: by the operator, 2026-12-04, answering run 2026-12-04-1's decision 8: "Add it sounds good."
- Recorded: 2026-12-09, by the Kiro default agent (the answer was given 2026-12-04)

## Decision
Consistent with the other single-value getters (O-021). Empty for a beacon built without
`virtualField(...)`.
