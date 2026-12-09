# D-054-beacon-exception-no-member-attribute-value: An `AttributeValue` with no member set (`UNKNOWN_TO_SDK_VERSION`) throws `BeaconException` until OneErrorFormat
- Status: approved
- Decided: by the operator, 2026-12-04, answering run 2026-12-02-1's decision 4: "Sure."
- Recorded: 2026-12-09, by the Kiro default agent (the answer was given 2026-12-04)

## Decision
Keep as built (Dafny has no counterpart). Its kind is settled in the OneErrorFormat component, which
deletes `BeaconException`: `InvalidItemException` unless that component finds a reason not to.
