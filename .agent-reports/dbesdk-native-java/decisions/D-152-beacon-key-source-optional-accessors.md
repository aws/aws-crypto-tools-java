# D-152: `BeaconKeySource` keeps one class with two `Optional` accessors
- Status: approved
- Decided: by the operator, 2026-12-16, in the assignment for run 2026-12-16-1.
- Recorded: 2026-12-16, by the dbesdk-native-java agent (run 2026-12-16-1), from the assignment
- Answers run 2026-12-14-1 decision M1.

## Decision
The operator's words for this group: "Others sounds good", recorded as each item's recommendation in its report. The assignment: "M1-M6 (keep; M5: strict UTF-8 encoder for key IDs in a later component)".

Recommendation in runs/2026-12-14-1.md, M1: (a) one class, exactly one of `beaconKeyId()` and `beaconKeyFieldName()` present (built).
