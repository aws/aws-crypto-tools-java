# D-132: StructuredEncryption's error code: read it from the cause chain if N2 makes that simpler
- Status: approved
- Decided: by the operator, 2026-12-16, in the assignment for run 2026-12-16-1.
- Recorded: 2026-12-16, by the dbesdk-native-java agent (run 2026-12-16-1), from the assignment
- Answers run 2026-12-15-1 decision N3.

## Decision
Operator's words (assignment): "keep the error code field unless N2 makes reading it from the cause chain simpler, then
read it from the chain and drop the setter, in the same component."
