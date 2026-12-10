# D-071-retryable-chain-vs-direct-cause: StructuredEncryption's `retryable()` walks the cause chain; the DB-ESDK reads the direct cause
- Status: approved
- Decided: by the operator, 2026-12-10. Asked "How much left? Can you make sure that all the code writing are done?", the operator was offered "treat my recommendations on the open decisions as approved, so the remaining code can be written ... Otherwise I'll record them as approved and queue them" and answered: "Queue them." Answers run 2026-12-10-1 decision 5, option (a) (keep as built).
- Recorded: 2026-12-10, by the dbesdk-native-java agent (run 2026-12-10-3)

## Decision
Keep as built. Revisit if a conversion ever nests the MPL exception deeper than the direct cause.
