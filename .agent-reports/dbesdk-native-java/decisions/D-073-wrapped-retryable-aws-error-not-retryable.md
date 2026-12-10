# D-073-wrapped-retryable-aws-error-not-retryable: A caller's exception wrapping a retryable AWS error is a non-retryable `CustomComponentException`
- Status: approved
- Decided: by the operator, 2026-12-10. Asked "How much left? Can you make sure that all the code writing are done?", the operator was offered "treat my recommendations on the open decisions as approved, so the remaining code can be written ... Otherwise I'll record them as approved and queue them" and answered: "Queue them." Answers run 2026-12-08-1 decision 2, option (a) (keep as built).
- Recorded: 2026-12-10, by the dbesdk-native-java agent (run 2026-12-10-3)

## Decision
Keep as built: only the caller knows what their exception means.
