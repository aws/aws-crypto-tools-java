# D-074-retry-rule-in-mpl-internal: The shared retry rule stays in `mpl/.../internal/AwsErrors`
- Status: approved
- Decided: by the operator, 2026-12-10. Asked "How much left? Can you make sure that all the code writing are done?", the operator was offered "treat my recommendations on the open decisions as approved, so the remaining code can be written ... Otherwise I'll record them as approved and queue them" and answered: "Queue them." Answers run 2026-12-08-1 decision 3.
- Recorded: 2026-12-10, by the dbesdk-native-java agent (run 2026-12-10-3)

## Decision
Keep as built: `AwsErrors.isRetryable` stays in the MPL's `internal` package, to become public MPL API when the
MPL owners next touch the API.
