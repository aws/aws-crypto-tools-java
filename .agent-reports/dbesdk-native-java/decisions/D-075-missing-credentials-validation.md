# D-075-missing-credentials-validation: Missing credentials are a `ValidationException`
- Status: approved
- Decided: by the operator, 2026-12-10. Asked "How much left? Can you make sure that all the code writing are done?", the operator was offered "treat my recommendations on the open decisions as approved, so the remaining code can be written ... Otherwise I'll record them as approved and queue them" and answered: "Queue them." Answers run 2026-12-08-1 decision 4, option (a) (keep as built).
- Recorded: 2026-12-10, by the dbesdk-native-java agent (run 2026-12-10-3)

## Decision
Keep as built: the SDK reports missing credentials as a plain `SdkClientException`, which the MPL classifies as
VALIDATION; `isCredentials()` answers true only for the credentials error codes (D-076).
