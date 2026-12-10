# D-068-mpl-hierarchical-keyring-converts-key-store-sdk-errors: The native MPL hierarchical keyring converts an AWS SDK exception from a caller's key store
- Status: approved
- Decided: by the operator, 2026-12-10. Asked "How much left? Can you make sure that all the code writing are done?", the operator was offered "treat my recommendations on the open decisions as approved, so the remaining code can be written ... Otherwise I'll record them as approved and queue them" and answered: "Queue them." Answers run 2026-12-10-1 decision 2, option (a).
- Recorded: 2026-12-10, by the dbesdk-native-java agent (run 2026-12-10-3)

## Decision
The native MPL's hierarchical keyring converts an AWS SDK exception thrown by a key store that isn't the
MPL's with `AwsErrors.from(sdk, null, BranchKeyResource.of(id))`, so `CustomKeyStoreErrorsExample`'s case
arrives as `ResourceNotFoundException` with the branch key as `resource()`. A non-AWS exception from a
caller's key store, cache or client supplier inside the MPL passes as it does today; that case is listed for
the MPL owners. Needs the MPL suite.
