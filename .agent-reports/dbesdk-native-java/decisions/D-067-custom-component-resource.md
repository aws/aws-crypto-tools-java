# D-067-custom-component-resource: One `CustomComponentResource` naming the component's class
- Status: approved
- Decided: by the operator, 2026-12-10. Asked "How much left? Can you make sure that all the code writing are done?", the operator was offered "treat my recommendations on the open decisions as approved, so the remaining code can be written ... Otherwise I'll record them as approved and queue them" and answered: "Queue them." Answers run 2026-12-10-1 decision 1, option (b).
- Recorded: 2026-12-10, by the dbesdk-native-java agent (run 2026-12-10-3)

## Decision
A failure from a caller's component with no resource type of its own (materials manager, branch key ID
supplier, cache, key store name call) gets `resource()` = a `CustomComponentResource` naming the
component's class, the same naming rule as `KeyringResource`. New public type: a design proposal under
`planning/` comes first. PR #16's `CustomBranchKeyIdSupplierErrorsExample` sentence "resource() names the
component" then holds.
