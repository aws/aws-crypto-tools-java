# D-069-exception-own-resource-wins: An exception's own resource wins over its component's (amends D-034)
- Status: approved
- Decided: by the operator, 2026-12-10. Asked "How much left? Can you make sure that all the code writing are done?", the operator was offered "treat my recommendations on the open decisions as approved, so the remaining code can be written ... Otherwise I'll record them as approved and queue them" and answered: "Queue them." Answers run 2026-12-10-1 decision 3, option (b).
- Recorded: 2026-12-10, by the dbesdk-native-java agent (run 2026-12-10-3)

## Decision
When a caller's component rethrows an exception that already has a resource, `resource()` is the
exception's own resource; the component's resource is used only when the exception has none. The component
stays in the cause chain. Amends D-034. The tests that pinned option (a) change.
