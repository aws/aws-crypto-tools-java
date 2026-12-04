# D-018: CustomComponentException.getCause() is the customer's own exception
- Status: approved
- Decided: 2026-11-30 to 2026-12-03 (decision 4, option a), by the operator
- Recorded: 2026-12-04, run 2026-12-04-2 (from that run's assignment)

## Decision
From the assignment (item 3): `CustomComponentException.getCause()` is the customer's own
exception, however many libraries were in between. StructuredEncryption gets its own
`CustomComponentException` for its own callers; the DB-ESDK takes the component's exception from it
(StructuredEncryption's may be attached as suppressed). D-015 keeps the name.
