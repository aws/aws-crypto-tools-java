# O-013: StructuredEncryption has its own MPL-facing exceptions; MPL failures chain DB-ESDK -> StructuredEncryption -> MPL -> AWS SDK
- Status: approved
- Proposed: run 2026-11-30-2 ("Decisions waiting on the operator", item 7)
- Decided: 2026-11-30, by the operator, in the assignment for run 2026-11-30-3
- Recorded: 2026-11-30, run 2026-11-30-3

## Decision
Operator's words (option b): "StructuredEncryption gets its own exception for each MPL-facing kind
(at least `ServiceException`, and the others the D-004 table and O-001 need for MPL failures) in
`structuredencryption.exceptions`, and wraps the MPL failure in `CmmMaterialResolver`, so the chain
is DB-ESDK -> StructuredEncryption -> MPL -> AWS SDK, as D-002 says. Evidence the operator relied
on: the operator's examples document exactly this chain, `errorhandling/FailureHandler.java` 60-68
and `errorhandling/storeditem/NoMatchingDataKeyExample.java` 33-37 and 182-187 (which walks
`getCause().getCause()` to the MPL exception). Each level copies the details (service, resource,
AWS error code, request ID) to the exception above it. This settles PublicTableEncryption review
4's blocking finding."

- Rejects run 2026-11-30-2's recommendation (a), the two-level chain; D-002 stands unamended.
