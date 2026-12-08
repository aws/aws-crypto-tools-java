# D-030: Flat causes: the cause is the original outside exception; library exceptions in between are suppressed
- Status: approved
- Decided: by the operator, in the Chorus doc "DB-ESDK native Java error handling: open questions"
  (`3vo1J94gFQEy`, read 2026-12-08, updated 2026-12-08 19:17 UTC), Q6 (with Q3)
- Recorded: 2026-12-08, in the PR #16 update assignment
- Replaces: D-002 (StructuredEncryption keeps the dependency's exception as the cause, giving
  DB-ESDK -> StructuredEncryption -> cause) and O-013 (the chain DB-ESDK -> StructuredEncryption ->
  MPL -> AWS SDK)

## Decision
Doc Q6: the cause is "always the original outside exception, or none. Each library copies the cause
from the exception below it and attaches that exception as suppressed. A KMS failure during
`decryptItem` arrives as a DB-ESDK `AccessDeniedException` whose cause is the `KmsException`, with
the exceptions from the libraries in between as suppressed." Why: "stack traces stay short,
`findCause()` finds the AWS SDK exception at once, and nothing is lost."

An outside exception is one none of the encryption libraries created: an AWS SDK exception, a Java
crypto (JCE) exception, or the customer's own exception (doc Terms). Q3: every StructuredEncryption,
MPL or JCE exception is converted to its DB-ESDK class.

## Unchanged from D-002 and O-013
StructuredEncryption still has its own exception classes for the MPL-facing kinds (O-013, D-004,
O-019), and each layer still copies the details to the exception above it. Only what is set as the
cause changes: the StructuredEncryption and MPL exceptions are attached with `addSuppressed`.
