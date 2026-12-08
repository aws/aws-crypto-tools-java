# D-033: every library and JCE exception is converted; only DynamoDB's answer and a null argument pass through
- Status: approved
- Decided: by the operator, in the Chorus doc "DB-ESDK native Java error handling: open questions"
  (`3vo1J94gFQEy`), Q3 and Q4
- Recorded: 2026-12-08, run 2026-12-08-1, from that run's assignment. The doc is not on this
  machine; the quoted words are the assignment's statement of the doc's answer.

## Decision
Assignment: "every StructuredEncryption, MPL or JCE exception is converted to its DB-ESDK class; only
DynamoDB's own answer to a request (for example `ConditionalCheckFailedException`) and a null
argument (`NullPointerException`) are not."

With D-030, the converted exception keeps the outside exception (AWS SDK, JCE, the customer's own)
as its cause and attaches the library exceptions in between as suppressed. D-025 (null arguments
stay `NullPointerException`) is unchanged.
