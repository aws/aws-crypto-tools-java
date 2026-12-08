# D-035: a read failure reaches the caller as the DB-ESDK exception itself
- Status: approved
- Decided: by the operator, in the Chorus doc "DB-ESDK native Java error handling: open questions"
  (`3vo1J94gFQEy`), Q7
- Recorded: 2026-12-08, run 2026-12-08-1, from that run's assignment. The doc is not on this
  machine; the quoted words are the assignment's statement of the doc's answer.

## Decision
Assignment: "a failure on a read reaches the caller as the DB-ESDK exception itself, the same class a
write throws (thrown from `afterExecution`, not wrapped in `SdkClientException`)."
