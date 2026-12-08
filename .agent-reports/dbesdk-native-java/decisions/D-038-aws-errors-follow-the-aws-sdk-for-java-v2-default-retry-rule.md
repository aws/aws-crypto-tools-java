# D-038: AWS errors follow the AWS SDK for Java v2 default retry rules
- Status: approved
- Decided: by the operator, in the Chorus doc "DB-ESDK native Java error handling: open questions"
  (`3vo1J94gFQEy`), Q11
- Recorded: 2026-12-08, run 2026-12-08-1, from that run's assignment. The doc is not on this
  machine; the quoted words are the assignment's statement of the doc's answer.
- Settles: run 2026-12-04-2's decision 2 (AWS 5xx answers are retryable)
- Authorizes: the MPL behavior change this needs (D-013, D-022)

## Decision
Assignment: "AWS errors follow the AWS SDK for Java v2 default retry rules; a configuration, request
or stored-item failure is never retryable. This settles run 2026-12-04-2's decision 2: AWS 5xx
answers are retryable (read the SDK's default retry condition in sdk-core 2.31.48, for example
`RetryUtils` and `RetryCondition`, cite it, and put the rule where the MPL and the DB-ESDK share it;
an MPL behavior change is authorized by this answer, D-013/D-022)."
