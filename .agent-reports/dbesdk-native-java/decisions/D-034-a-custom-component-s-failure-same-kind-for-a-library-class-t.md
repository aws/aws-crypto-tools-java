# D-034: a custom component's failure: same kind for a library class, the AWS kind for an AWS SDK error, else `CustomComponentException`
- Status: approved
- Decided: by the operator, in the Chorus doc "DB-ESDK native Java error handling: open questions"
  (`3vo1J94gFQEy`), Q5
- Recorded: 2026-12-08, run 2026-12-08-1, from that run's assignment. The doc is not on this
  machine; the quoted words are the assignment's statement of the doc's answer.
- Extends: D-015 (the name), D-018 (the cause is the customer's own exception)

## Decision
Assignment: "a custom component's failure: an exception it created from one of the DB-ESDK's or
MPL's public exception classes (for example `throw new ThrottlingException(...)`) is reported as the
same kind, with `resource()` naming the component; an AWS SDK error it let through is reported as
that error's kind; anything else is `CustomComponentException`, whose cause is the customer's own
exception."

D-029 (doc Q5): the customer reaches their own exception with `findCause()`.
