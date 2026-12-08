# D-036: no secret or item key value in an exception
- Status: approved
- Decided: by the operator, in the Chorus doc "DB-ESDK native Java error handling: open questions"
  (`3vo1J94gFQEy`), Q9
- Recorded: 2026-12-08, run 2026-12-08-1, from that run's assignment. The doc is not on this
  machine; the quoted words are the assignment's statement of the doc's answer.

## Decision
Assignment: "key material, plaintext, ciphertext, encryption-context values and item key values never
appear in an exception (message, accessor, suppressed or cause text)."
