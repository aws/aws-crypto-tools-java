# D-040: parity of failing inputs; a `switch` over `kind()` needs `default`
- Status: approved
- Decided: by the operator, in the Chorus doc "DB-ESDK native Java error handling: open questions"
  (`3vo1J94gFQEy`), Q14 and Q15
- Recorded: 2026-12-08, run 2026-12-08-1, from that run's assignment. The doc is not on this
  machine; the quoted words are the assignment's statement of the doc's answer.

## Decision
Assignment: "no input that fails in the Dafny DB-ESDK stops failing or the reverse; document that a
`switch` over `kind()` needs a `default` branch, in the `ErrorKind` Javadoc."
