# D-039: a failed multi-item read names the item by position
- Status: approved
- Decided: by the operator, in the Chorus doc "DB-ESDK native Java error handling: open questions"
  (`3vo1J94gFQEy`), Q13
- Recorded: 2026-12-08, run 2026-12-08-1, from that run's assignment. The doc is not on this
  machine; the quoted words are the assignment's statement of the doc's answer.

## Decision
Assignment: "a failed multi-item read (Query, Scan, batch) names the failing item by its position in
the request or response, never by its key values."
