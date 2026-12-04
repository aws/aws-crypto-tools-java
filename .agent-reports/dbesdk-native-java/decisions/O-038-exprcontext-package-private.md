# O-038: `transforms.ExprContext` package-private; responses left as they are
- Status: approved
- Proposed: run 2026-12-02-2 ("Decisions waiting on the operator")
- Decided: 2026-12-02, by the operator, in the assignment for run 2026-12-03-1
- Recorded: 2026-12-03, run 2026-12-03-1 (run 2026-12-02-2's decision 4)

## Decision
Operator's words: "Sure."

- Make `transforms.ExprContext` package-private if no public method takes or returns it, because
  its record `toString` can print query values.
- Leave `EncryptItemResponse` and `DecryptItemResponse` as they are (no value methods).
