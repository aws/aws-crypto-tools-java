# O-034: Runtime `BeaconException` is settled in the next error-handling run
- Status: approved
- Proposed: run 2026-12-01-1 ("Decisions waiting on the operator", item 3)
- Decided: 2026-12-01, by the operator, in the assignment for run 2026-12-02-1
- Recorded: 2026-12-02, run 2026-12-02-1

## Decision
From the assignment: decision 3 (runtime `BeaconException`) is "settled by the operator's rule for
the next error-handling run ("one error format for the whole DB-ESDK"). Not this run."

Status note: the direction (one error format for the whole DB-ESDK) is approved; the mapping of
each `BeaconException` case is built and recorded in that run. Until then, new code in C keeps
throwing what the existing beacon code throws and adds no new exception class.
