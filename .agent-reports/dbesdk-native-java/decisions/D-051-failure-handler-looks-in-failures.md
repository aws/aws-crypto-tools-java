# D-051-failure-handler-looks-in-failures: PR #16's `FailureHandler.handleResourceNotFound` looks in `failures()` when `resource()` is empty
- Status: approved
- Decided: by the operator, 2026-12-09, answering run 2026-12-09-1's decision 4 (option (b)): "Sounds good" (to the list of recommendations 1-4)
- Recorded: 2026-12-09, by the Kiro default agent after the operator's answers; no code built yet

## Decision
With D-043, `resource()` is empty when several attempts don't agree on it, so a missing branch key
among several attempts no longer reaches `handleResourceNotFound`'s branch-key case. The example reads
`failures()` for the attempt that names the branch key when `resource()` is empty.

## Not built by the library agent
This is an edit to the operator's PR #16 (`errorhandling/FailureHandler.java`), made by whoever updates
that PR (constraint 11). `FailureKindsTest.aMissingBranchKeyIsResourceNotFound` pins the library side.
