# D-048-mpl-no-matching-data-key-cause: An MPL `NoMatchingDataKeyException` with one attempt has that attempt as its cause; with several, none
- Status: approved
- Decided: by the operator, 2026-12-09, answering run 2026-12-09-1's decision 1 (option (a), keep): "Sounds good" (to the list of recommendations 1-4)
- Recorded: 2026-12-09, by the Kiro default agent after the operator's answers; no code built yet

## Decision
As built in FullCauseChain (D-044): one attempt is the cause, so a KMS failure on decrypt is in the
cause chain; several attempts are suppressed with no cause, and `failures()` plus the shared details
(D-043) give the caller each attempt.

## Rejected
The last attempt as the cause (the AWS SDK retry stage's rule), and the deciding attempt as the cause:
neither of several attempts caused the failure alone, and which one would be arbitrary.
