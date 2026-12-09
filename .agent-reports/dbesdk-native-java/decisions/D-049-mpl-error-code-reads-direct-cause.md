# D-049-mpl-error-code-reads-direct-cause: The MPL's `awsErrorCode()` and `requestId()` read only the direct cause
- Status: approved
- Decided: by the operator, 2026-12-09, answering run 2026-12-09-1's decision 2 (option (a), keep): "Sounds good" (to the list of recommendations 1-4)
- Recorded: 2026-12-09, by the Kiro default agent after the operator's answers; no code built yet

## Decision
As built: like the AWS SDK's `awsErrorDetails()`, which describes only the exception itself. The
DB-ESDK walks the cause chain (D-029, D-044) and still finds `errorCode()` and `requestId()`. The
Javadoc and `mpl/docs/api-and-migration.md` say so.
