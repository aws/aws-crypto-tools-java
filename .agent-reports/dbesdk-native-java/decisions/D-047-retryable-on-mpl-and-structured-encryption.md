# D-047-retryable-on-mpl-and-structured-encryption: `isRetryable()` becomes `retryable()` on the MPL and StructuredEncryption exceptions too
- Status: approved
- Decided: by the operator, 2026-12-09, answering run 2026-12-09-1's decision 5: "Sounds good except for no 5, I want them to be updated to retryable."
- Recorded: 2026-12-09, by the Kiro default agent after the operator's answers; no code built yet
- Amends: D-045 ("and the MPL's, if it is to match"); answers run 2026-12-09-1 decision 5

## Decision
Every native exception that has `isRetryable()` gets `retryable()` instead: the DB-ESDK's (D-045), the
native MPL's (`MaterialProvidersException`, `NoMatchingDataKeyException`, and any other), and
StructuredEncryption's. One name in all three libraries, as `SdkException.retryable()` in the AWS SDK
(sdk-core 2.31.48 `SdkException.java:84`). Rename every caller, test, test-server class and doc
(`mpl/docs/api-and-migration.md`). Keep an old-API adapter's names where the adapter exists to mirror
the Dafny-compiled API (`mpl/src/test/.../oldapi/`); say which you kept.

## Why
Run 2026-12-09-1's recommendation was to leave the MPL and StructuredEncryption alone because their
callers are libraries; the operator chose one name everywhere instead.
