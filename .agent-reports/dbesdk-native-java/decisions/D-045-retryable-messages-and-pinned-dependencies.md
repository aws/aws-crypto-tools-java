# D-045: `retryable()`, messages copied from the wrapped exception, pinned dependency versions
- Status: approved
- Decided: by the operator, in the Chorus doc "DB-ESDK native Java error handling: open questions"
  (`3vo1J94gFQEy`, attached 2026-12-08 as upload 5b01d834...), Q3, Q8, Q10, Q11
- Recorded: 2026-12-09, after run 2026-12-08-1 ended
- Amends: D-029 (accessor names), D-037 (messages), D-033 (conversion)

## Decision
- Q8, Q11: `isRetryable()` is named `retryable()`. It matches the AWS SDK's `SdkException.retryable()`
  (sdk-core 2.31.48 `SdkException.java:84`).
- Q10: "We will keep the error message, but we will copy from the wrapped error message unless its a
  dbesdk." A caller still never relies on message text (D-037).
- Q3: "We need to keep track of all the dependency exceptions and will need to pin the dependency
  versions to not accidentally throw a dependency exception we didn't rewrap." Why: "the caller
  handles one set of classes. This is also following the AWS SDK."

## Follow-ups
- Library: rename `DynamoDbEncryptionException.isRetryable()` (and the MPL's, if it is to match) and
  every caller; copy the wrapped message where the DB-ESDK wraps a non-DB-ESDK exception; pin the
  StructuredEncryption, native MPL and AWS SDK versions the DB-ESDK converts.
- Examples: rename every `isRetryable()` call.
