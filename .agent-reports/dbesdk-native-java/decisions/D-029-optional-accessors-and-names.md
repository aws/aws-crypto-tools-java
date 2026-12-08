# D-029: Accessors return `Optional` when the value may be absent; `errorCode()`, `isCredentials()`, `findCause(Class)`
- Status: approved
- Decided: by the operator, in the Chorus doc "DB-ESDK native Java error handling: open questions"
  (`3vo1J94gFQEy`, read 2026-12-08, updated 2026-12-08 19:17 UTC), Q8 and Q5
- Recorded: 2026-12-08, in the PR #16 update assignment
- Replaces: D-021's accessor name `awsErrorCode()`; D-022's "nullable accessors"; D-024 and O-024's
  name `isCredentialsFailure()`

## Decision
Doc Q8: the caller reads a failure's details "through accessors on the exception they catch, each
returning an empty `Optional` when it doesn't apply". Why: "the caller never has to read the message
or walk the causes."

| Accessor | Return type |
|---|---|
| `service()` | `Optional<Service>` |
| `resource()` | `Optional<Resource>` |
| `errorCode()` | `Optional<String>`, read from the AWS SDK cause (was `awsErrorCode()`) |
| `requestId()` | `Optional<String>`, read from the AWS SDK cause |
| `retryKind()` | `Optional<RetryKind>` |
| `isRetryable()` | `boolean` (unchanged) |
| `failures()` | `List<DynamoDbEncryptionException>` (unchanged, D-023) |
| `findCause(Class<T>)` | `Optional<T>`: the first exception of that type in the cause chain (new) |
| `AccessDeniedException.isCredentials()` | `boolean` (was `isCredentialsFailure()`) |
| `NoMatchingDataKeyException.encryptedDataKeys()` | unchanged; its shape is still open (D-024, O-023) |

Doc Q5: a customer reaches their own exception from a `CustomComponentException` with `findCause()`.

## Unchanged
D-021's types (`Service`, `RetryKind`, the resource types in `dynamodb.exceptions`) and the rule that
no MPL error type appears in a DB-ESDK signature. D-022's MPL kind split and rename.
