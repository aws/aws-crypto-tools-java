# D-062-dependency-message-copied-as-is: A dependency's message is copied as is; a custom component's message reaches the caller
- Status: approved
- Decided: by the operator, 2026-12-09, answering run 2026-12-09-2's decision list: "Sounds good on the recommendations" (decision 1, option (a))
- Recorded: 2026-12-09, by the Kiro default agent

## Decision
D-046's copy is not filtered: when a caller's keyring, branch key ID supplier or other component, or an
AWS answer, puts something in its message, the DB-ESDK exception built from it carries that text,
including the entries of `failures()`. The library's own messages and every accessor stay clean (D-036,
tested). Say so in the Javadoc of `DynamoDbEncryptionException` and `CustomComponentException`: "The
message of an exception from your own component, or from AWS, is copied as it is." Pin the behavior with
a test, because it is built but untested.

## Why
The AWS SDK copies too, the cause already carries the same text, the library cannot reliably recognize a
secret in free text, and the component's author controls what it says.

## Rejected
Redacting known value classes; writing a generic message for a caller's component or an AWS exception.
