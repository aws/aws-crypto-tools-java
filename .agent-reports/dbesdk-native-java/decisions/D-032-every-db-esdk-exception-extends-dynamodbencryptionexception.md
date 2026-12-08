# D-032: every DB-ESDK exception extends `DynamoDbEncryptionException`, unchecked
- Status: approved
- Decided: by the operator, in the Chorus doc "DB-ESDK native Java error handling: open questions"
  (`3vo1J94gFQEy`), Q1
- Recorded: 2026-12-08, run 2026-12-08-1, from that run's assignment. The doc is not on this
  machine; the quoted words are the assignment's statement of the doc's answer.

## Decision
Assignment: "every DB-ESDK exception extends `DynamoDbEncryptionException`, unchecked, not an AWS
SDK `SdkException`."

Unchanged from what is built: `DynamoDbEncryptionException extends RuntimeException`.
