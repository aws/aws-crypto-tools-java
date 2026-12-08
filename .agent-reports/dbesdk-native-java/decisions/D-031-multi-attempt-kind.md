# D-031: The kind of several failed attempts
- Status: approved, except the priority order after `ACCESS_DENIED`, which is open
- Decided: by the operator, in the Chorus doc "DB-ESDK native Java error handling: open questions"
  (`3vo1J94gFQEy`, read 2026-12-08, updated 2026-12-08 19:17 UTC), Q12
- Recorded: 2026-12-08, in the PR #16 update assignment
- Replaces: D-020 (on decrypt: a decryption failure, then an AWS error with its own kind, then "for
  another key") and O-018 (one DB-ESDK kind per case, decryption failure wins over an AWS error)

## Decision
Doc Q12: "one failed attempt is thrown as its DB-ESDK kind. Several failed attempts are thrown as one
exception whose kind is chosen in this order:
1. the first retryable attempt's kind;
2. otherwise, the kind all the attempts share;
3. otherwise, the first kind present in a fixed priority order that starts with `ACCESS_DENIED`. The
   rest of the order is still to be decided.

Every failed attempt, in the order tried, is listed in `failures()`." Why: "the kind is the most
actionable one, so a `switch` on `kind()` sees the real reason."

Doc Q15: which kind several failed attempts resolve to may change in a minor release.

## Open
The priority order after `ACCESS_DENIED`. Until it is decided, a case that rule 3 decides has no
defined kind. PR #16's `storeditem/NoMatchingDataKeyExample.readWithMultiKeyringWhoseKeysAllFail`
is one: an attempt for another key (`NO_MATCHING_DATA_KEY`) and a data key that failed to decrypt
(`VERIFICATION_FAILED`), neither retryable. It catches `DynamoDbEncryptionException` and has a TODO.

## Unchanged
D-023's `failures()`.
