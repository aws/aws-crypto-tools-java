# SharedDetails (D-043, D-042)

For a DB-ESDK exception that reports several failed attempts (`failures()` non-empty), each detail
the caller acts on is kept only when every attempt has the same value. Sources: D-043 (operator,
2026-12-08) citing the native Rust MPL `ErrorData::shared_remote`
(`aws-crypto-tools-rust` ffed590e `mpl/src/error/generated.rs:204-222`, not fetched, not read by
me); Dafny DB-ESDK 2c5c6d2e and MPL dab800a2a have no such details (a `CollectionOfErrors` holds
only messages), so there is no Dafny behavior to port and the failing inputs don't change (D-040).

## 1. Rule
- `service()`, `resource()`, `errorCode()`, `requestId()`: the value every attempt has, else empty,
  each compared on its own (Rust compares service and resource separately). All four are derived in
  `DynamoDbEncryptionException` from `failures()` when it is non-empty, so the rule has one place and
  also holds for an exception a caller builds with `failures(...)`; the builder's `service`/`resource`
  apply only without failures (review 1 of SharedDetails).
- `retryKind()` stays the deciding attempt's, so `retryable()` is true exactly when an attempt is.
- The kind is unchanged: D-031's order with D-042's priority list.
- "The same value" includes empty: one attempt without a value and one with it share nothing.
- One attempt: the shared value is that attempt's own.
- `NoMatchingDataKeyException.encryptedDataKeys()` does not exist yet (EncryptedDataKeyDescription
  component); the rule applies when it is built.
- No all-failed/any-failed marker (D-043, operator 2026-12-09).

## 2. KIND_PRIORITY
Approved (D-042). Its Javadoc drops "provisional" wording and cites D-042 and the Rust source D-042
names (`mpl/src/error.rs:370-380` `AGGREGATE_PRIORITY`), which I have not read.

## 3. Non-goals
Messages (WrappedMessages), custom component conversion (CustomComponentErrors).

## 4. Source pointers
- `dbesdk/.../internal/mpl/MplFailures.java` `decryptMaterialsFailure`, `KIND_PRIORITY`
- `dbesdk/.../exceptions/DynamoDbEncryptionException.java` class Javadoc, `errorCode()`, `requestId()`
