# D117-D121-D122-Followups (run 2026-12-12-1 decisions 16, 20, 21)

None of these changes Dafny behavior. Dafny DB-ESDK origin/main 2c5c6d2e Smithy
`DynamoDbEncryption/Model/DynamoDbEncryption.smithy`: `StandardBeacon.numberOfPartitions`, `BeaconVersion.
maximumNumberOfPartitions` and `defaultNumberOfPartitions` are optional `PartitionCount` members (absent = unset), which
`Integer` setters taking null now express; the checks on them (`BeaconConfig.build()`, `ConfigToInfo.dfy`
`GetPartitionCount`) are unchanged. The retry kind and the threading contract are native-only (no Dafny counterpart).

## 1. D-117: an explicit null retry kind on `NoMatchingDataKeyException.Builder` is final
- `retryKind(null)` on the builder makes the exception not retryable: `retryKind()` is empty even when an attempt in
  `failures()` or the cause is retryable. Before, the attempts' kinds were read past it.
- Unchanged: no `retryKind` call reads the first retry kind among the attempts; an explicit non-null kind wins; an
  interrupted thread gives empty. `cause(...)` without an explicit kind still takes the cause's kind.
- The mark is read from the builder the caller built, not from the copy it makes for a single failure (that copy
  only sets the cause), so a single throttled attempt doesn't override it either.

## 2. D-121: the three optional partition counts take `Integer`
- `StandardBeacon.Builder.numberOfPartitions(Integer)`, `BeaconConfig.Builder.maximumNumberOfPartitions(Integer)` and
  `defaultNumberOfPartitions(Integer)`; null unsets the count, so a `toBuilder()` copy can go back to the default. The
  accessors are unchanged (`OptionalInt` for the beacon, D-120; resolved `int`s for the configuration). The `build()`
  checks run on the value as set, as before.

## 3. D-122: threading contract of `PartitionSelector` and `ItemBranchKeyIdSupplier`
- Javadoc only: each may be called from several threads at once, so an implementation must be thread-safe, and it is
  called on the thread that calls the library (for the interceptor, the thread that makes the DynamoDB call; the
  interceptor refuses the async client).
