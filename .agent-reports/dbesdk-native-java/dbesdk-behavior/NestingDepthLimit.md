# NestingDepthLimit

How deep a DynamoDB attribute value may nest. Sources: DB-ESDK `origin/main` 2c5c6d2e (fetched
2026-12-04); native `dbesdk/.../dynamodb/DynamoToStruct.java`, `internal/ItemEncryptorCore.java`.

## 1. Dafny
- `DynamoDbEncryption/src/Util.dfy` 18: `const MAX_STRUCTURE_DEPTH : uint64 := 32`.
- `DynamoToStruct.dfy` 309-313, 519: `AttrToBytes(a, prefix, depth := 1)` fails with
  `"Depth of attribute structure to serialize exceeds limit of 32"` when `depth > 32`; maps (628, 663)
  and lists (884, 909) recurse with `depth + 1`. So the top-level value is depth 1 and its leaf, under
  31 containers, is depth 32: accepted. 32 containers put the leaf at 33: rejected. Decoding
  (1139-1282) has the same bound.
- Dafny tests: `test/DynamoToStruct.dfy` 542 `TestMaxDepth` (31 alternating M/L containers round-trip),
  557 `TestTooDeep` (32 fail with the message above).
- Kind: `MakeError` -> `DynamoDbEncryptionException` (`DynamoToStruct.dfy` 226-235); the item
  encryptor passes it through (`AwsCryptographyDbEncryptionSdkDynamoDb(e)`).

## 2. Native
- `DynamoToStruct.attrToBytes` starts at depth 1 and checks `depth > 32` before each value, maps and
  lists recurse with `depth + 1`: the same boundary as Dafny.
- The failure left `encryptItem` as `DynamoToStructException`, not a DB-ESDK kind (O-020, D-016).
  D-016 and `ItemContentErrorsExample` (PR #16: "with values nested more than 32 levels deep" ->
  `InvalidItemException`) give the kind: the item encryptor converts it to `InvalidItemException`,
  message unchanged, on encrypt and on decrypt's `itemToStructured` (same function, same item-content
  failure). Deleting `DynamoToStructException` everywhere stays with OneErrorFormat (component 5 of
  run 2026-12-04-2, out of scope).

## 3. Why the conformance rows failed: the test server's framework
- Both rows fail on the native server with smithy-java's `InternalFailureException` before any
  handler runs. Reproduced locally (`/tmp` scratch program on the server's runtime classpath):
  `Validator.builder().build().validate(EncryptItemInput{plaintextItem: {pk, value: 31 nested maps}})`
  throws `ArrayIndexOutOfBoundsException: arraycopy: last destination index 58 out of bounds for
  object array[42]`, from 20 nested maps up. smithy-java `core` `Validator.ShapeValidator.pushPath`
  resizes the path array to `min(maxDepth - depth, depth * 1.5)`, which is smaller than the current
  depth once `depth > maxDepth / 2.5`; identical in 1.4.0 and 1.9.1 (the latest on Maven Central).
  `server-core` `HandlerAssembler` always adds `ValidationHandler` with a default `Validator`, so the
  server can't configure around it.
- This is the commons ledger's `java-deep-nesting-request-validation-overflow` (described for java-v3,
  but the cause is the framework every Java server shares). The native server declares it, so both
  rows are attributed skips, and fail loudly once a smithy-java fix lets the item through.

## 4. Non-goals
- Patching or shadowing smithy-java classes in the test server.
