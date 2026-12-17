# ContextOverlapInternal

StructuredEncryption's materials resolver (`sel/.../internal/mpl/CmmMaterialResolver`) builds the encryption context it
sends to the materials manager from the caller's base context plus the record's version-2 entries
(`aws-crypto-attr.<field>` for each SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT field, and `aws-crypto-legend`).
Dafny source: DB-ESDK origin/main b2ae6f06, `StructuredEncryption/src/AwsCryptographyDbEncryptionSdkStructuredEncryptionOperations.dfy`.

## 1. Behavior (Dafny)
- Encrypt (lines 784-820): only when some field is SIGN_AND_INCLUDE and the version-2 entries are not empty, the
  entries are added. A key shared with the base context fails with
  `E("Internal Error - Structured Encryption encryption context overlaps with Item Encryptor encryption context.")`
  (795-798). The CMM is then wrapped in a Required Encryption Context CMM over the added keys.
- Decrypt (1136-1180): the entries are added only `if head.version == 2` (1144), rebuilt from the record's plaintext
  SIGN_AND_INCLUDE fields as the legend resolves them; same overlap check (1154-1157) and wrapping. With a version-1
  header the input encryption context and CMM are used unchanged, even when the legend holds a `c`.
  `DecryptMaterials` gets `reproducedEncryptionContext := Some(encryptionContext)` (1205).
- `E(...)` is the module's generic `StructuredEncryptionException` with a message.

## 2. What changes natively
- `forDecrypt` adds the version-2 entries only when the header's version is 2 (it added them for any version).
  Observable difference before the change: a version-1 header whose legend has a `c` reproduced those entries,
  so the materials manager saw a different `reproducedEncryptionContext`, and a `c` on a key attribute with a
  version-1 base context threw `IllegalStateException`.
- The overlap check throws `structuredencryption.exceptions.InternalException` with Dafny's message instead of
  `IllegalStateException`.

## 3. Reachability of the overlap (after the change)
- Through the DB-ESDK: unreachable. A version-1 base context (with `aws-crypto-attr.<partition/sort key>`) is used on
  encrypt only when no attribute is SIGN_AND_INCLUDE (`ItemEncryptorConfig.deriveVersion`), so nothing is added; on
  decrypt only with a version-1 header, which now adds nothing. A version-2 base context has only
  `aws-crypto-table-name`, `aws-crypto-partition-name`, `aws-crypto-sort-name`.
- Through the test server: unreachable; `NativeStructuredClient` passes an empty base context.
- Only a direct caller of the internal resolver that passes a base context with an `aws-crypto-attr.` or
  `aws-crypto-legend` key reaches it. That makes it an unreachable check, `InternalException` by the
  error decisions, with Dafny's text.

## 4. Not changed (checked, equivalent)
- Dafny's item encryptor wraps the CMM over the base-context keys (ItemEncryptor Operations 847-866, 1087-1100) and
  StructuredEncryption wraps it again over the added keys. Natively one wrapper over the merged keys does both. I
  expect the required keys, the stored header context and the `reproducedEncryptionContext` to be the same, because
  each Required Encryption Context CMM adds its keys to the materials' required keys; this is read from Dafny, not
  tested against a nested pair of native wrappers.
