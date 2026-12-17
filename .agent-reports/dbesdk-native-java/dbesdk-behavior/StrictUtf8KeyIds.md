# StrictUtf8KeyIds (D-156)

A beacon key ID that is not valid Unicode (a lone UTF-16 surrogate) fails instead of being encoded with `?` in its
place. Decision D-156 (run 2026-12-14-1 M5, option (b)): `UnsupportedRequestException` for a key ID taken from a
query value, `InvalidConfigurationException` for a configured one. Dafny source: DB-ESDK origin/main b2ae6f06.

## 1. Dafny
- `SearchInfo.dfy` 363-364, `getKeysCache`: the cache identifier ends in `UTF8.Encode(keyId)`, mapped with `E(e)`;
  it is computed before the cache lookup and before the key store is called. The key ID is the configured single key
  ID, or the multi-tenant ID a query names, or the branch key ID read from a write's header.
- `QueryTransform.dfy` 80-81 and `ScanTransform.dfy` 79-80, Output: `UTF8.Encode(keyId.value)` of the tenant the
  original request names, mapped with `E(e)`, before any item is checked.
- Dafny's `E` is the module's generic error; the kinds above are the native choice D-156 records.

## 2. Native, after the change
- `KeyStoreBeaconKeyProvider.getKeyMap`: a single-tenant key ID that `StandardCharsets.UTF_8.newEncoder()` cannot
  encode is `InvalidConfigurationException` "The beacon key ID is not valid UTF-8."; a multi-tenant explicit key ID
  is `UnsupportedRequestException` "A beacon key ID in the request is not valid UTF-8." Both fail before the cache or
  the key store is read. A write's branch key ID comes from a strict UTF-8 decode (`DataKeyBranchKeyIds.ofWrite`), so
  it always encodes.
- `DynamoDbEncryptionTransforms` Query/Scan output: the named tenant that cannot be encoded is
  `UnsupportedRequestException` with the same message, before any item is decrypted. The messages leave the value
  out, because a tenant ID can be a partition key value.

## 3. Not changed
- The partition ID and logical key store name encodes (`ConfigToInfo.dfy` 198-222, `BeaconConfigConverter` 240-244)
  are not key IDs; Dafny gives them their own messages. Left for a later look and listed for the operator.
