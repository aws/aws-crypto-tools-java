# MultiTenantKeySource: design proposal and open decisions (run 2026-12-14-1)

Status: open (proposed). The run's assignment says "design proposal first for the new public type ... Then build it", so
the recommended options below are built; each stays reversible until the operator answers.

## The public type: `BeaconKeySource.multipleBeaconKeys(String)`
Sources: PR #16 head 5929f1b8 `errorhandling/searchableencryption/MultiTenantBeaconErrorsExample.java` 92-96
(`BeaconKeySource.multipleBeaconKeys(TENANT_ID).cacheTtl(Duration.ofMinutes(10)).build()`, comment "Each item's
tenant_id attribute holds the ID of that tenant's beacon key."); main's `BasicSearchableEncryptionExample.java` 187-192
(the comment naming `BeaconKeySource.multipleBeaconKeys`); O-017 (b) and O-033 (`cache(CryptographicMaterialsCache)`,
`partitionId(String)` on both builders); Dafny `MultiKeyStore` (smithy 785-796).

Proposed (built):
```java
public final class BeaconKeySource {
  public static Builder singleBeaconKey(String beaconKeyId);          // unchanged
  public static Builder multipleBeaconKeys(String beaconKeyFieldName); // new
  public Optional<String> beaconKeyId();         // was String; empty for multipleBeaconKeys
  public Optional<String> beaconKeyFieldName();  // new; empty for singleBeaconKey
  public Duration cacheTtl();
  public Optional<CryptographicMaterialsCache> cache();
  public Optional<String> partitionId();
  public Builder toBuilder();  // equals/hashCode/toString cover the new field
  public static final class Builder { cacheTtl, cache, partitionId, build }  // one builder for both
}
```
Coverage: every `MultiKeyStore` member is expressible (`keyFieldName` -> the factory argument, `cacheTTL` -> `cacheTtl`
(`Duration`, whole seconds, checked in `build()` as for a single key), `cache`, `partitionId`). The default cache holds
1000 entries for `multipleBeaconKeys`, 1 for `singleBeaconKey` (`MakeKeySource`).

Checklist (`dbesdk-java-api-conventions` §7): 1 the common call is one factory and one TTL; 2 nothing the library can
derive is asked for; 3 `Duration`; 4 the cache object; 5 `beaconKeyFieldName` is Dafny's "Beacon Key Field Name" in
full; 6 one class, no near-duplicate type; 7 only the field name and TTL are required; 8 the caller runs no workflow;
9 covered (above).

### Decision M1: how one `BeaconKeySource` reports which kind it is
- (a) One class; `beaconKeyId()` becomes `Optional<String>`, plus `Optional<String> beaconKeyFieldName()`; exactly one
  is present. Built. Matches the SDK v2 style of `Optional` getters for optional members (D-029) and keeps the examples'
  `BeaconKeySource.xxx(...).cacheTtl(...).build()` chain. Changes the return type of an existing getter (no example
  reads it).
- (b) A sealed `BeaconKeySource` with `SingleBeaconKey` and `MultipleBeaconKeys` subclasses, each with a plain `String`
  getter; callers use `instanceof`. Two more public types.
- (c) Keep `String beaconKeyId()` and return null for a multi source. Against D-029.
- (d) (a) plus a `type()` accessor returning a small enum (`SINGLE_BEACON_KEY`, `MULTIPLE_BEACON_KEYS`), as SDK v2's
  union model `AttributeValue` has `type()` (review MultiTenantKeySource-1, dynamodb-2.60.2 sources, line 934). One
  more public enum for two kinds.
- Recommendation: (a).

## Error kinds (Dafny raises one `DynamoDbEncryptionException` for all of these)
### Decision M2: a write whose encryption result can't give a beacon key ID
Cases: more than one data key, a key provider other than `aws-kms-hierarchy` (PR #16's Raw AES case, which catches
`ValidationException`). A missing parsed header can't happen (a plaintext write computes no beacons) and is
`InternalException` (D-090).
- (a) `InvalidConfigurationException` (the table's keyring or plaintext policy is the mistake; a `ValidationException`,
  as the example catches). Built.
- (b) `UnsupportedRequestException`.
- Recommendation: (a).
A provider info that is not valid UTF-8 (only a caller's own keyring that claims `aws-kms-hierarchy` can write one) is
built as `InvalidMaterialsException`, as unusable beacon materials (D-091's kind).

### Decision M3: a Query or Scan result item with more than one data key (multi-tenant, key ID known)
- (a) `InvalidItemException`, the item named by its position as every multi-item read failure is (D-039, D-092). Built.
- (b) `UnsupportedRequestException` (the request can't be served on this table).
- Recommendation: (a).

### Decision M4: the message for several key IDs in one query
Dafny: "Multiple values found for F in query : a, b". The values are tenant (branch key) IDs and the key field may be
the partition key, so they can be item key values (D-036).
- (a) Leave the values out: "Multiple values found for F in query." Built, as `UnsupportedRequestException`, the query
  path's kind.
- (b) Dafny's text with the values.
- Recommendation: (a).

## Not built here
- The test server: the commons model's `BeaconKeySource` has only `single`, so the native server keeps rejecting a
  multi key store; the commons change is listed for the operator in the run report.
- A key ID with a lone UTF-16 surrogate: Dafny fails its UTF-8 encode, native substitutes `?` (also true for a single
  key ID today). Decision M5: (a) leave; (b) a strict encoder that fails with `UnsupportedRequestException` for a query
  value and `InvalidConfigurationException` for a configured ID. Recommendation: (b), in a later component.
