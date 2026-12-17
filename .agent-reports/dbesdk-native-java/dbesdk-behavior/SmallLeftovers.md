# SmallLeftovers

Tests for branches earlier reviews found untested, and two cleanups with no observable change. Dafny source: DB-ESDK
origin/main b2ae6f06 (`FilterExpr.dfy` `GetBeaconKeyId` 1600-1660, `QueryTransform.dfy` Output 78-100,
`DynamoDbMiddlewareSupport.dfy` `GetKeyIdFromHeader`).

## 1. Tests (no code change)
- A multi-tenant Query or Scan output whose original request has no `ExpressionAttributeValues` names no tenant
  (`BeaconKeyIds.forQuery` returns `ShouldHave` for absent values), so no result item is dropped for its tenant.
- A multi-tenant output whose request names no tenant (values present, none compared with the beacon key field) keeps
  every tenant's items (`QueryTransform.dfy` 94: the tenant check runs only `if keyId.KeyId?`).
- A write whose one hierarchical data key has a branch key ID that is not UTF-8 is `InvalidMaterialsException`
  (`DataKeyBranchKeyIds.ofWrite`, the kind D-091 gives; run 2026-12-14-1 M2 records it as built).
- `ImmutableCopies.set` keeps the source's iteration order, is unmodifiable, and does not follow later changes to the
  source (its Javadoc promises this; only `list` and `map` were tested, review MainMergePort-16).

## 2. Cleanups (no observable change)
- `Path.ofAttribute` builds its single-segment list once instead of building a singleton list and copying it into an
  `ArrayList` (run 2026-12-16-2, review 16 kept item). A null attribute name still fails with `NullPointerException`.
- `KeyStoreBeaconKeyProvider.getKeyMap`'s `Unknown key location` branch is removed: `KeyLocation` has a
  package-private constructor and exactly two subclasses, `Single` and `Multi`, so after the `Single` case the location
  is `Multi`. No input reaches the branch.
