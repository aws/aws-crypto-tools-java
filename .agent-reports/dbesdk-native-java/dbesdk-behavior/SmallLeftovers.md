# SmallLeftovers

Tests for branches earlier reviews found untested, and two cleanups with no observable change. Dafny source: DB-ESDK
origin/main b2ae6f06 (`FilterExpr.dfy` `GetBeaconKeyId` 1736-1784, `QueryTransform.dfy` Output 78-100,
`DynamoDbMiddlewareSupport.dfy` `GetKeyIdFromHeader`).

## 1. Tests (no code change)
- A request with no `ExpressionAttributeValues` names no tenant, even when its expressions hold value tokens
  (`FilterExpr.dfy` `GetBeaconKeyId`: `values.None?` gives `ShouldHaveKeyId`); a unit test of `BeaconKeyIds.forQuery`.
- A multi-tenant output whose request names no tenant (values present, none compared with the beacon key field) keeps
  every tenant's items (`QueryTransform.dfy` 94: the tenant check runs only `if keyId.KeyId?`).
- A write whose one hierarchical data key has a branch key ID that is not UTF-8 is `InvalidMaterialsException`
  (`DataKeyBranchKeyIds.ofWrite`). Run 2026-12-14-1 M2 reported this kind as built; D-153 approved only M2's other
  case, so the kind is listed for the operator. Dafny raises its generic `E` (`DynamoDbMiddlewareSupport.dfy` 171-176, the decode at 176).
- `ImmutableCopies.set` keeps the source's iteration order, is unmodifiable, and does not follow later changes to the
  source (its Javadoc promises this; only `list` and `map` were tested, review MainMergePort-16).

## 2. Cleanups (no observable change)
- `Path.ofAttribute` builds its single-segment list once instead of building a singleton list and copying it into an
  `ArrayList` (run 2026-12-16-2, review 16 kept item). A null attribute name still fails with `NullPointerException`
  (new `PathTest`).
- `KeyStoreBeaconKeyProvider.getKeyMap`'s `Unknown key location` branch is removed: `KeyLocation` has a
  package-private constructor and exactly two subclasses, `Single` and `Multi`, so after the `Single` case the location
  is `Multi`. The constructor now rejects a null location, so no input reaches the removed branch.
