# Design proposal: `CustomComponentResource` (D-067)

Status: the type is approved (D-067, option (b) of run 2026-12-10-1 decision 1); this file is the design
proposal D-067 asks for before it is written. Written 2026-12-10, run 2026-12-10-4.

## Shape

```java
package software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions;

/**
 * A component you implemented that has no resource type of its own: a cryptographic materials
 * manager, an item branch key ID supplier, or the cache or key store that beacon keys are read
 * through.
 */
public final class CustomComponentResource implements Resource {
  public static CustomComponentResource of(String name);   // NullPointerException when null
  public String name();                                    // the component's class name, when the DB-ESDK names it
  equals / hashCode on name; toString "CustomComponentResource(<name>)"
}
```

`Resource`'s `permits` list gains it.

## Why this shape
- **Same as `KeyringResource`** (`dbesdk/.../exceptions/KeyringResource.java`): `of(String)`, `name()`, value
  equality on the name, final class, `Serializable` through `Resource`. A caller who already handles a keyring
  resource handles this one the same way. The interfaces involved (`CryptographicMaterialsManager`,
  `ItemBranchKeyIdSupplier`, `CryptographicMaterialsCache`, `KeyStore`) have no name of their own, so the
  DB-ESDK names the component by its class, as it names a caller's keyring (`CallerComponents.CallersKeyring`).
- **One type, not one per interface** (D-067 chose (b) over (c)): a caller acts on "which of my components
  failed", which the class name answers; the interface is implied by the class.
- **Static factory `of`**: the convention the five existing resource types use; no builder for one field
  (translation guidelines 3.1, no pattern the problem doesn't need).
- **`String`, not `Class<?>`**: a `Class` in an exception would pin the caller's class loader in every
  serialized or logged exception, and the existing `KeyringResource` already uses the class name as a `String`.

## Where it is set
- A caller's materials manager: every failure except an MPL `NoMatchingDataKeyException`, whose attempts
  classify the decrypt-materials failure further up (as for a keyring).
- A caller's `ItemBranchKeyIdSupplier` (`ItemBranchKeyIds.getBranchKeyId`).
- A caller's cache for beacon keys (`getCacheEntry`, `putCacheEntry`), and a caller's key store's
  `getKeyStoreInfo` (the logical key store name). A beacon key read keeps `BranchKeyResource` of the beacon key,
  the more specific resource.
- With D-069: when the component's exception already names a resource (an MPL exception with one), that
  resource wins; `CustomComponentResource` is used only when it has none.

## Ergonomics checklist (api-conventions section 7)
1. Common case simple: one factory, one accessor. 2. Nothing the caller must set: the DB-ESDK sets it. 3. Value
types: `name` is a class name; a `Class` is rejected above. 4. n/a. 5. Name: "custom component" is the term the
examples and `CustomComponentException` already use. 6. No near-duplicate: it differs from `KeyringResource` only
in what it covers; merging them would rename a type PR #16 already uses. 7. n/a. 8. n/a. 9. Coverage: Dafny has no
resource on these errors (an opaque error wraps the component's exception), so nothing is lost.
