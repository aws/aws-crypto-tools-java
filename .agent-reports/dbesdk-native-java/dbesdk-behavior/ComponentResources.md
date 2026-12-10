# ComponentResources (D-067, D-069, D-091)

Which `resource()` a failure from a caller's component carries. Dafny DB-ESDK 2c5c6d2e and MPL dab800a2a
(fetched 2026-12-10, run 2026-12-10-4) have no resource on these failures: a native component's exception that is
not an MPL exception becomes the module's `Opaque` error (`ToDafny.Error(RuntimeException)`, MPL
`runtimes/java/src/main/smithy-generated/.../ToDafny.java:141-187`), and an MPL exception keeps only its own
fields. So nothing here changes which inputs fail (D-040); it changes a native-only detail. CustomComponentErrors.md
section 1 is the conversion rule this amends.

## 1. Rule (D-034 as amended by D-069; D-067)
For an exception thrown by a caller's component and converted at the call (CustomComponentErrors.md section 2):
- `resource()` is the exception's own resource when it has one (an MPL exception naming a KMS key, branch key,
  key store table or keyring);
- otherwise the component's resource: `KeyringResource` for a keyring, `BranchKeyResource` of the beacon key for a
  key store's beacon key read, and `CustomComponentResource` naming the component's class for a materials
  manager, an item branch key ID supplier, a beacon-key cache (`getCacheEntry`, `putCacheEntry`), and a key
  store's `getKeyStoreInfo`.
- A DB-ESDK exception passes unchanged, with no component resource (D-070, D-044).
- A caller's materials manager's MPL exceptions are now converted at the call like a keyring's, so they carry the
  component resource; an MPL `NoMatchingDataKeyException` still passes unconverted, because its attempts classify
  the decrypt-materials failure further up (CustomComponentErrors.md section 1). The cause of a converted one is
  the MPL exception itself instead of a StructuredEncryption exception wrapping it; kind, message (copied, D-046),
  service and retry kind are the same as before. One more difference: an MPL `IncorrectDataKeyException` from a
  materials manager is now a `NoMatchingDataKeyException` with empty `failures()`, as it already was from a
  keyring; through StructuredEncryption it had one entry (`CmmMaterialResolver` 234-237, `MplFailures` 54-59).
- The own-resource rule applies at every call site: keyring, materials manager, key store beacon key read (an MPL
  exception naming a key store table wins over the beacon key), cache, `getKeyStoreInfo`, supplier.
- A class name can be synthetic: a lambda's class is a hidden class whose name is not a binary name, and an
  anonymous class is `Outer$1`. D-067 chose the class name; listed for the operator.

## 2. `CustomComponentResource` (planning/custom-component-resource-proposal.md)
Final class in `dynamodb.exceptions`, in `Resource`'s `permits` list: `of(String name)` (null rejected),
`name()`, equality and hash on the name, `toString` `CustomComponentResource(<name>)`.

## 3. `InvalidMaterialsException` Javadoc (D-091)
Says a component (keyring, materials manager, or the key store or cache beacon keys are read through) returned
materials that can't be used. The kind is unchanged.

## 4. Non-goals
Components the MPL calls inside its own keyrings (a key store inside the hierarchical keyring): the DB-ESDK never
sees those calls (D-068 handles the AWS SDK case in the MPL).

## 5. Source pointers
`dbesdk/.../internal/mpl/CallerComponents.java`, `MplFailures.java` (`fromComponent`), `ItemBranchKeyIds.java`,
`MplBeaconKeyMaterials.java`; MPL `ToDafny.java:141-187` at dab800a2a; DB-ESDK spec has no text on component
errors (`grep -rn "resource" specification/dynamodb-encryption-client`: no error-resource text, run 2026-12-10-1).
