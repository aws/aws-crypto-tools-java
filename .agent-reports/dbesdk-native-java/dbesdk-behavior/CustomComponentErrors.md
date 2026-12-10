# CustomComponentErrors (D-015, D-018, D-034, D-044; doc Q5)

How a failure inside a component the caller implemented reaches the caller. Dafny DB-ESDK 2c5c6d2e and MPL
dab800a2a (fetched 2026-12-10) wrap a native component's exception into the module's opaque error: the Dafny-compiled MPL Java's
`Keyring` wrapper catches `RuntimeException` from a native keyring (`smithy-generated/.../materialproviders/
Keyring.java:110, 144` at dab800a2a) and `ToDafny.Error(RuntimeException)` keeps an MPL exception's kind and
makes anything else `Error.create_Opaque(nativeValue)` (`ToDafny.java:141-187`); the kind a caller sees
is not parity (D-040 compares failing inputs, which do not change: every input that failed still fails).

## 1. Rule (D-034)
An exception thrown by a caller's component, as the library first sees it:
- a DB-ESDK exception: reaches the caller unchanged;
- an MPL exception: the DB-ESDK exception of the same kind, cause the component's exception, `resource()`
  the component (section 3), also when the MPL exception names a resource of its own (D-034's wording;
  listed for the operator). Two pass unconverted, so
  StructuredEncryption and the DB-ESDK convert them as they do the MPL's own: a keyring's MPL
  `NoMatchingDataKeyException` (its attempts classify the failure), and every MPL exception from a materials
  manager (no resource to add; the chain keeps the StructuredEncryption level);
- an AWS SDK exception (`SdkException`): the DB-ESDK kind the MPL gives that AWS error in its own calls
  (`AwsErrors.from`), cause the SDK exception, `resource()` the component;
- anything else (any other `RuntimeException`): `CustomComponentException`, message copied (D-046, D-062),
  cause the component's exception (D-018), `resource()` the component.
An `Error` is not caught. A caller's exception that wraps a retryable AWS error is a non-retryable
`CustomComponentException` (run 2026-12-08-1 decision 2, still open; unchanged).

## 2. Where the conversion happens, and why
At the one place where the DB-ESDK hands control to the caller's object, because only there is it known
that the exception came from the caller's code. A conversion at the operation boundary could not tell a
caller's exception from a bug in the MPL or StructuredEncryption (both throw only their own exceptions, D-033),
and could not name the component. The MPL passes a component's exception through (its `DefaultCMM` calls the
keyring without a catch; StructuredEncryption catches only MPL exceptions), so a DB-ESDK exception thrown at
the call site reaches the caller unchanged.
- Keyring and materials manager configured on the item encryptor (and the table configs, which build item
  encryptors): when the class is not one of the MPL's (`software.amazon.cryptography.materialproviders..`),
  the DB-ESDK wraps it in a delegating keyring or materials manager that converts what it throws.
- `ItemBranchKeyIdSupplier`: `ItemBranchKeyIds.getBranchKeyId`, the DB-ESDK method the MPL calls, converts
  what the caller's `getBranchKeyId(BranchKeyIdRequest)` throws.
- Key store and cache for beacon keys (`MplBeaconKeyMaterials`): calls on a key store or cache that is not
  one of the MPL's convert what they throw; the MPL's own convert only MPL exceptions, as today.
- A failed decrypt-materials call whose deciding attempt is a caller's own exception (a custom child of a
  multi keyring, or a caller's materials manager reporting attempts): `CustomComponentException` with every
  attempt in `failures()` and the caller's exception as the cause (D-018: "however many libraries were in
  between"; this one class differs from D-044's chain); before, the caller's exception itself was thrown. An attempt that is already a DB-ESDK exception (for example from
  `ItemBranchKeyIds` under a multi keyring) is used as is.

Not converted by the DB-ESDK (the MPL calls them, and the DB-ESDK never sees the call): a caller's key store,
cache, client supplier or MPL `BranchKeyIdSupplier` inside an MPL keyring, and a caller's child keyring inside
an MPL multi keyring on encrypt (the MPL reports it as `InvalidMaterialsException` naming the child). Their raw
exceptions reach the caller as the MPL lets them through. Listed for the operator.

## 3. The component in `resource()`
- Keyring: `KeyringResource.of(<class name>)`, as the MPL names a keyring (`MultiKeyring.java:129`).
- Beacon key store read: `BranchKeyResource.of(<beacon key id>)`, as the MPL's key store names it and as
  PR #16's `CustomKeyStoreErrorsExample` says ("For a key store, resource() is the branch key that it was reading").
- Materials manager, branch key ID supplier, cache, key store info call: no resource type fits; empty. Listed.

## 4. Source pointers
- `dbesdk/.../internal/mpl/CallerComponents.java` (new), `MplFailures.java` (`attempt`, `decryptMaterialsFailure`),
  `ItemBranchKeyIds.java`, `MplBeaconKeyMaterials.java`, `itemencryptor/DynamoDbItemEncryptor.java`.
- Examples: PR #16 `errorhandling/customcomponent/` (head 5929f1b).
