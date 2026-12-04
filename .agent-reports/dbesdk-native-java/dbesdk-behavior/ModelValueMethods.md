# ModelValueMethods (O-031: `toBuilder`, `equals`, `hashCode`, `toString` on the public model classes)

Read at DB-ESDK `origin/main` 2c5c6d2e (fetched 2026-12-02). SDK v2 read: `dynamodb-2.31.48-sources.jar`
and `utils-2.31.48-sources.jar` from the Gradle cache (the library builds against 2.31.0,
`dbesdk/gradle.properties` 4).

## 1. Public surface
Dafny: no operation. Every configuration shape in `DynamoDbEncryption.smithy` (BeaconVersion,
StandardBeacon, BeaconStyle, EncryptedPart, SignedPart, CompoundBeacon, Constructor, ConstructorPart,
VirtualField, VirtualPart, VirtualTransform, BeaconKeySource), and `DynamoDbTableEncryptionConfig`
in the transforms/item-encryptor models, is a Smithy structure, which smithy-dafny turns into a
Dafny `datatype`. Dafny datatypes have structural equality; a member holding a resource
(keyring, CMM, key store, cache, selector) is a reference, which Dafny compares by identity.
No runtime behavior compares two configurations or prints one, so no Dafny behavior depends on these
methods. `git grep -E "config *== *|== *config\b"` over `DynamoDbEncryption/dafny/**/*.dfy` at
2c5c6d2e finds only verification clauses: the generated `Types.dfy` client predicates
(`this.config == config`), a loop `invariant` in transforms `Index.dfy` 147, and the item
encryptor's `ensures` in `Index.dfy` 47-55, which compare fields the constructor copied.

Native: the methods follow SDK v2's generated model classes,
`software.amazon.awssdk.services.dynamodb.model.AttributeDefinition` (2.31.48):
- `toBuilder()` returns `new BuilderImpl(this)` (184-186), a builder holding the same values.
- `equals` compares every field with `Objects.equals` (205-223); `hashCode` is `31 * h +
  Objects.hashCode(field)` over the same fields (196-202).
- `toString` is `ToString.builder("AttributeDefinition").add("AttributeName", ...)` (230-233):
  `ClassName(Field=value, ...)`, null fields left out, and fields marked sensitive replaced by a
  placeholder (Javadoc 226-228). `ToString` is `@SdkProtectedApi` (utils `ToString.java` 33), so
  the library writes its own equivalent instead of calling it.
- The SDK classes implement `ToCopyableBuilder`/`CopyableBuilder` (utils
  `builder/ToCopyableBuilder.java` 28-45). The native classes don't: they have plain `toBuilder()`
  methods (O-036, the operator: "toBuilder for now"), so `copy(Consumer)`, `Builder.copy()` and
  `applyMutation(Consumer)` don't exist. Adding the interfaces later breaks no caller.

## 2. Behavior
1. `equals`/`hashCode` compare the resolved values, the ones the accessors return (O-035). Lists
   compare in order (order is observable: constructors are tried in order, parts are written in
   order); maps compare as maps.
2. A field holding a customer-supplied component compares by identity (`==`) and hashes with
   `System.identityHashCode`: `BeaconConfig.keyStore`, `BeaconKeySource.cache`,
   `DynamoDbTableEncryptionConfig.keyring` and `.cmm`. The MPL interfaces define no value equality,
   and an implementation's own `equals` could make two different key sources equal.
3. Values compared resolved, so a default equals the same value set explicitly:
   `StandardBeacon.location` (defaults to the name; `beacons.md` 300-301, and Dafny resolves it at
   once with `GetLocStr`, `ConfigToInfo.dfy` 726-734, every later check using the string);
   `DynamoDbTableEncryptionConfig.logicalTableName` (defaults to the table name: from the
   operator's examples, D-010, not Dafny, where it is required); `ItemEncryptionSchema`'s key
   actions (from the `signAndIncludePrimaryKeysInEncryptionContext` flag, or `SIGN_ONLY`, or listed).
   The flag itself is not compared: nothing reads it but the key actions. A `BeaconConfig`,
   `CompoundBeacon` or `VirtualPart` list left unset reads as empty (setting it empty is rejected).
   `CompoundBeacon.constructors` unset is not the default constructor written out: Dafny builds the
   default from every part, all required (`AddConstructors`/`MakeDefaultConstructor`,
   `ConfigToInfo.dfy` 868-882, 997-1022), and the unset form also needs local parts (1158-1162), so
   the two are different configurations and compare as set.
   Not a default: `SignedPart.location`. Unset, Dafny reads the name as one attribute name
   (`GetLoc`, `TermLocMap(name)`, 718-725); set, it parses a path (`MakeTermLoc`). So unset is not
   equal to the name set as location. `BeaconKeySource.cache` and `.partitionId` have no resolved
   value (unset means a private cache and a random ID) and compare as set.
4. `toBuilder()` keeps what the caller configured, so changing one field on the copy behaves as
   it would on the original builder: a beacon whose location defaulted to its name follows the
   name after `toBuilder().name(...)`, while one set explicitly doesn't; a schema keeps its flag and
   its explicit actions. So two equal objects can give unequal copies after the same change
   (accepted, O-035). Building the copy unchanged gives an equal object.
5. `toString` prints `ClassName(field=value, ...)` over the values `equals` compares (resolved),
   leaving out unset fields with no resolved value and an optional list that reads empty, as SDK v2
   prints what it compares (`CreateTableRequest.toString`, 2.31.48). An initialized default such as
   `plaintextOverride` is printed. A component is printed as its class name, never through its own
   `toString`, so a keyring or cache that prints its key material can't leak it through a
   configuration. No configuration field holds key material or plaintext itself.
6. `logicalTableName`'s default is applied wherever a table configuration is read, because every
   reader uses the accessor: `DynamoDbEncryptionTransforms.Builder` (duplicate-logical-name check,
   the item encryptor, the table), the interceptor (built on the transforms), and the test server's
   `ItemEncryptorFactory.tableConfig` (passes the model's value; null leaves the default).

## 3. Scope (public types under `dynamodb.*`)
In scope, all four methods: `BeaconConfig`, `StandardBeacon`, `EncryptedPart`, `SignedPart`,
`CompoundBeacon`, `VirtualField`, `VirtualPart`, `BeaconKeySource`, `ItemEncryptionSchema`,
`DynamoDbTableEncryptionConfig`.

In scope, `equals`/`hashCode`/`toString` only, built with static factories and no builder (O-037):
`BeaconStyle`, `CompoundBeaconConstructor`, `CompoundBeaconConstructorPart`.

Already done: `BranchKeyIdRequest`, `itemencryptor.ParsedHeader` (all four, from earlier
components). `VirtualTransform`'s eight variants are records, which already have value
`equals`/`hashCode`/`toString`; they carry only ints, chars and a literal string.

Left out, with reason:
- `itemencryptor.EncryptItemResponse`, `DecryptItemResponse`: operation results, not
  configuration, with package-private constructors and no builder; they hold the plaintext item
  (O-038).
- `transforms.ExprContext`: made package-private (O-038); no public method takes or returns it,
  and its record `toString` prints expression attribute values.
- `itemencryptor.PlaintextOverride`: an enum.
- Clients and their builders (`DynamoDbEncryptionInterceptor`, `DynamoDbEncryptionTransforms`,
  `itemencryptor.DynamoDbItemEncryptor`, `enhancedclient.EnhancedClientSchemas.Builder`),
  utilities (`DynamoToStruct`, `NumberNormalizer`, `FloatCompare`), the enhanced-client tags and
  annotations, `ItemBranchKeyIdSupplier` (an interface), and the exceptions.

## 4. Non-obvious detail
- `BeaconConfig`, `CompoundBeacon`, `VirtualPart` store an unset optional list as `List.of()`;
  `toBuilder()` must hand back null for it, or the copy's `build()` throws "must not be empty".
- `toBuilder()` assigns the builder's fields directly, so no list is copied again and an unset
  optional list stays null. `ItemEncryptionSchema` is the exception: its builder's action map is a
  final `LinkedHashMap`, so `toBuilder()` copies the configured actions into it, which also keeps
  the copy's builder from changing the original.

## 5. Spec prose
No specification section covers equality or printing of configuration.

## 6. Non-goals
- No change to how any configuration is validated or used.
- No `serializableBuilderClass`, `SdkPojo`, `sdkFields` or `getValueForField`: those exist for the
  SDK's marshallers.

## 7. Source pointers
DB-ESDK 2c5c6d2e: `DynamoDbEncryption/dafny/DynamoDbEncryption/Model/DynamoDbEncryption.smithy`
(structures 594-760); SDK v2 2.31.48 `AttributeDefinition.java` 40-233,
`utils/ToString.java` 33-95, `utils/builder/ToCopyableBuilder.java` 22-45; `ConfigToInfo.dfy` 718-734.


## 8. Decisions
All approved: O-031 (amended by O-036), O-035, O-036, O-037, O-038.
