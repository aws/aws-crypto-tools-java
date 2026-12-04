# Proposal: the beacon configuration public API (step 3 of run 2026-11-30-2)

Status: open points settled by O-017 (2026-11-30). Component A built in run 2026-12-01-1
(a6f2d09, dc5f02d); differences from the text below: `StandardBeacon.Builder.virtualField(...)`
(VirtualBeacon example), `BeaconStyle.shared/sharedSet` take a `StandardBeacon` (BeaconStyles
example), `BeaconKeySource.cache` takes the native MPL `CryptographicMaterialsCache` (the native
MPL has no `CacheType`), the computation moved to `dynamodb.internal.search` under new names, and
partitions and `multipleBeaconKeys` are not built yet. The shapes the general examples call are decided by D-010 ("the examples define
the public API"); this document says which those are, maps each class onto the Dafny model it
must cover (dbesdk-java-api-conventions §4), and lists the points the examples leave open, which
are the operator's (rule 14). Nothing below is implemented yet.

Sources: DB-ESDK `origin/main` 2c5c6d2e (fetched 2026-11-30):
`DynamoDbEncryption/dafny/DynamoDbEncryption/Model/DynamoDbEncryption.smithy` 52-98 and 323-875
(PartitionSelector, VirtualField..SearchConfig), `specification/changes/2025-08-25-beacon-partitions/change.md`,
`DynamoDbEncryptionTransforms/Model/DynamoDbEncryptionTransforms.smithy` (ResolveAttributes,
GetNumberOfQueries). Examples: `dbesdk/examples/.../searchableencryption/**` (general) and, for
intent only, `errorhandling/customcomponent/PartitionSelectorErrorsExample.java` and
`errorhandling/searchableencryption/MultiTenantBeaconErrorsExample.java`.

Every call the general examples make, extracted from their source:

| Type | Calls |
|---|---|
| `StandardBeacon` | `builder()`, `name`, `bitLength`, `location`, `style`, `numberOfPartitions`, `build` |
| `BeaconStyle` | `partOnly()`, `asSet()`, `shared(String)`, `sharedSet(String)` |
| `EncryptedPart` | `builder()`, `beacon(StandardBeacon)`, `prefix`, `build` |
| `SignedPart` | `builder()`, `name`, `prefix`, `build` (and `location`, Dafny `loc`) |
| `CompoundBeaconConstructor` | `of(CompoundBeaconConstructorPart...)` |
| `CompoundBeaconConstructorPart` | `required(EncryptedPart or SignedPart)` |
| `CompoundBeacon` | `builder()`, `name`, `separator(char)`, `encrypted(...)`, `signed(...)`, `constructors(...)`, `build` |
| `VirtualTransform` | `prefix(int)` |
| `VirtualPart` | `builder()`, `location`, `transformations(...)`, `build` |
| `VirtualField` | `builder()`, `name`, `parts(...)`, `build` |
| `BeaconKeySource` | `singleBeaconKey(String)`, `.cacheTtl(Duration)`, `.build()` |
| `BeaconConfig` | `builder()`, `standardBeacons`, `compoundBeacons`, `virtualFields`, `encryptedParts`, `keyStore`, `keySource`, `maximumNumberOfPartitions`, `build` |
| `DynamoDbTableEncryptionConfig.Builder` | `beaconConfig(BeaconConfig)` |
| `DynamoDbEncryptionTransforms` | `partitionQueries(QueryRequest) -> List<QueryRequest>`, `resolveVirtualFields(String table, Map item) -> Map<String,String>`, `resolveCompoundBeacons(String table, Map item) -> Map<String,String>` |

## Per class

Each class: immutable, `builder()` with a private constructor taking the builder. Public getters
follow O-021 (which superseded O-010 here): plain getters for single values, and read-only getters
returning unmodifiable collections for collection settings the library reads. No bridge class.

1. **`BeaconConfig`** (Dafny `BeaconVersion` inside `SearchConfig`). Examples fully determine the
   common shape. Covers: `version` (always 1, set by the library: checklist item 2),
   `SearchConfig.versions` (exactly one, `writeVersion` 1: one `BeaconConfig` per table is the
   whole space Dafny allows today), `keyStore`, `keySource`, `standardBeacons`, `compoundBeacons`,
   `virtualFields`, `encryptedParts`, `signedParts`, `maximumNumberOfPartitions`.
   Correction (O-017 (e)): the general examples do show `signedParts(...)`
   (`searchableencryption/complexexample/ComplexExampleClientSetup.java` 487) and name
   `defaultNumberOfPartitions(int)` (`BasicSearchableEncryptionExample.java` 197-200); the earlier
   text said they did not. `partitionSelector(PartitionSelector)` is O-017 (a). Varargs plus
   `Collection` overloads, as `ItemEncryptionSchema`'s builder has.
2. **`StandardBeacon`**. Fully determined: `name`, `bitLength` (Dafny `length`, 1..63),
   `location` (Dafny `loc`, defaults to `name`), `style`, `numberOfPartitions` (1..255).
   The existing `dynamodb.StandardBeacon` is the value-computation class with a builder named
   `length`/`loc`; the proposal splits it: the public class keeps only configuration, the
   computation moves to `internal` (it has public `getHash`, `hash`, `getBeaconValue` today).
3. **`BeaconStyle`**. Fully determined (four factories over Dafny's union). Already public.
4. **`EncryptedPart`**. Determined: `beacon(StandardBeacon)` instead of Dafny's `name`
   (checklist item 4: pass the object), `prefix`. Coverage kept: the name is the beacon's.
   Open: whether the beacon named must also be in `BeaconConfig.standardBeacons` (Dafny requires
   it by name) or is added implicitly; recommendation: require it, as Dafny does, and say so in
   the build error.
5. **`SignedPart`**. Determined: `name`, `prefix`; `location` (Dafny `loc`) proposed with the
   same name as `StandardBeacon.location`.
6. **`CompoundBeaconConstructorPart`**. Determined: `required(part)`. Dafny's `required: Boolean`
   needs `optional(part)` too; proposed. The part is an `EncryptedPart` or `SignedPart`; proposed
   as two overloads (`required(EncryptedPart)`, `required(SignedPart)`) rather than a common
   supertype, unless the operator wants a sealed `CompoundBeaconPart` interface for both.
7. **`CompoundBeaconConstructor`**. Determined: `of(parts...)` (Dafny `Constructor.parts`).
8. **`CompoundBeacon`**. Determined: `name`, `separator(char)` (Dafny `split`, a one-character
   string; `char` makes "exactly one" a type rule), `encrypted`, `signed`, `constructors`. Same
   split as `StandardBeacon`: the existing value-computation class moves to `internal`.
9. **`VirtualTransform`**. Determined: `prefix(int)`. Coverage: Dafny's union also has `upper`,
   `lower`, `insert(String)`, `suffix(int)`, `substring(int, int)`, `segment(String split, int
   index)`, `segments(String split, int low, int high)`; proposed as static factories of the
   same names. The existing `dynamodb.VirtualTransform` is a sealed interface whose
   implementations compute these; the public type gets the factories and the implementations move
   to `internal`.
10. **`VirtualPart`**, **`VirtualField`**. Determined: `location`, `transformations(...)`;
    `name`, `parts(...)`.
11. **`BeaconKeySource`**. Determined: `singleBeaconKey(String keyId).cacheTtl(Duration).build()`.
    The error-handling examples add `multipleBeaconKeys(String keyFieldName)` with the same
    `cacheTtl` (Dafny `MultiKeyStore`). Not shown anywhere: Dafny's `cache` (an MPL `CacheType`)
    and `partitionId`. Proposed: both as optional builder setters, `cache(CacheType)` taking the
    MPL value type (O-009 allows it) and `partitionId(String)`. `cacheTtl` is a `Duration`
    (ergonomics item 3) where Dafny has seconds; sub-second values are rejected.
    The existing `BeaconKeySource` is a sealed interface over `LiteralBeaconKeySource` and
    `KeyStoreBeaconKeySource`, which take derived keys and an MPL retriever; those move to
    `internal` and the public type becomes the configuration above.
12. **`PartitionSelector`** (customer-implemented, Dafny resource without `@extendable`).
    Not in the general examples; the error-handling example writes it as a lambda
    `(item, numberOfPartitions, logicalTableName) -> int`. Proposed: a `@FunctionalInterface`
    with `int partitionNumber(Map<String, AttributeValue> item, int numberOfPartitions, String
    logicalTableName)`; a result outside `0..numberOfPartitions-1` fails the write. Its threading
    contract (called concurrently, may do I/O) and which exception kind its own failure becomes are
    open.
13. **`DynamoDbTableEncryptionConfig.Builder.beaconConfig(BeaconConfig)`**. Determined. The
    builder then adds the signed beacons and the version tag to the schema's actions, as Dafny's
    `AddSignedBeaconActions` does (`DynamoDbEncryptionTransforms/src/Index.dfy` 60-72, 183), so callers don't list them (ergonomics item 2).
14. **Transforms operations.** Determined by the examples: `partitionQueries(QueryRequest)`
    returns one query per partition the query's beacons can be in (Dafny `GetNumberOfQueries`
    gives the count; the native returns the requests themselves, ergonomics item 8);
    `resolveVirtualFields` and `resolveCompoundBeacons` split Dafny's `ResolveAttributes`
    output (`VirtualFields`, `CompoundBeacons`) into two calls, each taking the table name and the
    item. Open: whether `resolveAttributes` with a `version` argument is also needed (Dafny's
    input has an optional `Version`); recommendation: no, since only version 1 exists.
15. **Map-based `DynamoDbEncryptionTransforms(Map<String, TableConfig>)`**: becomes non-public
    once the builder carries `beaconConfig`, and the test server builds `BeaconConfig` from the
    wire `SearchConfig` (replacing its `SearchInfoFactory`).

## Open points (for the operator)

- (a) `PartitionSelector` shape and its failure kind (12).
- (b) `BeaconKeySource` `cache`/`partitionId` setters (11).
- (c) `CompoundBeaconConstructorPart`: overloads vs a sealed part supertype; `optional(...)` (6).
- (d) `EncryptedPart`'s beacon: required in `standardBeacons` or implicit (4).
- (e) `BeaconConfig.signedParts`, `defaultNumberOfPartitions` names (1).

Recommendation: take the proposals as written; they follow the examples' naming and cover every
Dafny option. Building the example-determined part does not depend on (a)-(e) except that the
coverage options in them stay unexposed until decided.
