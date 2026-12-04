# Examples → Native Implementation Public-API Gap Report

Scope: does the native implementation under `dbesdk/src/main` provide the public
API that the `examples/` consume? Short answer: **no**. The examples drive the
public builder-based DB-ESDK surface (client entry points, config objects, beacon
config value types, the enhanced-client integration); the implementation today is
the internal engine behind that surface, so the examples would not compile against
the native module.

- Branch: `dbesdk-native-java-unverified`
- Base commit at time of audit: `aee44b1`
- Surface audited: every `software.amazon.cryptography.dbesdk.*` type the examples
  import or reference. MPL (`software.amazon.cryptography.materialproviders.*`) and
  AWS SDK v2 types are external dependencies, out of scope for "does the dbesdk
  implementation provide it".

## Method (how this was derived, not assumed)

1. Collected every `import software.amazon.cryptography.dbesdk.*` in `examples/`
   (34 distinct types, excluding the examples' own `ConfigUtils`/`ExampleUtils`).
2. Extracted the actual API each type is used through — builder-method chains,
   static factory calls, constructors, annotations, and the instance methods on
   client handles — by scanning the example sources.
3. Checked each type against `dbesdk/src/main`: file/package existence plus a
   grep for its `class|interface|enum|record` declaration anywhere in the module.
4. Spot-checked member parity for the name-present types (e.g. `.builder()`
   presence). Exact signatures, return types, and the full accessor set of output
   types were **not** exhaustively verified — see Caveats.

## Headline

Of 34 referenced types: **8 present by name**, **2 present under a different
package/shape**, **24 absent entirely**. Even the 8 name-present types mostly do
not expose the API the examples call (the four beacon config classes have no
`builder()`), so name-present ≠ usage-compatible.

## 1. Client entry points — ABSENT

| Type | API the examples use | Impl status | Backing internals that exist |
|---|---|---|---|
| `DynamoDbEncryptionInterceptor` | `.builder().tableEncryptionConfigs(Map<String,DynamoDbTableEncryptionConfig>).build()`; installed as a DynamoDB `ExecutionInterceptor` | ABSENT | `dynamodbencryptiontransforms.DynamoDbEncryptionTransforms` performs the request/response transforms an interceptor would delegate to |
| `DynamoDbItemEncryptor` | `.builder().config(DynamoDbItemEncryptorConfig).build()` and `.builder().fromEncryptionInterceptor(...)`; instance `encryptItem(item).encryptedItem()`, `decryptItem(item).plaintextItem()` | ABSENT (only `DynamoDbItemEncryptorException` exists) | `dynamodbitemencryptor.ItemEncryptorOperations` + `ItemEncryptorConfig` implement the core encrypt/decrypt item logic |
| `DynamoDbEncryption` | static `getEncryptedDataKeyDescription(...)`; branch-key-id-supplier creation | ABSENT | — |

## 2. Config objects — ABSENT (one partially backed internally)

| Type | Builder methods the examples use | Impl status |
|---|---|---|
| `DynamoDbTableEncryptionConfig` | `logicalTableName, partitionKeyName, sortKeyName, attributeActionsOnEncrypt, keyring, allowedUnsignedAttributePrefix, algorithmSuiteId, search, versions, writeVersion` | ABSENT |
| `DynamoDbItemEncryptorConfig` | `logicalTableName, partitionKeyName, sortKeyName, attributeActionsOnEncrypt, keyring, allowedUnsignedAttributePrefix, algorithmSuiteId` | ABSENT as named public type. Internal `ItemEncryptorConfig` has a builder with `logicalTableName, partitionKeyName, sortKeyName, attributeActionsOnEncrypt, allowedUnsignedAttributes, allowedUnsignedAttributePrefix, plaintextOverride` — different name; missing the MPL-typed `keyring`/`algorithmSuiteId` (its class comment states these are resolved "at the seam, not here") |

## 3. Beacon config value types — name-present ones lack builders; most absent

The examples construct every beacon type via `.builder()`. The four classes that
exist are plain `public final class …` with **no `builder()`** and are shaped as
the internal beacon-engine representation, not the public config value type.

| Type | API the examples use | Impl status |
|---|---|---|
| `StandardBeacon` | `.builder().name().length().loc().style().numberOfPartitions()...` + `.asSet()/.partOnly()/.shared()/.sharedSet()` | present class, **no builder** |
| `CompoundBeacon` | `.builder().name().split().constructors().encrypted().signed()` | present class, **no builder** |
| `VirtualField` | `.builder().name().parts()` | present class, **no builder** |
| `BeaconVersion` | `.builder().version().keyStore().keySource().keyId().single().standardBeacons().compoundBeacons().virtualFields().encryptedParts().signedParts().cacheTtl().defaultNumberOfPartitions().maximumNumberOfPartitions()` | present class, **no builder** |
| `BeaconKeySource` | static `BeaconKeySource.single(...)` | present sealed interface; member parity unverified |
| `VirtualTransform` | static `VirtualTransform.prefix(...)` | present sealed interface; member parity unverified |
| `ConstructorPart` | `.builder().name().required()` | present as a **nested** type in `CompoundBeacon.java`; examples expect a top-level `dynamodbencryption.ConstructorPart` with a builder |
| `Constructor` | `.builder().parts().asList()` | ABSENT |
| `EncryptedPart` | `.builder().name().prefix()` | ABSENT (internal `BeaconPart.Encrypted` record exists, different name/shape) |
| `SignedPart` | `.builder().name().prefix()` | ABSENT (internal `BeaconPart.Signed` record exists) |
| `VirtualPart` | `.builder().loc().trans()` | ABSENT |
| `BeaconStyle` | static `asSet()/partOnly()/shared(String)/sharedSet(String)` | ABSENT |
| `SearchConfig` | `.builder().versions().writeVersion()` | ABSENT |
| `SingleKeyStore` | `.builder().keyId().cacheTtl()` | ABSENT |

## 4. Branch-key-id suppliers — ABSENT

| Type | API the examples use | Impl status |
|---|---|---|
| `DynamoDbEncryptionBranchKeyIdSupplier` | `.builder().ddbKeyBranchKeyIdSupplier(...).build()` | ABSENT |
| `DynamoDbKeyBranchKeyIdSupplier` | interface a customer supplier implements | ABSENT |

## 5. Transforms API — one name-present (shape mismatch), two absent

| Type | API the examples use | Impl status |
|---|---|---|
| `DynamoDbEncryptionTransforms` | `.builder().tableEncryptionConfigs(...)`; instance `resolveAttributes(ResolveAttributesInput) -> ResolveAttributesOutput` | present class, but constructed via `new DynamoDbEncryptionTransforms(Map<String,TableConfig>)` (internal `TableConfig`, not `DynamoDbTableEncryptionConfig`), exposes `putItem*/getItem*/deleteItem*/batch*` transforms, and has **no `builder()` and no `resolveAttributes`** |
| `ResolveAttributesInput` | `.builder().tableName().item().version()` | ABSENT |
| `ResolveAttributesOutput` | return of `resolveAttributes`; output accessors read in the complex example | ABSENT |

## 6. Enhanced-client integration package — ENTIRELY ABSENT (7 types)

The implementation has no `dynamodbencryption.enhancedclient` package at all.

| Type | API the examples use | Impl status |
|---|---|---|
| `DynamoDbEnhancedClientEncryption` | static `createDynamoDbEncryptionInterceptor(...)` | ABSENT |
| `DynamoDbEnhancedTableEncryptionConfig` | `.builder().logicalTableName().keyring().allowedUnsignedAttributePrefix().algorithmSuiteId().schemaOnEncrypt()` | ABSENT |
| `DynamoDbEncryptionSignOnly` | annotation `@DynamoDbEncryptionSignOnly` | ABSENT |
| `DynamoDbEncryptionDoNothing` | annotation `@DynamoDbEncryptionDoNothing` | ABSENT |
| `DynamoDbEncryptionSignAndIncludeInEncryptionContext` | annotation | ABSENT |
| `SignOnlyTag` | `new SignOnlyTag()` (an AWS SDK `StaticAttributeTag`) | ABSENT |
| `DoNothingTag` | `new DoNothingTag()` | ABSENT |

## 7. Misc

| Type | API the examples use | Impl status |
|---|---|---|
| `CryptoAction` | enum constants `ENCRYPT_AND_SIGN, SIGN_ONLY, DO_NOTHING`; imported from `dynamodbencryption.CryptoAction` | WRONG PACKAGE: exists only at `structuredencryption.internal.CryptoAction` (also has `SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT`) |
| `EncryptedDataKeyDescription` | returned by `DynamoDbEncryption.getEncryptedDataKeyDescription`; accessors read in the example | ABSENT |
| `StructuredEncryptionException` | exception type | PRESENT at `structuredencryption.StructuredEncryptionException` |

## Present-by-name summary (8)

Correct package AND name: `BeaconKeySource`, `BeaconVersion`, `CompoundBeacon`,
`StandardBeacon`, `VirtualField`, `VirtualTransform`,
`dynamodbencryptiontransforms.DynamoDbEncryptionTransforms`,
`structuredencryption.StructuredEncryptionException`. Of these, the four beacon
classes expose no `builder()`, and `DynamoDbEncryptionTransforms` has a different
construction/method shape — so only `StructuredEncryptionException` (and, pending
member verification, the two sealed interfaces' static factories) is a clean match.

## What the implementation DOES provide today (the internal engine)

- `dynamodbencryption`: `DynamoToStruct`, `NumberNormalizer`, `FloatCompare`,
  `TermLoc`, and the beacon engine — `Beacon`, `BeaconKeyCache`,
  `BeaconKeyDerivation`, `BeaconKeyRetriever`, `BeaconKeySource`
  (`Literal`/`KeyStore` sources), `BeaconPart` (`Encrypted`/`Signed`),
  `StandardBeacon`, `CompoundBeacon`, `BeaconVersion`, `VirtualField`,
  `VirtualTransform`, `MaybeKeyId`, `MaybeKeyMap`.
- `dynamodbencryptiontransforms`: `DynamoDbEncryptionTransforms` plus the PartiQL/
  expression machinery (`ConditionExpressionParser`, `UpdateExpressionParser`,
  `ExpressionTokenizer`, `ExpressionEvaluator`, `QueryBeaconizer`, `ResultFilter`,
  `SearchInfo`, `TableConfig`, `ItemCryptor`, `PartiqlStatement`).
- `dynamodbitemencryptor`: `ItemEncryptorConfig`, `ItemEncryptorOperations`,
  `PlaintextOverride`, `DynamoDbItemEncryptorException`.
- `structuredencryption`: `StructuredEncryptionClient`, `crypto/*`, `wire/*`,
  `internal/*`, `V2EncryptionContext`, `MapStructureOutput`, `PathStructureOutput`,
  `StructuredEncryptionException`.

These are the components the public façade would delegate to; the gap is the
public builder-based surface on top, not the crypto/beacon logic underneath.

## Caveats

- Builder-method lists are the UNION of calls observed across the examples,
  extracted from example source; exact parameter/return types were not verified.
- Instance-method accessor sets on output types (e.g. `ResolveAttributesOutput`,
  `EncryptedDataKeyDescription`, the item-encryptor output) were not fully
  enumerated.
- Member-level parity for the name-present types was spot-checked (notably the
  missing `builder()` methods), not exhaustively verified method-by-method.
- MPL and AWS SDK v2 types the examples use are external dependencies and are not
  part of this gap — only the `dbesdk.*` surface is.

## Implication

Assembling this public API (new builder-based config/value types, the three client
entry points, the enhanced-client package, the transforms I/O types, a public
`CryptoAction`, and `builder()`s on the beacon value types) is a substantial body
of implementation work that creates/changes public API shape — i.e. the Phase-3
public-surface assembly in the development sequence, not a convention/formatting
pass. It should be scoped and sequenced deliberately against the behavior specs.
