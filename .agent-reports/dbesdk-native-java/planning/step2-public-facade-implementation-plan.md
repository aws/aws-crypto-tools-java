# Step 2 — Public-Façade Implementation Plan (examples → native implementation)

Status: plan, grounded against live source on `dbesdk-native-java-unverified` and
`origin/mpl-native-java-unverified` (2026-10-27). Not yet reviewed by the user. Execute in the
reviewable batches below; do not treat any single claim here as settled without re-confirming at
the point of use (grounding rules).

## Locked decisions driving this plan
1. **dbesdk public API naming = `dbencryptionsdk.*`** (matches the Dafny-transpiled surface AND the
   merged examples). Public value types live DIRECTLY in `dbencryptionsdk.dynamodb` (the examples do
   NOT use a `.model` subpackage). Every existing `dbesdk.*` package must relocate.
   - `dbesdk.dynamodbencryption`        → `dbencryptionsdk.dynamodb` (public) + `dbencryptionsdk.dynamodb.internal` (engine)
   - `dbesdk.dynamodbencryptiontransforms` → `dbencryptionsdk.dynamodb.transforms` (+ `.internal`)
   - `dbesdk.dynamodbitemencryptor`     → `dbencryptionsdk.dynamodb.itemencryptor` (+ `.internal`)
   - `dbesdk.structuredencryption[.*]`  → `dbencryptionsdk.structuredencryption[.*]`
2. **MPL dependency = native MPL on `origin/mpl-native-java-unverified`**, consumed as its CURRENT
   package root `software.amazon.cryptography.mpl.*` (artifact `mpl-native-java`, group
   `software.amazon.cryptography`, `0.1.0-SNAPSHOT`). The examples keep importing
   `software.amazon.cryptography.materialproviders.*` — an accepted transitional skew; the MPL branch
   will later rename `mpl.*` → `materialproviders.*`, at which point the dbesdk `mpl.*` references
   flip to match and the examples compile unchanged. Do NOT edit example imports.
   - Native MPL confirmed to expose all types the examples use (Keyring, AlgorithmSuite, SecretBytes,
     every keyring, keystore.BranchKeyStore/KmsConfiguration, cache.*), only under `mpl.*`.

## Required public-API contract (from example call-sites)
### `dbencryptionsdk.dynamodb`
- `CryptoAction` (enum): `SIGN_ONLY`, `ENCRYPT_AND_SIGN`, `DO_NOTHING`,
  `SIGN_AND_INCLUDE_IN_ENCRYPTION_CONTEXT`. (Currently `structuredencryption.internal.CryptoAction`;
  make the public enum here, map internal action from it.)
- `DynamoDbEncryptionInterceptor` — `builder().tableEncryptionConfigs(Map<String,DynamoDbTableEncryptionConfig>).build()`;
  MUST implement AWS SDK v2 `software.amazon.awssdk.core.interceptor.ExecutionInterceptor`
  (added via `ClientOverrideConfiguration.addExecutionInterceptor`).
- `DynamoDbTableEncryptionConfig` — `builder()` with `logicalTableName(String)`, `partitionKeyName(String)`,
  `sortKeyName(String)`, `attributeActionsOnEncrypt(Map<String,CryptoAction>)`, `keyring(mpl.Keyring)`,
  `allowedUnsignedAttributePrefix(String)`, `allowedUnsignedAttributes(List<String>)`,
  `algorithmSuiteId(mpl.AlgorithmSuite)`, `search(SearchConfig)`, `.build()`.
- `StandardBeacon` — builder `name/length/numberOfPartitions/style` (builder exists; confirm all setters).
- `BeaconStyle` — static `partOnly()/asSet()/shared(String)/sharedSet(String)` (exists).
- `BeaconVersion` — `builder()` with `standardBeacons(List)`, `compoundBeacons(List)`, `encryptedParts(List)`,
  `version(int)`, `maximumNumberOfPartitions(int)`, `keyStore(mpl.keystore.BranchKeyStore)`,
  `keySource(BeaconKeySource)`. (Currently `of/create` factories — ADD builder.)
- `BeaconKeySource` — static `single(SingleKeyStore)`. (Currently sealed iface — ADD factory.)
- `SingleKeyStore` — `builder().keyId(String).cacheTtl(int).build()`. (ABSENT.)
- `SearchConfig` — `builder().writeVersion(int).versions(List<BeaconVersion>).build()`. (ABSENT.)
- `CompoundBeacon` — `builder().name(String).split(String).constructors(List<Constructor>).encrypted(List<EncryptedPart>).signed(List<SignedPart>).build()`. (Currently `create` — ADD builder.)
- `Constructor` — `builder().parts(List<ConstructorPart>).build()`. (ABSENT.)
- `ConstructorPart` — `builder().name(String).required(boolean).build()`. (Currently nested record in CompoundBeacon — make top-level public.)
- `EncryptedPart` — `builder().name(String).prefix(String).build()`. (ABSENT.)
- `SignedPart` — `builder().name(String).prefix(String).build()`. (ABSENT; used in complex example.)
- `VirtualField` — `builder().name(String).parts(List<VirtualPart>).build()`. (Currently `create` — ADD builder.)
- `VirtualPart` — builder `loc`/`trans` per virtual example. (ABSENT.)
- `VirtualTransform` — static factories incl. `prefix(...)`. (Currently sealed iface — ADD factories.)
- `DynamoDbEncryption` — static `getEncryptedDataKeyDescription(Map<String,AttributeValue>)` and
  `(byte[])`, both returning `List<EncryptedDataKeyDescription>`. (ABSENT.)
- `EncryptedDataKeyDescription` — accessors `keyProviderId()`, `keyProviderInfo()`, `branchKeyId()`,
  `branchKeyVersion()`. (ABSENT.)
- `DynamoDbKeyBranchKeyIdSupplier` (interface) — `String getBranchKeyIdFromDdbKey(Map<String,AttributeValue>)`. (ABSENT.)
- `DynamoDbEncryptionBranchKeyIdSupplier` — related supplier used with hierarchical keyring. (ABSENT.)

### `dbencryptionsdk.dynamodb.transforms`
- `DynamoDbEncryptionTransforms` — `builder().tableEncryptionConfigs(Map<String,DynamoDbTableEncryptionConfig>).build()`;
  instance `getNumberOfQueries(QueryRequest).numberOfQueries()` and
  `resolveAttributes(ResolveAttributesInput) -> ResolveAttributesOutput`. (Engine exists; wrong package + no builder/these methods.)
- `ResolveAttributesInput` — `builder().tableName(String).item(Map<String,AttributeValue>).version(int).build()`. (ABSENT.)
- `ResolveAttributesOutput` — `virtualFields() -> Map<String,String>`, `compoundBeacons() -> Map<String,String>`. (ABSENT.)

### `dbencryptionsdk.dynamodb.itemencryptor`
- `DynamoDbItemEncryptor` — `builder().config(DynamoDbItemEncryptorConfig).build()`;
  `encryptItem(Map).encryptedItem()`, `decryptItem(Map).plaintextItem()`. (Internal engine exists; ADD public wrapper + result types.)
- `DynamoDbItemEncryptorConfig` — `builder()` with `logicalTableName/partitionKeyName/sortKeyName/
  attributeActionsOnEncrypt(Map<String,CryptoAction>)/keyring(mpl.Keyring)/allowedUnsignedAttributePrefix/
  algorithmSuiteId(mpl.AlgorithmSuite)`. (Internal `ItemEncryptorConfig` exists, different shape.)

### `dbencryptionsdk.dynamodb.enhancedclient`
- `DynamoDbEnhancedClientEncryption` — static `createDynamoDbEncryptionInterceptor(Map<String,DynamoDbEnhancedTableEncryptionConfig>) -> DynamoDbEncryptionInterceptor`. (ABSENT.)
- `DynamoDbEnhancedTableEncryptionConfig` — `builder()` with `logicalTableName/keyring(mpl.Keyring)/
  allowedUnsignedAttributePrefix/schemaOnEncrypt(TableSchema<?>)/algorithmSuiteId`. (ABSENT.)
- Annotations `@DynamoDbEncryptionSignOnly`, `@DynamoDbEncryptionDoNothing`,
  `@DynamoDbEncryptionSignAndIncludeInEncryptionContext`; `StaticAttributeTag` helpers `SignOnlyTag`,
  `DoNothingTag`. (ABSENT; integrate with DDB enhanced-client `TableSchema` tag mechanism.)

### `dbencryptionsdk.structuredencryption`
- `StructuredEncryptionException` — exists; package move only.

## Architecture
Public façade (`dbencryptionsdk.*`) is a THIN API layer that (a) accepts native-MPL `mpl.*` types,
(b) delegates to the existing internal engine, (c) the interceptor implements the AWS SDK
`ExecutionInterceptor` and drives the transforms layer, (d) the enhanced client bridges DDB
enhanced-client `TableSchema`/attribute-tags into a `DynamoDbTableEncryptionConfig`.
Config value types (beacons, parts, SearchConfig, SingleKeyStore, …) are immutable builder POJOs that
feed the engine. Keep engine-internal classes (BeaconPart, TermLoc, NumberNormalizer, DynamoToStruct,
wire/*, crypto/*, internal/*) in `.internal` subpackages — examples never import them.

## Reviewable batches (increasing size, per staged-review convention)
- **Batch 1 (foundational, propose for review alone):** wire native MPL (`mpl-native-java`) into the
  dbesdk build; relocate all existing `dbesdk.*` engine packages → `dbencryptionsdk.*` (+`.internal`);
  promote `CryptoAction` to public `dbencryptionsdk.dynamodb.CryptoAction`; update the test-server and
  parity tests to the new packages. Gate: library + test-server compile; existing tests + `make orchestrate` green.
- **Batch 2:** beacon/search config value types + builder reshapes (SingleKeyStore, SearchConfig,
  Constructor, ConstructorPart, EncryptedPart, SignedPart, VirtualPart; builders on BeaconVersion/
  CompoundBeacon/VirtualField; `BeaconKeySource.single`, `VirtualTransform` factories).
- **Batch 3:** item-encryptor public surface (DynamoDbItemEncryptor + Config + result types) over the
  internal engine, taking `mpl.Keyring`/`mpl.AlgorithmSuite`.
- **Batch 4:** interceptor + transforms public surface (DynamoDbEncryptionInterceptor as AWS SDK
  ExecutionInterceptor; DynamoDbTableEncryptionConfig; DynamoDbEncryptionTransforms.builder +
  resolveAttributes/getNumberOfQueries; ResolveAttributesInput/Output; DynamoDbEncryption
  getEncryptedDataKeyDescription + EncryptedDataKeyDescription; branch-key-id suppliers).
- **Batch 5:** enhanced-client package (helper, enhanced table config, annotations, tags).

Per CDD: each reshaped component keeps its Phase-1 test-server conformance and Phase-2 local-correctness
gates green on every later change; benchmarking/Duvet (Phase 4/6) come after the surface settles.
