# DBESDK Native Java — MPL-Isolation Rewrite Plan

Status: research + plan, grounded against live source on `dbesdk-native-java-unverified`
(2026-10-27). Not reviewed by the user. Every specific claim below is to be re-confirmed at
the point of use (grounding rules). Companion to `step2-public-facade-implementation-plan.md`
and `structuredencryption-native-implementation-plan.md`; where this doc and step2 disagree on
the MPL target, see §3 — the disagreement is deliberate and awaits a user decision.

## 0. Scope: the test-server is OUT of scope

The cross-language conformance test-server (`test-server/dbesdk/`) is a **testing tool only**. Its
code is not part of the native rewrite and does not count toward the MPL-isolation analysis. In
particular, the MPL-calling classes that happen to live there today — `NativeMaterialResolver`,
`MplBeaconKeyRetriever`, `ItemEncryptorFactory`, `MplEcKeyDecoder`, `SearchInfoFactory`,
`NativeStructuredClient`, `NativeItemEncryptorClient` (all verified to live under
`test-server/dbesdk/src/main/java/.../{registry,config}/`, none in the library) — are **not library
assets to relocate**. They may be read as *reference* for how one caller wires MPL, but the plan's
ground truth for the library's own MPL bridge is the Dafny implementation (constraint 1), not these
classes. Consequently the library's CMM→materials and beacon-key bridges are **net-new library code
to be written fresh**, not code moved out of the test-server. (An earlier draft of this plan treated
them as relocatable assets and concluded the net-new MPL surface was "essentially none" — that
conclusion is withdrawn; see §6.)

## 1. Current state (verified)

Repo layout (`aws-crypto-tools-java`). Two in-scope pieces (library + examples) plus the out-of-scope
test-server; no root aggregator build:

| Piece | In scope? | Build | MPL coupling today |
|---|---|---|---|
| `dbesdk/` (library core) | **yes** | standalone Gradle (`dbesdk/settings.gradle.kts` → `dbesdk-native-java`) | **none in main**; Dafny MPL `1.10.1` + DBE `3.8.1` are `testImplementation` only |
| `examples/` | **yes** (customer-usage spec) | **no build file** (source only) | imports Dafny MPL `software.amazon.cryptography.materialproviders.*` |
| `test-server/dbesdk/` | **no** (testing tool) | standalone Gradle | MPL calls live here, against Dafny MPL — **excluded from this plan** (§0) |

Verification basis:
- `grep -rln "materialproviders\|keystore" dbesdk/src/main/java` → 0 files.
- `dbesdk/build.gradle.kts`: `api` = AWS SDK v2 `dynamodb` only; MPL/DBE under `testImplementation`.
- MPL bridge classes found only under `test-server/dbesdk/src/main/java/.../config/` and `.../registry/`.

### The engine already isolates MPL behind three native seams

The core never names an MPL type. It depends on native stand-ins that the bridge layer fills:

1. **Materials records** — `structuredencryption/internal/EncryptionMaterials.java`,
   `DecryptionMaterials.java` (plain records: plaintext data key, native `AlgorithmSuite`, EDKs,
   encryption context, signing/verification keys). `StructuredEncryptionClient` consumes these; its
   javadoc states "the CMM ... lives at the seam above this class, so the pipeline itself has no MPL
   dependency." Confirmed by reading the class — no MPL import, takes `EncryptionMaterials`/
   `DecryptionMaterials` as parameters.
2. **`BeaconKeyRetriever`** (`dynamodb/BeaconKeyRetriever.java`) — a `@FunctionalInterface`:
   `byte[] getBeaconKey(String keyId)`. Its javadoc: "This is the MPL boundary: the library depends
   on this narrow seam and never implements it."
3. **`BeaconKeyCache`** (`dynamodb/BeaconKeyCache.java`) — injected cache seam used by
   `KeyStoreBeaconKeySource` (which computes the cache-identifier bytes and HKDF derivation natively).

### The MPL-backed fillers do NOT exist in the library yet (test-server versions are reference only)

Nothing in the library fills these seams today. The classes that *do* perform the CMM→materials and
keystore→beacon-key calls (`NativeMaterialResolver`, `MplBeaconKeyRetriever`, `ItemEncryptorFactory`,
`MplEcKeyDecoder`, `SearchInfoFactory`, `NativeStructuredClient`, `NativeItemEncryptorClient`) all
live in the out-of-scope test-server (§0) and are excluded from the rewrite. They are useful to *read*
as one worked example of the MPL call surface, but they are not assets to move, and they are not the
correctness authority — the Dafny item-encryptor's materials-resolution behavior is (constraint 1;
use the `dafny-behavior-discovery` skill). What the library must build fresh:

- **CMM → materials** (the single most load-bearing bridge, the step the core deliberately omits):
  given the customer's CMM (or a keyring wrapped in a default CMM), call
  `GetEncryptionMaterials` / `DecryptMaterials` / `CreateRequiredEncryptionContextCMM`, convert MPL
  `model.EncryptionMaterials`/`DecryptionMaterials` → the native records, and map `AlgorithmSuiteInfo`
  → the native `AlgorithmSuite` (including ECDSA key decoding). Behavior to be derived from the Dafny
  source, not copied from `NativeMaterialResolver`.
- **key store → beacon key**: call `keystore.KeyStore.GetBeaconKey(...)` and satisfy the existing
  `BeaconKeyRetriever` seam. Tiny, but still net-new library code.

Note on keyring construction: the product does **not** build keyrings at all — customers build them
via MPL and pass them in (see examples). The test-server's `ItemEncryptorFactory` materializes
keyrings from wire config; that is a test-harness concern with no library analog and no place in this
plan.

### The target public API (from `examples/`, which is the executable spec of customer usage)

Distinct MPL types the examples pass into the (not-yet-built) façade:
- `materialproviders.Keyring` (21 call sites via `.keyring(...)`), `materialproviders.AlgorithmSuite`,
  `materialproviders.SecretBytes`, every `materialproviders.keyrings.*`,
  `materialproviders.keystore.{BranchKeyStore,KmsConfiguration}`,
  `materialproviders.cache.{CryptographicMaterialsCache,CacheType}`.
- Customers construct these **themselves** via MPL; the façade only *accepts* them. Keyring/keystore
  construction is never the product's job.

Public façade surface the examples require but which is largely ABSENT today (cross-checked against
glob of `dbesdk/src/main/java` + `step2-public-facade-implementation-plan.md`): `DynamoDbItemEncryptor`
(+Config/result types), `DynamoDbEncryptionInterceptor` (AWS SDK v2 `ExecutionInterceptor`),
`DynamoDbTableEncryptionConfig`, public `CryptoAction`, `SearchConfig`/`SingleKeyStore`/builder reshapes
on beacon types, `DynamoDbEncryption.getEncryptedDataKeyDescription`, branch-key-id suppliers, and the
whole `enhancedclient` package. Present today: the engine + beacon value types (StandardBeacon,
BeaconStyle, BeaconVersion, CompoundBeacon, VirtualField, …) and the StructuredEncryption core.

## 2. MPL coupling is two distinct kinds — treat them separately

**(A) Type-signature coupling** — the public API *mentions* MPL types (`Keyring`, `AlgorithmSuite`,
`BranchKeyStore`, `CryptographicMaterialsCache`). This is **forced by behavioral parity**: customers
hand the client an MPL-built keyring, exactly as the released DB-ESDK does. It cannot be hidden behind
a dbesdk-owned interface without breaking the examples and the released contract. Minimize churn here
by depending only on MPL's **public type names** (which the native MPL rewrite intends to preserve),
never on Dafny-internal/transpiled types.

**(B) Behavioral coupling** — the actual *calls* into MPL: `GetEncryptionMaterials`, `DecryptMaterials`,
`CreateRequiredEncryptionContextCMM`, `KeyStore.GetBeaconKey`, cache operations, `AlgorithmSuiteInfo`
decoding, ECDSA key decoding. This is fully confinable to one adapter package. It does **not** exist
in the library yet — it is net-new code to be written and confined to the bridge port — and it is the
code that gets rewritten when native MPL lands.

The rework-minimizing principle: **keep (B) in one shippable adapter package, and keep (A) pinned to
stable public MPL names.** The core engine stays on native seams and changes on neither axis.

## 3. DECISION TO CONFIRM — which MPL does the shipped product compile against *now*?

The live in-scope code (the `examples/`) uses **Dafny MPL**
(`software.amazon.cryptography.materialproviders.*`, `.keystore.*`; coords `1.10.1`/`3.8.1`). This
matches the current request's framing ("currently depends on Dafny MPL").

`step2-public-facade-implementation-plan.md` (a prior session) instead chose to consume the **native
MPL** branch `origin/mpl-native-java-unverified` under package `mpl.*`, accepting an example-import
skew. That switch was **planned but not executed** — no bridge or example imports `mpl.*` today.

These conflict. The current request says depend on Dafny MPL now and structure for native MPL later.
**Recommendation: build the façade against published Dafny MPL (`materialproviders.*`) now** — it makes
the examples compile unchanged, keeps the whole product green end-to-end today, and defers all native-MPL
instability to a single later swap of one adapter package + one dependency coordinate. This supersedes
step2's native-MPL decision unless the user reinstates it. **DECIDED 2026-10-27: Dafny MPL now (O1).**

## 4. Target layer architecture

```
customer code / examples
        │  passes materialproviders.Keyring / AlgorithmSuite / BranchKeyStore / cache
        ▼
┌─────────────────────────────────────────────────────────────────┐
│ PUBLIC FAÇADE   dbencryptionsdk.dynamodb[.itemencryptor|.transforms|.enhancedclient]
│  - accepts MPL public types in config (coupling A, parity-forced) │
│  - no MPL *calls*; delegates resolution to the bridge port        │
└───────────────┬───────────────────────────────┬──────────────────┘
                │ native seams only              │ holds the MPL object, hands it to ↓
                ▼                                 ▼
┌───────────────────────────────┐   ┌──────────────────────────────────────────────┐
│ CORE ENGINE (MPL-FREE)        │   │ MPL BRIDGE PORT   dbencryptionsdk.*.internal.mpl │
│  structuredencryption.*       │◄──┤  the ONLY package importing MPL (coupling B):  │
│  dynamodb.* engine            │   │   - CmmMaterialResolver (CMM→native materials) │
│  seams: EncryptionMaterials,  │   │   - MplBeaconKeyRetriever (keystore→beacon key)│
│  DecryptionMaterials,         │   │   - AlgorithmSuite mapping, EC key decode,     │
│  BeaconKeyRetriever,          │   │   - cache adapter → BeaconKeyCache             │
│  BeaconKeyCache               │   │  swapped wholesale when native MPL lands       │
└───────────────────────────────┘   └──────────────────────────────────────────────┘
```

Rules:
- **Core engine** imports no MPL type and makes no MPL call. Already true; keep it true.
- **MPL bridge port** is the only package that imports `software.amazon.cryptography.materialproviders.*`
  / `.keystore.*` / cache. One package, named so its role is unmistakable (e.g.
  `dbencryptionsdk.dynamodb.internal.mpl`). When native MPL arrives, rewriting this package (and bumping
  the build coordinate) is the whole migration for behavioral coupling.
- **Public façade** may *name* MPL public types in config signatures (coupling A, unavoidable) but
  contains no MPL *logic* — it forwards the customer's keyring/CMM/keystore object straight to the bridge.
- The façade→core boundary is the existing native seams; the façade→MPL boundary is the bridge port.

## 5. What can be written now with NO MPL dependency

Already done (engine): `structuredencryption.{crypto,wire,internal}.*`, `StructuredEncryptionClient`,
`dynamodb` beacon/virtual/number/DynamoToStruct engine, `dynamodb.transforms` engine,
`itemencryptor.{ItemEncryptorConfig,ItemEncryptorOperations,PlaintextOverride}`. These need only the
package relocation already described in step2 Batch 1, not MPL work.

Can be written now, still MPL-free (pure value/config/result POJOs + builders — coupling A only at the
*edges* where a field is typed `Keyring`/`AlgorithmSuite`, which is a type reference, not a call):
- Public beacon/search config value types + builder reshapes (step2 Batch 2): `SingleKeyStore`,
  `SearchConfig`, `Constructor`, `ConstructorPart`, `EncryptedPart`, `SignedPart`, `VirtualPart`;
  builders on `BeaconVersion`/`CompoundBeacon`/`VirtualField`; `BeaconKeySource.single`,
  `VirtualTransform` factories. None of these *call* MPL.
- Public `CryptoAction` enum + mapping to the internal action.
- `ResolveAttributesInput`/`Output`, `EncryptedDataKeyDescription`, `ParsedHeader` public view,
  exception types — pure data.
- `DynamoDbItemEncryptorConfig`, `DynamoDbTableEncryptionConfig`, `DynamoDbEnhancedTableEncryptionConfig`
  as builder POJOs: these *hold* a `Keyring`/`AlgorithmSuite`/`BranchKeyStore`/cache (coupling A), but do
  no MPL work — they are inert carriers until the bridge reads them.

## 6. What MUST bridge MPL — the stable seams to build (net-new library code)

Everything MPL-behavioral reduces to **two product seams**, both of which must be **written fresh in
the library** and grounded in the Dafny item-encryptor's behavior (constraint 1; `dafny-behavior-discovery`).
The product does not build keyrings — customers do — so there is no keyring-construction seam to build.

### Seam 1 — CMM → materials (`CmmMaterialResolver`)
Build this in the library's bridge port. Interface the façade depends on (MPL-free signature, native
records in/out):

```java
interface MaterialProvider {               // lives in core or façade; MPL-free signature
  EncryptionMaterials forEncrypt(List<CryptoItem> items, Map<String,byte[]> baseContext,
                                 /* suite selector */ DbeAlgorithmSuiteSelector suiteId);
  DecryptionMaterials forDecrypt(String tableName, List<AuthItem> authItems,
                                 byte[] headerBytes, Map<String,byte[]> baseContext);
}
```
The MPL-backed implementation (bridge port) holds the customer's `ICryptographicMaterialsManager`
(or wraps their `Keyring` in a default CMM, as the Dafny item encryptor does) and performs the
`GetEncryptionMaterials`/`DecryptMaterials`/`CreateRequiredEncryptionContextCMM` calls + the
`model.EncryptionMaterials`/`DecryptionMaterials` → native-record conversions. The exact call
sequence, default-CMM wrapping, and required-encryption-context handling must be derived from the
Dafny source at implementation time, not assumed. `DbeAlgorithmSuiteSelector` is a dbesdk-owned enum so
the *interface* stays MPL-free; the bridge maps it to `AlgorithmSuiteId.DBE(...)`.

### Seam 2 — key store → beacon key (`BeaconKeyRetriever`, seam already exists)
Build the MPL-backed retriever in the bridge port: call `keystore.KeyStore.GetBeaconKey(...)` and
satisfy the `BeaconKeyRetriever` seam. The seam *interface* already lives in the core and is already
MPL-free; only its MPL-backed implementation is net-new. Also build the `BeaconKeyCache` adapter over
the customer's `CryptographicMaterialsCache` (coupling A at the façade; behavioral call in the bridge).

### Supporting bridge pieces (same package, same swap)
`AlgorithmSuite` mapping from MPL `AlgorithmSuiteInfo`; ECDSA/EC key decoding; any
`model.EncryptedDataKey`↔native `EncryptedDataKey` conversion. All net-new library code in the bridge
port, derived from Dafny behavior.

Net-new MPL surface the product must own: **both behavioral seams above plus their supporting
conversions** — none of this exists in the library today. (The test-server contains its own MPL-calling
versions, but those are out of scope per §0 and are reference-only, not a starting point to copy.) The
work is (a) building the bridge port fresh, (b) building the public façade that drives it, (c) wiring a
product build that depends on MPL only in the bridge port's module/source set.

## 7. Ordered work plan (minimizes future rework; builds green at every gate)

Precondition: do step2 **Batch 1** first (relocate `dbesdk.*` → `dbencryptionsdk.*` (+`.internal`),
promote `CryptoAction`). Fixing the test-server's imports to the new package names is incidental
build-maintenance so the conformance sensor keeps running — not rewrite scope (§0). Gate: library
compiles; existing tests green; `make orchestrate` green (which requires the test-server to compile).

- **P0 — Build the MPL bridge port (net-new, keystone step).** Create
  `dbencryptionsdk.dynamodb.internal.mpl` in the library and **write fresh** (grounded in Dafny
  behavior, §6) the CMM→materials resolver (Seam 1), the MPL-backed beacon-key retriever (Seam 2),
  the `AlgorithmSuite`/`AlgorithmSuiteInfo` mapping, EC key decoding, and the native↔MPL record
  conversions. Define the MPL-free `MaterialProvider` seam the façade will use. Make MPL a dependency
  of **only** this package's compilation unit (see §8 build options). *Gate: library (core + bridge)
  compiles; new bridge unit tests + existing seam tests green; `make orchestrate` green over the
  declared-supported feature set.* This is the keystone: after it, every MPL call in the product lives
  in one package. (`make orchestrate` exercises the out-of-scope test-server as the conformance sensor;
  that is a downstream check of the library, not a rewrite of the test-server.)
- **P1 — Item-encryptor public façade** (step2 Batch 3) over the internal engine + Seam 1. Accepts
  `materialproviders.Keyring`/`AlgorithmSuite`; wraps keyring→default CMM in the bridge. *Gate: Phase-1
  conformance for item-encryptor features + Phase-2 local tests green; `make orchestrate` green.*
- **P2 — Beacon/search config value types + builders** (step2 Batch 2) — pure, MPL-free; unblocks
  searchable-encryption façade. *Gate: compile + unit tests; no conformance regression.*
- **P3 — Interceptor + transforms public façade** (step2 Batch 4): `DynamoDbEncryptionInterceptor`
  (AWS SDK v2 `ExecutionInterceptor`), `DynamoDbTableEncryptionConfig`, `DynamoDbEncryptionTransforms`
  builder + `resolveAttributes`/`getNumberOfQueries`, `ResolveAttributesInput/Output`,
  `DynamoDbEncryption.getEncryptedDataKeyDescription`, branch-key-id suppliers. Beacon-key retrieval
  uses Seam 2 through the bridge. *Gate: transforms/search conformance + local tests; `make orchestrate`.*
- **P4 — Enhanced-client package** (step2 Batch 5): helper, enhanced table config, annotations, tags.
  *Gate: compile + conformance for enhanced features.*
- **P5 — Wire `examples/` into the build** against the product + Dafny MPL, and make them compile and
  (offline ones) run. The examples are the acceptance test for coupling-A ergonomics. *Gate: examples
  module compiles; offline examples pass.*

Ordering rationale: P0 before any façade so façade code is physically unable to call MPL except through
the bridge. Pure config types (P2) can slot in parallel with P1/P3 since they carry no MPL behavior.
Per CDD rule 2, each component keeps its Phase-1 conformance + Phase-2 local gates green on every later
change; benchmarking/Duvet (Phase 4/6) come after the surface settles.

### When native MPL lands — the whole migration
1. Bump the bridge port's dependency from Dafny MPL to native MPL (one coordinate in one module).
2. Rewrite the bridge port's bodies if native MPL's call shapes differ. If native MPL preserves the
   public `materialproviders.*` type names, the façade signatures (coupling A) and the examples don't
   change at all; only the bridge bodies and the coordinate do.
3. Re-run all gates. Nothing in the core engine or the façade's own logic is touched.

## 8. Build-integrity options for "MPL in one place" (pick one — Open question O2)

The product build must guarantee the core can't accidentally import MPL while the bridge can.

- **Option A — separate Gradle module** `dbesdk-mpl-bridge` depending on `dbesdk-core` + Dafny MPL;
  the façade lives in a third module depending on both. Strongest enforcement (core module simply has
  no MPL on its classpath), matches the existing multi-build layout, cleanest native-MPL swap. More
  build wiring up front.
- **Option B — one module, MPL as `implementation` (not `api`)**, bridge package the only importer,
  enforced by an ArchUnit/Checkstyle rule that fails the build if any non-`internal.mpl` package imports
  `materialproviders`. Less module ceremony; enforcement is a test, not the classpath.

Recommendation: **Option A** — it makes coupling B structurally impossible to leak and makes the
native-MPL swap a single module's concern, which is exactly the rework-minimization goal.
**DECIDED 2026-10-27: Option A — a separate `dbesdk-mpl-bridge` Gradle module (O2).** Core keeps zero
MPL on its classpath; the bridge module depends on core (composite `includeBuild`) + Dafny MPL.

**SUPERSEDED 2026-10-27 → Option B / Option C: one module, MPL confined to `dynamodb.internal.mpl`,
enforced by an ArchUnit test (`MplConfinementTest`).** Reason: P1's public façade names MPL types and
must call the bridge; with the bridge in a separate module the façade cannot live in the core without
a circular dependency or a split package, and the released DB-ESDK ships as one artifact depending on
MPL. The bridge classes were collapsed into the core's `dynamodb.internal.mpl` package; MPL is now an
`api` dependency of the core; the confinement is a build-time check rather than a classpath boundary.

## 9. Assumptions & open questions (confirm before P0)

- **O1 (MPL target) — DECIDED 2026-10-27: Dafny MPL now.** Build against published Dafny MPL
  (`materialproviders.*`; `materialProvidersVersion`/`dbeVersion` from `gradle.properties`),
  superseding step2's native-MPL choice. Native MPL is a later one-coordinate + bridge-body swap.
- **O2 (build shape) — DECIDED 2026-10-27: separate module.** `dbesdk-mpl-bridge` Gradle module
  (Option A): core keeps zero MPL on its classpath; the bridge depends on core via composite
  `includeBuild` + Dafny MPL.
  **SUPERSEDED → one module (Option C):** bridge collapsed into the core's `dynamodb.internal.mpl`
  package; MPL is an `api` dep of the core; confinement enforced by `MplConfinementTest` (ArchUnit).
- **O3 (keyring vs CMM in public config).** Examples pass `Keyring`; the Dafny item encryptor also
  accepts a `cmm` (keyring XOR cmm). Confirm the public config exposes both (parity) or keyring-only
  for a first cut.
- **O4 (legacy override).** Dafny legacy override is an `{:extern}` bridge to the old DDBEC client
  (DynamoDbItemEncryptor spec §7). Assume OUT of scope for the first native cut; config must *reject* a
  legacy override, not silently ignore it. Confirm.
- **O5 (enhanced client).** The `enhancedclient` package integrates DDB enhanced-client `TableSchema`
  tags; confirm it is in scope for the first shippable cut or deferred.
- **O6 (examples build).** Examples currently have no build file; confirm adding one (P5) is wanted vs
  keeping examples as reference-only source.
