# MPL bridge landed in core's internal.mpl (record)

Work branch `dbesdk-native-java-unverified`. Grounded against live source 2026-10-27.
Supersedes the earlier draft of this record that described a separate `dbesdk-mpl-bridge`
Gradle module — that module was collapsed into the core per the confirmed decisions below.

## Confirmed decisions
- **O1 — Dafny MPL now.** The product compiles against published Dafny MPL
  (`materialproviders.*`, `materialProvidersVersion=1.10.1`). The native MPL
  (`origin/mpl-native-java-unverified`, package root `mpl.*`) is an idiomatic *reshape*,
  not a package rename (verified: no `MaterialProviders` factory, `CryptographicMaterialsManager`
  renamed, Request/Response instead of Input/Output, `DbeCommitmentPolicy` top-level), so the
  switch is a body rewrite confined to `internal.mpl`, plus config type-reference swaps.
- **O2 — one module, MPL calls confined to `dynamodb.internal.mpl`** (Option C), replacing the
  earlier separate-module choice. Enforced by `MplConfinementTest` (ArchUnit).

## What is in this commit
- The MPL bridge classes now live in the core module at
  `dbesdk/src/main/java/.../dynamodb/internal/mpl/`:
  `CmmMaterialResolver` (CMM→materials), `MplBeaconKeyRetriever` (key store→beacon key),
  `MplEcKeyDecoder` (ECDSA P-384 decode). Behavior promoted from the conformance-passing
  test-server originals, cross-checked against `dbesdk-behavior/DynamoDbItemEncryptor.md` and
  `B4-KeyStoreRetrieval.md`.
- `dbesdk/build.gradle.kts`: MPL moved `testImplementation` → `api` (the public API will name
  MPL types); ArchUnit added as `testImplementation`; the `archunit` JUnit-Platform engine
  added to `includeEngines` (without it the `@ArchTest` rule silently does not run — found by
  mutation probe). DBE stays `testImplementation` (parity test only).
- `MplConfinementTest` (ArchUnit): no class outside `..dynamodb.internal.mpl..` may depend on
  `materialproviders.MaterialProviders` or `keystore..`. Scoped with `DoNotIncludeTests` +
  `DoNotIncludeJars` so it checks only our own classes, not the Dafny DBE jar (which shares the
  `dbencryptionsdk.*` namespace). Pass-through references to MPL handle types in config are
  intentionally allowed (coupling A).
- Test-server: reverted to depend only on the core (no separate bridge build); its
  `NativeStructuredClient` / `NativeItemEncryptorClient` / `SearchInfoFactory` import the bridge
  from `...dynamodb.internal.mpl` (same package path as before the collapse, so no logic change).

## Verification executed here (JDK 21)
- `dbesdk` `clean test` → green (225 tests incl. the round-trip + confinement tests).
- Mutation probes on `MplConfinementTest` (reverted): a main class outside `internal.mpl`
  referencing `MaterialProviders` and one referencing `keystore.KeyStore` each fail the build;
  clean state passes. The rule is real and non-tautological.
- `test-server/dbesdk` `build -PmodelDir=<commons>` → green after the revert.
- Bridge round-trip test (`CmmMaterialResolverRoundTripTest`): native↔native self-consistency
  only (byte-level native↔Dafny parity stays in `CrossDecryptParityTest`, structured layer).
- NOT runnable here: `make orchestrate` (SSH peer clone + live KMS).

## Blocked: P1 item-encryptor façade (not in this commit)
Adding the native public `...itemencryptor.DynamoDbItemEncryptor` (the Dafny DBE's exact FQN)
collides in the test-server JVM, which loads the Dafny DBE as its in-process cross-decrypt
oracle + delegation target. The native core deliberately avoids Dafny public entry FQNs today
(`StructuredEncryptionClient`, not `StructuredEncryption`; no `DynamoDbItemEncryptor`) so the
oracle can coexist. P1 needs a decision: (a) one module + test-server drops the in-process
Dafny DBE (dogfood the façade; item-encryptor cross-impl parity → `make orchestrate` only), or
(b) put the public façade in a thin module off the test-server classpath. Awaiting the user.

## Grounded façade signatures (for when P1 proceeds, on Dafny MPL)
Match the released GA DBE 3.8.1 public API (verified via javap): `keyring(IKeyring)`,
`algorithmSuiteId(DBEAlgorithmSuiteId)`. The repo examples import the *future* native-MPL shape
(`materialproviders.keyrings.*`, top-level `AlgorithmSuite`) that does not exist in MPL 1.10.1,
so they stay reference-only until native MPL lands (P5).
