# D-007: StructuredEncryption library layout
- Status: approved direction (operator, 2026-11-27): StructuredEncryption is a separate library; layout chosen by the agent, for review
- Decided: direction 2026-11-27 by the operator (run 2026-11-27-4 assignment, step 2); layout by the agent in run 2026-11-27-4
- Supersedes: the "one module" part of D-006

## Layout
- `structured-encryption/` at the repository root is its own Gradle build, laid out like `mpl/`
  on `main`: `build.gradle.kts`, `settings.gradle.kts` (`rootProject.name =
  "structured-encryption-native-java"`), `gradle.properties`, `src/main/java`, `src/test/java`.
  It uses the repository's root Gradle wrapper (`./gradlew -p structured-encryption test`).
- Coordinates: `software.amazon.cryptography.dbesdk:structured-encryption-native-java:0.1.0-SNAPSHOT`.
- Packages stay under `software.amazon.cryptography.dbencryptionsdk.structuredencryption` (O-003):
  the root package (`StructuredEncryptionClient`, outputs, `V2EncryptionContext`), `crypto`,
  `wire`, `internal`, `exceptions`, and `internal.mpl` for every MPL call.
- The CMM calls (`CmmMaterialResolver`, `MplEcKeyDecoder`) moved from
  `dbencryptionsdk.dynamodb.internal.mpl` to `structuredencryption.internal.mpl` (D-001: the
  library calls the CMM itself).
- `dbesdk/` depends on it with `api(...)` and `includeBuild("../structured-encryption")` in
  `dbesdk/settings.gradle.kts`; the test server reaches it through its `includeBuild("../../dbesdk")`.
- The root `settings.gradle.kts` does not include it yet, for the same reason as `dbesdk`: it
  still uses the Dafny-compiled MPL, which has the native MPL's coordinates.
- Enforced by `structured-encryption/src/test/.../ArchitectureTest.java` (ArchUnit): no class
  depends on `dbencryptionsdk.dynamodb..` or `software.amazon.awssdk.services.dynamodb..`, and
  only `structuredencryption.internal.mpl` depends on `software.amazon.cryptography.materialproviders..`.
  Probed: adding a class that used a `dbencryptionsdk.dynamodb` class and `MaterialProviders`
  outside `internal.mpl` failed both rules.
- The `namespace` input (D-003) is applied: `StructuredEncryptionClient`, `Canonize`,
  `CanonicalPath` and `CmmMaterialResolver` take `String namespace` where they took `tableName`.

## Known limit
The MPL it depends on declares `software.amazon.awssdk:dynamodb` as an `api` dependency (the
key store needs it), so the AWS SDK DynamoDB module is on StructuredEncryption's classpath
transitively. StructuredEncryption's own code does not use it (the ArchUnit rule above).
