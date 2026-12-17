# PluginSetSel (D-162, D-170; Q1 batch 1)

No behavior change. `sel` applies main's `crypto-tools.java-library` plugin (build-logic): javac 21 with
`--release 8` and Error Prone (`-Xlint:all,-serial,-options -Werror`), tests on the Java 8 toolchain, google-java-format
through spotless (`spotlessCheck` runs in `check`, so in `build`), jacoco with the lcov report, the per-test coverage
listener, pitest (`pitest`, report-only) and the API report (`apiCompatibility`, skipped: no released `0.x`).

## 1. What changed
- `sel/settings.gradle.kts`: build-logic as plugin build and included build, the foojay resolver, the `libs` catalog
  (as `mpl/settings.gradle.kts`). `sel/build.gradle.kts`: the plugin replaces the Java 8 toolchain, the repository,
  JUnit and the compiler flags it sets; sel's `junitVersion` (5.14.5) is gone, the catalog's (5.11.3) applies.
  PIT's child JVMs get `-Ddbesdk.dafny.classpath` (CrossDecryptParityTest), as the test task does.
- `sel/.duvet/config.toml`: google-java-format's comment form (`// =`, `// #`), as `mpl/.duvet/config.toml` (D-164);
  sel has no duvet annotation yet, so nothing moves.
- Formatting: one commit, exactly `spotlessApply`'s output (re-running it on the build commit reproduces the format
  commit's tree for `sel/`, 0 diff lines).
- Error Prone: the de-recorded internal classes' generated `equals`/`hashCode`/`toString` (array fields compared by
  reference, array identities printed) are dropped where nothing reads them (D-170): `Terminal`, `EncryptedDataKey`,
  `PartialHeader`, `CanonicalField`, `CanonicalAuthField`, `CryptoItem`, `AuthItem`, `EncryptionMaterials`,
  `DecryptionMaterials`, `FieldKeyDerivation.FieldKey`. `AlgorithmSuite`, `Path`, `ParsedHeader`, `Footer.Parsed`
  and the public `MapStructureOutput`/`PathStructureOutput` keep theirs (no array fields flagged).
  `V2EncryptionContext.build` returns an unmodifiable map on both paths (callers only read it). `Path.hashCode` uses
  `Objects.hashCode`. Constructor `@param` tags move from class Javadoc to the constructors.
