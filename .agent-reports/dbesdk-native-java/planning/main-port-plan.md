# Port plan: merge origin/main into dbesdk-native-java-unverified (D-130)

Written 2026-12-16, run 2026-12-16-1, component 0 (PortPlan). Read from `origin/main` f99a3f9f (fetched this run; one
commit past run 2026-12-15-1's 08f87100: #35 "ci(test-server): point the commons workflows at main") with `git show`.
Merge base with the branch: a96aab15.

## What main enforces

| Module | Build on main | What it runs |
|---|---|---|
| `mpl/` | `id("crypto-tools.java-library")` from `build-logic/` (`mpl/settings.gradle.kts` includes `../build-logic`, the foojay toolchain resolver and the `libs` catalog `gradle/libs.versions.toml`) | javac **21** with `options.release = 8`, `-Xlint:all,-serial,-options -Werror`, Error Prone 2.52.0 on every `JavaCompile`; tests on a **Java 8** launcher (`-PtestJavaVersion=N` overrides); spotless with google-java-format 1.28.0; jacoco + `jacocoLcov`; the per-test-coverage listener (`testRuntimeOnly`); pitest on Java 17; `apiCompatibility` (japicmp, report only) |
| `sel/` | plain `java-library`, Java 8 toolchain, `-Xlint:all,-serial -Werror`, JUnit 5.14.5 (`sel/gradle.properties`) | javac **8** compiles main and tests, tests on Java 8. No spotless, no Error Prone |
| `dbesdk/` | the same as `sel/` | the same as `sel/` |

Coordinates on main: `sel` = `software.amazon.cryptography:structured-encryption-library:0.1.0-SNAPSHOT`
(`rootProject.name = "structured-encryption-library"`); `dbesdk` =
`software.amazon.cryptography:aws-database-encryption-sdk-dynamodb:5.0.0-SNAPSHOT`; `mpl` =
`software.amazon.cryptography:aws-cryptographic-material-providers:2.0.0-SNAPSHOT` (unchanged). Root
`settings.gradle.kts` includes `mpl`, `sel`, `dbesdk`; root `build.gradle.kts` adds `build`/`check`/`clean` over them.
Main deletes `mpl/gradle.properties` (versions move to `gradle/libs.versions.toml`: aws-sdk 2.31.48, junit 5.11.3, ...).

Workflows on main:
- `ci.yml` (pull requests, pushes to main, `workflow_dispatch`; **not** pushes to this branch): mpl only. `./gradlew -p mpl
  build`, `spotlessCheck`, `compileJava compileTestJava` (Error Prone), patch and branch coverage (PRs), per-test coverage
  (test count must equal recorded rows), pitest, duvet (`mpl/scripts/duvet.sh`), duvet test reach, the MPL test server job
  once `mpl/test-server/` exists, `apiCompatibility`, dependency review, tests on Java 11/17/21.
- `dbesdk-native-java.yml` and `sel-native-java.yml` (push and PR, path filters `dbesdk/**` / `sel/**`, gradle files):
  `./gradlew -p dbesdk build` / `-p sel build` with JDKs 8 and 17 installed; a duvet job (`scripts/duvet.sh`, which
  checks out commons `specs/dbesdk` and fails on an annotation whose section or quote is missing). The branch's
  `dbesdk/` and `structured-encryption/` sources have no `//=` annotations (`git grep -c "^\s*//= "`: none), so duvet
  passes on them with 0 citations.
- `license-headers.yml` (every push): `.github/not-grep.toml` requires the two-line header on `**/*.java`.
- Main renamed the branch's old `mpl-native-java.yml` to `dbesdk-native-java.yml` (R059) and its MPL steps moved into
  `ci.yml`.

## Is the constraint really Java 8?
Yes, for all three libraries, for main and tests:
- `sel` and `dbesdk` compile with the Java 8 toolchain's javac, so the language level and API are Java 8's.
- `mpl` compiles with javac 21 and `--release 8`: also Java 8 language and API (javac rejects records, `var`, and so on
  at release 8), and the tests run on Java 8.
- The test servers (`test-server/dbesdk`, `mpl-test-server`) have no toolchain on either side; smithy-java needs a
  newer JDK, and nothing on main builds them. **They stay on JDK 21 and are not ported**; they consume the libraries'
  Java 8 jars.
- Error Prone and spotless apply only to `mpl` on main. `sel` and `dbesdk` don't run them; this plan doesn't add them
  (it would be a change to main's scaffolds that the merged tree doesn't need). Listed as a decision.

JDKs on this host (`ls /usr/lib/jvm`): `java-1.8.0-openjdk` (1.8.0_514), `java-11-amazon-corretto`, `java-17-*`,
`java-21-amazon-corretto`. Gradle 8.14.1 runs on 17 or 21.

## What on the branch violates it
`git grep` counts of files, at cf527bbb:

| Module | records | sealed | arrow `case` | `instanceof` pattern | `var` | `List/Set/Map.of`/`copyOf` | Java 9+ String/Optional/Stream calls |
|---|---|---|---|---|---|---|---|
| `mpl/` (154 main + 121 test files) | 0 | 0 | 0 | 0 | 0 | 0 | 0 (the grep's 2 hits are Java 8 `Collectors.toList` and `Files.readAllBytes`) |
| `structured-encryption/` (46 + 16) | 17 | 0 | 2 | 2 | 0 | 12 | 2 |
| `dbesdk/src` (114 + 52) | 26 | 11 | 12 | 37 | 0 | 77 | 28 |
| `dbesdk/examples` (main's, 38) | 0 | 0 | 1 | 0 | 0 | 23 | 4 |
| `test-server/dbesdk` | (stays on 21) | | | | | | |

The MPL is already Java 8 source (its own build pinned a Java 8 toolchain) but has never run under Error Prone,
`-Xlint:all -Werror` on javac 21, or google-java-format. Its test source set also compiles the generated old-API model
(`oldApiModel` task, smithy-dafny output), which must be kept out of Error Prone and spotless.

The examples (`dbesdk/examples`, main's, with 10 error-handling examples that don't compile per run 2026-12-15-1) must be
Java 8 too, because they are compiled against the Java 8 library; their `List.of` calls are main's code to fix here
(D-130).

## Java 8 rewrite rules (one per construct)
1. **record** -> `final class` with `private final` fields, the canonical constructor (a compact constructor's checks
   move into it, in the same order), accessors named like the components (`name()`), and `equals`, `hashCode` and
   `toString` with the record's semantics: `equals` compares every component (`Objects.equals`, `Arrays.equals` is
   **not** used: a record compares arrays by reference, so the port keeps `Objects.equals`), `hashCode` is
   `Objects.hash(...)` (records don't specify the value), `toString` is the record format `Name[a=1, b=2]` so any message
   or test that prints one is unchanged. A record that only carries values internally and is never compared or printed
   gets only what callers use (no unused `equals`; rule 7: no dead code).
2. **sealed interface / class** -> an abstract class with a package-private constructor when every permitted subtype
   is a class in the same package (as main's MPL `Resource` already is). Where a permitted subtype is an enum or a
   record that must stay in another package, a plain interface, with the Javadoc stating the closed set. Exhaustive
   `switch` over it becomes an `if`/`instanceof` chain ending in an `IllegalStateException` (or the existing
   `InternalException` where the module has one) for the impossible case.
3. **`instanceof` pattern** -> `instanceof` test and a cast to a local.
4. **arrow `case` / switch expression** -> a classic `switch` with `return` in each case (extract a method when the
   expression was an assignment) or `break`; a switch expression's implicit exhaustiveness becomes an explicit
   `default` that throws, as above.
5. **`var`** -> the declared type.
6. **`List.of(...)`/`Set.of`/`Map.of` constants** -> `Collections.unmodifiableList(Arrays.asList(...))`,
   `Collections.singletonList`, `Collections.emptyList()`, or an unmodifiable `LinkedHashMap` built in a static
   initializer. **`List.copyOf(x)`/`Map.copyOf`** -> `Collections.unmodifiableList(new ArrayList<>(x))` (or the map
   equivalent). `List.of`/`copyOf` throw `NullPointerException` on a null element; where a public builder relied on that
   (a caller's null element must still fail), the port keeps an explicit `Objects.requireNonNull` per element. Where the
   input is already checked or library-built, no extra check.
7. **Java 9+ APIs** -> the Java 8 equivalent: `Optional.isEmpty()` -> `!isPresent()`; `orElseThrow()` -> `get()`;
   `String.isBlank()` -> the AWS SDK's `StringUtils.isBlank` where the module depends on the SDK (D-108 already defines
   blank that way), else a loop over `Character.isWhitespace`; `strip()` likewise; `repeat(n)` -> a `StringBuilder`
   loop; `Stream.toList()` -> `collect(Collectors.toList())` wrapped unmodifiable where the result escapes;
   `InputStream.readAllBytes` -> a buffer loop; `Arrays.equals/compare/mismatch` with ranges -> a loop; others as javac 8
   reports them (the compile is the complete list, so the port is compile-driven).
8. **Text blocks** -> concatenated literals (none found).

No construct found so far lacks a Java 8 equivalent. The losses are compile-time only: sealed types lose the compiler's
closed-set check (the package-private constructor keeps it closed for abstract classes; a plain interface does not),
and pattern switches lose exhaustiveness checking (the throwing `default` covers it at run time).

## Layout and package differences

| | Branch (cf527bbb) | Main (f99a3f9f) | After this run |
|---|---|---|---|
| StructuredEncryption dir | `structured-encryption/` | `sel/` | `sel/` |
| its package | `software.amazon.cryptography.dbencryptionsdk.structuredencryption[.*]` | `software.amazon.cryptography.structuredencryption` (build comment) | main's |
| its coordinates | `software.amazon.cryptography.dbesdk:structured-encryption-native-java:0.1.0-SNAPSHOT` | `software.amazon.cryptography:structured-encryption-library:0.1.0-SNAPSHOT` | main's |
| DB-ESDK coordinates | `software.amazon.cryptography.dbesdk:dbesdk-native-java:0.1.0-SNAPSHOT` | `software.amazon.cryptography:aws-database-encryption-sdk-dynamodb:5.0.0-SNAPSHOT` | main's |
| DB-ESDK packages | `software.amazon.cryptography.dbencryptionsdk.*` | the same (build comment) | unchanged |
| MPL versions | `mpl/gradle.properties` | `gradle/libs.versions.toml` | main's catalog, plus the branch's extra entries (jackson, bouncycastle, reference MPL, old-API model pins) |
| junit for sel/dbesdk | 5.11.3 | 5.14.5 | main's |
| Test server | `implementation("software.amazon.cryptography.dbesdk:dbesdk-native-java:0.1.0-SNAPSHOT")` | not on main | main's DB-ESDK coordinates |
| Workflows | `mpl-native-java.yml`, `dbesdk-native-test-server.yml`, `dbesdk-native-conformance.yml` | `ci.yml`, `dbesdk-native-java.yml`, `sel-native-java.yml`, `license-headers.yml` | main's four plus the branch's test-server and conformance workflows, with `structured-encryption/**` paths -> `sel/**`; the branch's `mpl-native-java.yml` goes (main renamed it and moved its MPL steps to `ci.yml`) |
| MPL test server | `mpl-test-server/` | `ci.yml` looks for `mpl/test-server/` | left where it is (moving it turns on `ci.yml`'s MPL test-server job; decision for the operator) |

Coordinate clash to watch: main's DB-ESDK coordinates equal the published Dafny DB-ESDK's. The Structured Encryption
`CrossDecryptParityTest` oracle (`dafnyOracle`, 3.8.1) already opts out of composite substitution
(`useGlobalDependencySubstitutionRules = false`), so it keeps resolving the published jar.

## Steps (components)
1. **Merge** `origin/main` (f99a3f9f). Conflicts: take main's side for build files, settings, workflows, `build-logic`,
   the catalog, and MPL exception classes where main's change is formatting only (checked by formatting the branch's
   version with google-java-format and diffing with main's); keep the branch's semantic changes in those files.
   Commit with the conflict list and rules in the body.
2. **Layout**: `git mv structured-encryption/src sel/src`, package rename to `software.amazon.cryptography.structuredencryption`
   (a `sed` over `package`/`import` lines and fully qualified names, then compile), main's `sel/build.gradle.kts` plus the
   branch's dependencies (MPL `api`, ArchUnit, the Dafny oracle configuration), `includeBuild("../mpl")` in
   `sel/settings.gradle.kts`, `dbesdk` depending on `software.amazon.cryptography:structured-encryption-library` with
   `includeBuild("../sel")` and `("../mpl")`, the branch's dbesdk build content (examples source set, checkAwsSdkVersion,
   jqwik, ArchUnit, Lombok, bouncycastle) moved into main's dbesdk build file, the test server's coordinates and
   includeBuilds, the workflows' paths, `ArchitectureTest`/`MplConfinementTest` package strings, docs and READMEs.
3. **Java 8 port**, module by module, compile-driven with the rules above: `sel` (main, then tests), `dbesdk` (main,
   tests, examples). Then `mpl` under `build-logic`: `spotlessApply` (with the generated old-API sources and `build/`
   kept out of the spotless target), Error Prone and `-Xlint` fixes until `compileJava compileTestJava
   compileExamplesJava compileIntegrationTestJava` are clean, tests on Java 8, the license-header check over every Java
   file, `apiCompatibility` (report only; no baseline exists, so it is skipped), and a pitest smoke run on a few classes
   (the full module pitest is main-push-only and long). After each module: its tests green, `javac` clean.
4. **Examples** and main's own problems (run 2026-12-15-1 list), then drop the D-012 and D-096 exclusions if those
   examples compile.
5. **Decisions**: D-131/D-132 (N2/N3), D-134 (N5), D-136 (N7 rename), D-141 (P5), D-146 (item 32 message), each its
   own small component.
6. **Whole-tree verification**: what main's CI runs, locally; the test server and conformance workflows for the new
   layout; push; watch every triggered workflow until green; re-read the temporary exception's conditions for the new
   layout.

## Risks
- Error Prone over about 50,000 lines of MPL main and test code with `-Werror` may report many findings; each fix is
  mechanical but must not change behavior. If a check's fixes would change behavior (for example `ReferenceEquality`
  on a deliberate identity check), suppressing it is not allowed (rule 7) unless the finding is a false positive and the
  suppression names why; such cases are listed for the operator.
- jqwik 1.9.2 and ArchUnit 1.3.0 must run on Java 8; if one doesn't, it's a dependency decision for the operator.
- `-Xlint:all -Werror` on javac 8 for `sel`/`dbesdk` tests (rawtypes, unchecked, deprecation, cast, fallthrough).
