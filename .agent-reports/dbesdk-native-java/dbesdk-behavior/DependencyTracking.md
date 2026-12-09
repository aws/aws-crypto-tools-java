# DependencyTracking (D-045 Q3, D-033)

Operator (doc Q3, recorded in D-045): "We need to keep track of all the dependency exceptions and will
need to pin the dependency versions to not accidentally throw a dependency exception we didn't
rewrap." Dafny DB-ESDK 2c5c6d2e and MPL dab800a2a: no counterpart (Dafny's errors are one datatype
per module, closed at compile time), so nothing to port and no failing input changes (D-040).

## 1. Every dependency exception has a conversion
- Every concrete class in StructuredEncryption's `structuredencryption.exceptions` package converts,
  through `MplFailures.fromStructuredEncryption`, to one named DB-ESDK class, with the original as
  the cause. The test holds the expected class per StructuredEncryption class; a class added later
  is not in the table and fails the test.
- Every MPL `ErrorKind` has one expected DB-ESDK class; every concrete class in the MPL's
  `materialproviders.exceptions` package converts, through `MplFailures.fromMpl`, to the class of its
  kind, with the original as the cause. A kind added later fails the test, because the
  conversions' `default` branch would turn it into `InternalException` without anyone choosing.
- Only `InternalException` (of either library) maps to the DB-ESDK `InternalException`.

## 2. Pinned versions
- StructuredEncryption and the native MPL are projects in this repository, built from the same
  commit as the DB-ESDK (`dbesdk/settings.gradle.kts` includes them), so their exception classes
  cannot drift from the conversions.
- The AWS SDK for Java v2: `dbesdk` and `test-server/dbesdk` said `awsSdkVersion=2.31.0`, `mpl` said
  2.31.48; Gradle resolved `sdk-core` 2.31.48 in all four builds (dbesdk, structured-encryption, mpl,
  test server; `dependencyInsight`, 2026-12-09), because the MPL's `api(platform(bom))` wins. All
  three properties now say 2.31.48. A `checkAwsSdkVersion` task in `dbesdk/build.gradle.kts`, which
  `dbesdk`'s `test` depends on, fails when any of the three properties is not an exact
  `major.minor.patch`, when they differ, or when any `software.amazon.awssdk` module resolved on
  dbesdk's runtime or test runtime classpath has another version. It lives in one build only: the
  test server resolves the same BOM version, which the property check keeps equal (its own
  classpath, which adds `kms`, is not checked). The pin covers this repository's builds, not a
  customer's: the published library imports the BOM as a platform, which a consumer's graph can
  upgrade (a decision for the operator).
- Gradle dependency locking: not added; a decision for the operator.

## 3. Boundary
The public operations' drivable failures are already pinned to DB-ESDK classes
(`FailureKindsTest` asserts the package for each item encryptor failure; `BeaconKeyReadFailuresTest`
for each MPL kind on a beacon key read). The module-specific exception types that still escape
(`DynamoDbItemEncryptorException`, `DynamoDbEncryptionTransformsException`, `DynamoToStructException`,
`BeaconException`) are OneErrorFormat's.

## 4. Source pointers
`dbesdk/.../internal/mpl/MplFailures.java`, `dbesdk/build.gradle.kts`, `test-server/dbesdk/build.gradle.kts`,
the three `gradle.properties`.
