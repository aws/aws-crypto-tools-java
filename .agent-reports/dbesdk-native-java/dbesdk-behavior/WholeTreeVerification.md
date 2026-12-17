# WholeTreeVerification (D-130, run 2026-12-16-3 component 6)

No library behavior changes. Main's CI (`.github/workflows/ci.yml` at origin/main f99a3f9f) runs on the branch's merged
mpl, which (unlike main's empty mpl) carries the differential tests against the published Dafny-based MPL (`ReferenceMpl`,
loaded in its own class loader). Three of main's jobs failed on them; this component fixes the test setup only.

## 1. What changes
- `ReferenceMpl.outcome` drops the class-loader clause that Java 9+ appends to a `ClassCastException` message ("(A and B are
  in unnamed module of loader ...)"): the reference's loader is a `URLClassLoader`, the native one `'app'`, so the messages
  differed on Java 11, 17 and 21 and under PIT. Java 8 has no such clause.
- `mpl/build.gradle.kts`: tests on Java 14+ (`-PtestJavaVersion`) run with `-XX:-ShowCodeDetailsInExceptionMessages`,
  because helpful `NullPointerException` messages name local variables, which differ between the two MPLs; Java 8 gives
  no message. PIT (`pitest`, Java 17) gets the reference classpath (`-Dmpl.reference.classpath`) and the same flag through
  the extension's `jvmArgs`; before, 209 tests failed in PIT's coverage run because only `tasks.test` passed the property.

## 2. Non-goals
- No assertion is weakened: the outcomes still compare kind, message (minus the JDK clause) and wrapped exception type.
- sel and dbesdk get no spotless or Error Prone (decision Q1 is open).
