# PluginSetDbesdk (D-162, D-170; Q1 batch 2)

No behavior change. `dbesdk` applies `crypto-tools.java-library` as `sel` does (PluginSetSel.md): javac 21
`--release 8` with Error Prone and `-Werror`, tests on Java 8, google-java-format, jacoco and lcov, the per-test coverage
listener, pitest, the API report (skipped: no released `5.x`). dbesdk's `junitVersion` (5.14.5) is gone; the catalog's
5.11.3 applies.

## 1. The examples
`dbesdk/examples` are main's customer-facing files and may use newer Java (D-158). Their compile task keeps the plugin's
javac 21 but sets `--release 17`, and turns Error Prone off; spotless targets only `src/main/java` and `src/test/java`.
So no example file changed. Whether the examples should get the format and lint checks is listed for the operator.

## 2. Error Prone, and what was kept past it
- Dropped (D-170): unused generated `equals`/`hashCode`/`toString` of de-recorded internal classes, and accessors only
  they read. Kept where compared: `TerminalLocation` (duplicate-location check, `BeaconConfigConverterTest`), the
  tokenizer's `Token` values (`ExpressionTokenizerTest`); the public `VirtualTransform` subclasses keep all three.
- Suppressed with the reason beside it: `ReferenceEquality` on the documented identity parts of
  `DynamoDbTableEncryptionConfig.equals`, `BeaconConfig.equals` and `BeaconKeySource.equals`;
  `FunctionalInterfaceMethodChanged` on `ItemBranchKeyIdSupplier` (the default method adapting to the MPL supplier is
  its purpose); `JavaDurationGetSecondsToToSeconds` on the beacon cache TTL (`toSeconds` is Java 9; `BeaconKeySource.build`
  accepts only whole seconds). Same approach as mpl's three (D-163).
- Fixed: Javadoc summaries on `build()` and two factories, `ExpressionContext`'s constructor `@param`s, unused
  parameters (`removeBeacons`'s table, `compoundBeacon`'s virtual fields, `getBetweenBeacon`'s operation), single-argument
  `Objects.hash` (now `Objects.hashCode`, `Integer.hashCode`, `Long.hashCode`), missing `@Override`, effectively-private
  `public` modifiers, and two test findings.
