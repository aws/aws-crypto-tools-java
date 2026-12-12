# D097-D099-Followups

Dafny DB-ESDK origin/main 2c5c6d2e (fetched 2026-12-12, run 2026-12-12-1): `ConfigToInfo.dfy` `ConvertConfig` 362-376
(virtual fields, standard beacons, global signed parts, global encrypted parts at 371, then `AddCompoundBeacons`);
`FilterExpr.dfy` `MakeAttr` 794-801.

## 1. D-097: the constructor skip covers every shared encrypted part
Dafny converts every shared encrypted part (`GetEncryptedParts(config.encryptedParts, std, "Global Parts List")`, 371)
before any compound beacon, so a shared encrypted part whose beacon is listed twice or not at all fails conversion with
Dafny's message whether or not a constructor names it. `BeaconConfig.build()` therefore skips matching every
constructor part of every compound beacon when any shared encrypted part, or one of the compound beacon's own encrypted
parts, has a beacon not listed exactly once (`BeaconReferences.hasEncryptedPartWithoutOneListedBeacon`). Only the message
of a configuration that fails anyway changes (D-057, D-097); no configuration that `build()` accepted before is now
rejected, and none it rejected before is now accepted by conversion.

## 2. D-099: `ExpressionTokenizer.makeAttr` catches only `TermLoc.make`'s parse failure
`MakeAttr` uses the parsed path when `MakeTermLoc` succeeds and a single map key (`TermLocMap`) when it fails. Native
`TermLoc.make` reports every failure as `InvalidConfigurationException`: the empty string (not reachable from the
tokenizer, which never makes an empty attribute token), a `[` segment without `]`, a non-digit in a list index, and an
index past the maximum (`TermLoc.java` 53, 217, 230, 238). Its other operations can't throw on a non-empty string:
`substring` bounds come from `findStartOfNext`, which only returns indexes inside the string, and a segment always has
at least its leading `.` or `[`. So catching `InvalidConfigurationException` instead of `RuntimeException` gives every
input the same token as before; it only stops hiding a bug of another kind.

## 3. Non-goals
No other beacon check or tokenizer behavior changes.
