# BeaconFollowups (D-055, D-056, D-057, D-058)

Dafny DB-ESDK origin/main 2c5c6d2e (fetched 2026-12-11): `DynamoDbEncryption/dafny/DynamoDbEncryption/src/ConfigToInfo.dfy`
`ConvertConfig` (360-380: virtual fields, standard beacons, global signed then encrypted parts, compound beacons),
`GetEncryptedParts` (831-865), `GetAllEncryptedParts` (1052-1066), `CreateCompoundBeacon` (`GetAllEncryptedParts` at 1172 before
`AddConstructors` at 1189), `AddStandardBeacons` duplicate check (678). Dafny has no virtual-field object on a beacon: it refers by name (`loc` defaults to the
name), so all four items are native builder or `build()` checks on configurations that Dafny would treat differently or
report with another message.

## 1. `StandardBeacon.Builder` (D-055)
- `virtualField(f)` sets the name to `f.name()` and keeps `f`; the location resolves to the set location, else `f.name()`,
  else the name. `name(...)` after `virtualField(f)` stays allowed and keeps the location at `f.name()`.
- `virtualField(...)` and `location(...)` both set, in either order: `build()` throws `InvalidConfigurationException`
  "Beacon <name> is given both a virtual field and a location. Use virtualField(...) or location(...), not both."
  (Before: `location` after `virtualField` dropped the field; `virtualField` after `location` replaced the location.)

## 2. `StandardBeacon.virtualField()` (D-058)
Public `Optional<VirtualField>`; empty for a beacon built without `virtualField(...)`. Equality still leaves it out (D-060).

## 3. `BeaconConfig.Builder.build()`: a field not listed (D-056)
A beacon built over `f`, listed or passed in a style or part, whose `f.name()` names no field in `virtualFields`:
`InvalidConfigurationException` "<Referrer> is built over virtual field <f>, but virtualFields lists no field named <f>.
List the field in virtualFields." Stricter than Dafny on purpose: Dafny reads the attribute named `f` (when it is an
encrypted attribute) or fails with "StandardBeacon v not defined on an encrypted field." A field listed twice is still left to
conversion ("Duplicate VirtualField name : v").

## 4. Constructor matching skipped for a compound beacon Dafny rejects earlier (D-057)
Every constructor part of a compound beacon is left unmatched when one of its own encrypted parts, or a shared encrypted
part a constructor names, has a beacon listed zero or two or more times, because conversion rejects the configuration
first (D-057's wording; Dafny also fails earlier for a shared part no constructor names, `ConvertConfig` 371, which is
listed for the operator rather than built)
(`GetEncryptedParts` "... refers to standard beacon N which is not configured.", or "Duplicate StandardBeacon name").
D-057's second half (skip the field check of a beacon passed under a name listed twice, for a style's or a listed part's
beacon) was already in `checkBeacon` (returns before the field check when the name is not listed once); with item 4 the
constructor path skips it too.

## 5. Non-goals
No change to conversion, hashing or query behavior; only `build()` messages and which configurations `build()` rejects.
