# QueryAndConfigChecks (D-083, D-084, D-061, D-060)

Dafny DB-ESDK origin/main 2c5c6d2e (fetched 2026-12-10, run 2026-12-10-4).

## 1. Write check order (D-083)
Dafny checks the item's reserved names before the condition expression, for a `PutItem`
(`DynamoDbEncryptionTransforms/src/PutItemTransform.dfy` 56-57: `IsWriteable`, then `TestConditionExpression`)
and for a transact `Put` (`TransactWriteItemsTransform.dfy` 83, 87). `IsWriteable` (`DynamoDbMiddlewareSupport.dfy`
49-52, `DDBSupport.dfy` 76) rejects an attribute name starting with `aws_dbe_`. Native ran the condition check first
in both. When both fail, the reserved-name error now wins, as in Dafny. D-083 named the transact `Put`; `PutItem`
has the same Dafny order (line 56-57), so it changes too (rule: Dafny is the source of truth). Legacy parameters
(`Expected`, `ConditionalOperator`) are still checked first in `PutItem` (`PutItemTransform.dfy` 51-52).
`BatchWriteItem` has no condition expression (`BatchWriteItemTransform.dfy` 55), so nothing changes there.

## 2. Query/Scan on a table with no beacons (D-084)
`DDBSupport.dfy` `QueryInputForBeacons` 334-349 and `ScanInputForBeacons` 410-428: when the table has no search
configuration, after the expression-length checks, `Filter.TestBeaconize(actions, keyExpr, filterExpr, names)`
(`FilterExpr.dfy` 2026-2043) parses the key condition (Query only) and the filter expression; for each
attribute token in order, the name is the `ExpressionAttributeNames` value when the token text is a key there,
else the token text itself (`GetAttrName`, 1985-1992); the first name whose action is `ENCRYPT_AND_SIGN` fails with
"Query is using encrypted field : <name>." (`TestParsedExpr` 2012-2023). The key expression is checked before the
filter. A bare path such as `secret.a` is one token whose text is not an action name, so it passes; `#n.a` lexes
as `#n` then `.a` (`FindIndexToken`: `#` takes only letters, digits and `_`; native `ExpressionTokenizer` 210-247),
so `#n` is looked up in the names map. A `#name` missing from the names map is the token text and passes. Native kind: `UnsupportedRequestException`, the kind the
beacon path uses for a request that reads an encrypted field the wrong way (D-086/D-089's family).
A table not in the configuration is untouched (native returns the request first, as before).

## 3. Share chains (D-061)
`ConfigToInfo.dfy` `IsValidShare` 585-612 rejects a beacon shared to a beacon that is itself shared ("Beacon A is
shared to B which is in turn shared to C. Share chains are not allowed.") or to itself ("Beacon A is shared to
itself."), after every beacon is converted. Native keeps that check (`BeaconConfigConverter` 515-520) and adds one
in `BeaconConfig.Builder.build()`, before the object check of a shared style: when exactly one standard beacon is
listed under the shared name and its style is itself shared, `InvalidConfigurationException`:
- other beacon: "Beacon <a> is shared with <b>, but <b> is itself shared with <c>. A beacon can only share with a
  beacon that is not shared."
- itself: "Beacon <a> is shared with itself. A beacon can only share with another beacon that is not shared."
It runs before the object check because that check's advice ("Pass the object listed") leads into a chain.
No other name rule changes: a name listed twice or not at all is still left to conversion.

## 4. D-060
Already holds: `StandardBeacon.equals`/`hashCode`/`toString` (`StandardBeacon.java` 86-119) use name, bitLength,
location and style only.

## 5. Non-goals
The spec text on share chains (beacons.md 339-357 has none) is the operator's to raise (D-061).
