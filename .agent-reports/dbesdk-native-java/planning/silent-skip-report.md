# Silent-skip report (D-053 follow-up)

Written in run 2026-12-11-1 at d70f1f61. D-053 asks for a list of every place where the native code skips or ignores
input silently, with Dafny's behavior for each: a report, not a fix. Dafny: DB-ESDK origin/main 2c5c6d2e.

## How it was searched
- `grep -rn -i "skip\|ignored\|silently"` over `dbesdk/src/main/java` (comments and identifiers).
- Every `catch` block in `dbesdk/src/main/java` whose next three lines neither throw nor rethrow
  (`grep -rn -A3 "catch ("`), read one by one.
- The beacon configuration checks in `BeaconReferences.java`, which decide what `build()` leaves to conversion.
- Not searched: `structured-encryption/` and `mpl/` (outside D-053's beacon and write-path scope), and branches
  (`if ... return`) that drop input without a keyword. So this list is what these searches found, not a proof that
  nothing else exists.

## Found: places that skip input on purpose, each matching Dafny
| Native code | What is skipped | Dafny | Same outcome? |
|---|---|---|---|
| `internal/search/StandardBeaconHasher.java` `partOnly` | A part-only beacon is never written to the item | `GenerateBeacons2` skips part-only beacons | yes |
| `transforms/ConditionExpressionParser.java` | The operand of `attribute_exists`, `attribute_not_exists`, `size` when listing the attributes an expression reads | `DynamoDBFilterExpr.ExtractAttributes` `IsSpecial` | yes |
| `transforms/UpdateExpressionParser.java` `IGNORED` | `SET`/`REMOVE`/`ADD`/`DELETE`, `list_append`, `if_not_exists` as attribute names | `DynamoDbUpdateExpr.ExtractAttributes` | yes |
| `transforms/ExpressionEvaluator.java` ~188 | An open parenthesis or stray token in the RPN conversion | `ConvertToRpn` | not re-read this run (unverified) |
| `transforms/ExpressionTokenizer.java` `makeAttr` | A text that is not a document path becomes a one-key location | `MakeAttr` | yes; note it catches any `RuntimeException`, so an undesigned crash in `TermLoc.make` would also fall back silently |
| `BeaconReferences.java` | Object checks that `build()` leaves to conversion (names listed twice, unlisted names, compound beacons with an encrypted part not listed once) | conversion rejects each with its own message | the configuration still fails, at conversion |

## Fixed by D-053 and its follow-ups
- A virtual-field or compound-part source that is a binary, set, list or map now fails the put (before: the beacon was
  skipped). Run 2026-12-04's `TermToString` parity fix.
- `location(...)` after `virtualField(f)` dropped `f` silently; now rejected (D-055, this run).
- A beacon built over a field not listed in `virtualFields` was converted over the attribute of that name; now rejected
  (D-056, this run).

## Nothing found that swallows an exception
Every other `catch` found converts and rethrows (`MplFailures.fromMpl`, `fromStructuredEncryption`, `fromItemDecrypt`,
the selector context's base64 and UTF-8 checks, `ExpressionEvaluator.compareFloat`).

## Open question for the operator
- `ExpressionTokenizer.makeAttr` catches `RuntimeException`: narrow it to the parse failure `TermLoc.make` throws? It
  changes nothing for valid input; it would turn a hidden bug into a visible one. Listed in run 2026-12-11-1's decisions.
