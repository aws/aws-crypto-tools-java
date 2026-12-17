# O-044: Dafny main misparses multi-digit list indexes in beacon locations (`GetNumber`)
- Status: open
- Proposed: run 2026-12-17-4 (CoverGapReview-1-independent.md, second blocking finding), by the dbesdk-native-java agent

## Finding
`DynamoDbEncryption/dafny/DynamoDbEncryption/src/TermLoc.dfy` `GetNumber` at DB-ESDK origin/main b2ae6f06 (lines
206-221) reads `s[0 as uint32]` on every step while it advances `pos`, so each digit is the first digit: `a[12]`
and `a[10]` locate element 11, `a[1x]` locates element 11 without an error. DB-ESDK #1872 (eb7679afa, "reduce use of
BigInteger", first released in v3.9.0) introduced it; before, `GetNumber(s[1..], ...)` parsed correctly. No Dafny test
uses a multi-digit index. The native `TerminalLocation.parseIndex` parses the digits correctly (`a[12]` is element 12,
`a[1x]` fails), so for a beacon, compound-beacon part or virtual-field location with a two-digit index the native
library and Dafny 3.9+ write and query different beacon values.

## Options
- (a) Keep the correct parse, and ask the DB-ESDK owners to fix `GetNumber` (`s[pos]` instead of `s[0]`). Native and
  Dafny v3.8 agree; Dafny v3.9+ disagree until fixed.
- (b) Copy the regression, so native matches Dafny main exactly (rule 1), and drop it when Dafny is fixed.
- (c) Reject a list index of two or more digits in the native library until Dafny is fixed, so no item is written
  that the two disagree on.

## Recommendation
(a). Copying a parser bug into a new library (b) creates items that a fixed Dafny would read differently, and (c)
fails configurations that Dafny v3.8 accepted. Built today: (a)'s behavior; nothing depends on the answer.
