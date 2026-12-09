# D-053-beacon-write-failures-not-silent: A beacon source Dafny rejects fails the write with a clear error; the native code never skips silently
- Status: approved
- Decided: by the operator, 2026-12-04, answering run 2026-12-02-1's decision 3: "Sure. Do not fail silently."
- Recorded: 2026-12-09, by the Kiro default agent (the answer was given 2026-12-04)

## Decision
The `TermToString` parity fix stays: a virtual-field or compound-part source that is a binary, set,
list or map now fails the put (before, the beacon was skipped). Rule for all code: where the native
code would skip, ignore or swallow something Dafny rejects, fail with an exception that says what to
change.

## Follow-up
List every place that skips or ignores input silently, with Dafny's behavior for each (a report, not a
fix). Add the rule to `learned-preferences.md`.
