# O-006: DB-ESDK exceptions are constructed SDK v2 style
- Status: approved
- Proposed: run 2026-11-28-2 ("Decisions waiting on the operator", item 1)
- Decided: 2026-11-30, by the operator, in the assignment for run 2026-11-30-1
- Recorded: 2026-11-30, run 2026-11-30-1

## Decision
Operator's words: "DB-ESDK exceptions are constructed SDK v2 style, `XException.builder()`
returning a `Builder` interface each kind narrows (what is built now). Approved."

- Every DB-ESDK exception kind has a static `builder()` returning its own `Builder` interface,
  which extends the parent kind's `Builder` and narrows the return types (`message`, `cause`,
  any metadata setters, `build`), backed by a package-private `BuilderImpl`, as SDK v2's
  `DynamoDbException.builder()` / `ResourceNotFoundException.builder()` are.
- Resolves the blocking finding in `reviews/PublicTableEncryption-2-independent.md`.
