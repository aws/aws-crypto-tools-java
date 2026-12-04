# O-025: Beacon key reads convert every MPL failure into its DB-ESDK kind
- Status: approved
- Proposed: run 2026-11-30-3 ("Decisions waiting on the operator", item 11)
- Decided: 2026-12-01, by the operator, in the resumed assignment for run 2026-12-01-1
- Recorded: 2026-12-01, run 2026-12-01-1

## Decision
Operator's words: "Convert them."

From the assignment: beacon key reads (`internal.mpl.MplBeaconKeyRetriever`) convert every MPL
failure into its DB-ESDK kind, with no StructuredEncryption level (the operator's
`errorhandling/FailureHandler.java` says "A beacon key read has no StructuredEncryption level").
Build it in beacon configuration component A, under O-020's rules, with a test that no MPL class
escapes a beacon key read.
