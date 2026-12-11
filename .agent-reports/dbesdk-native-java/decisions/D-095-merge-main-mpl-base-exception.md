# D-095-merge-main-mpl-base-exception: Merge origin/main's MPL base exception; main supersedes D-077
- Status: approved
- Decided: by the operator, 2026-12-11, answering run 2026-12-11-1's decision list (decisions 1-10, summarized in the chat) with "Sure" to the list of recommendations. Answers decision 1, option (a).
- Recorded: 2026-12-11, by the dbesdk-native-java agent (run 2026-12-11-3)

## Decision
Operator's words, from the assignment: "Run 2026-12-11-1 decision 1: option (a). origin/main's MPL base exception (#34,
eb51b79e) supersedes D-077 ("Optional accessors only in the DB-ESDK"): merge origin/main into this branch, take
main's side for the MPL exception files (`mpl/build.gradle.kts`, `mpl/gradle.properties`, and `exceptions/`
`ErrorKind`, `MaterialProvidersException`, `Resource`, `Service`, `package-info`), and adapt the branch's MPL
exception subclasses and the DB-ESDK (`MplFailures`, StructuredEncryption's conversions, tests, docs) to it. Rule 12:
main wins. Its `getMessage()` appends service, resource, error code and request ID; the DB-ESDK copies the
dependency's message one layer (D-046), so decide and list how copied messages look afterwards (and re-run the
secret-leak test, D-036). This is its own component with the 27-minute MPL suite; do it first in this run."

Supersedes D-077 for the MPL: its accessors follow main's `Optional` form.
