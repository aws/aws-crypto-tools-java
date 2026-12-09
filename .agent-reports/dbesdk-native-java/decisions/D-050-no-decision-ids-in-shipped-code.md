# D-050-no-decision-ids-in-shipped-code: Shipped code and Javadoc cite sources, not `.agent-reports/` decision IDs
- Status: approved
- Decided: by the operator, 2026-12-09, answering run 2026-12-09-1's decision 3 (option (b)): "Sounds good" (to the list of recommendations 1-4)
- Recorded: 2026-12-09, by the Kiro default agent after the operator's answers; no code built yet

## Decision
`MplFailures.KIND_PRIORITY`'s Javadoc cites only the Rust source (`mpl/src/error.rs:370-380`, which the
decision did not read in full), and no comment, Javadoc or message in `dbesdk/`, `mpl/`,
`structured-encryption/` or `test-server/` names a D-, O- or HF- ID: a reader on `main` cannot look
them up. Sweep for existing ones (`grep -rn "D-0[0-9][0-9]\|O-0[0-9][0-9]"`) and fix them in the next
code run, as a mechanical commit.
