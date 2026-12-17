# WholeTreeVerification3

No behavior change: the whole tree checked against main's CI after run 2026-12-17-2's merge of origin/main f077e1ea and
its components (NumberHelpersInternal, StructureOutputEquality, ContextOverlapInternal, SmallLeftovers,
StrictUtf8KeyIds). The merge changed `mpl/build.gradle.kts` (main's `crypto-tools.api-surface` plugin) and
`mpl/settings.gradle.kts`, so mpl's build runs too. Results are in runs/2026-12-17-2.md.
