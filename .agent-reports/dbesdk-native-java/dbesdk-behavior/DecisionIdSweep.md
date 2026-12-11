# DecisionIdSweep (D-050)

No behavior change. Shipped code, tests, build files and Javadoc on this branch must not name a D-, O- or HF-
decision ID, because a reader on main cannot look one up (D-050, approved 2026-12-09). Each comment that named one
now states the reason itself or drops the citation where the sentence already says it.

Scope (`git grep -nE '\b(D|O|HF)-[0-9]{3}\b' -- . ':!.agent-reports'` at 488ab1ff): 17 lines in 12 files: root,
dbesdk, structured-encryption and test-server `settings.gradle.kts`/`build.gradle.kts`, `MplFailures.java`,
`MplConfinementTest`, `FullCauseChainTest`, `ArchitectureTest`, `NativeItemEncryptorClientSeamTest`. After the
sweep the same grep prints nothing.

Dafny reference: none (comments only). DB-ESDK origin/main 2c5c6d2e unchanged.
