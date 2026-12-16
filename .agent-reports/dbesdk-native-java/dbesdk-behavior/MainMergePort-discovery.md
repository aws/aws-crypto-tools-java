# MainMergePort: discovery checklist

A mechanical port (D-130, D-158); no Dafny module is ported here, so the dafny-behavior-discovery steps that read a
module's `.dfy` source don't apply. What was checked instead:

- [x] Plan and its rewrite rules: `planning/main-port-plan.md`
- [x] Every construct found by the Java 8 compile (javac 8 for sel and dbesdk, javac 21 `--release 8` for mpl)
- [x] Behavior that the port could change, listed as invariants in `MainMergePort.md`
- [x] Dafny's Java runtime read where the port touched runtime-provided behavior: MPL `StandardLibrary/runtimes/java/src/main/java/Time/__default.java` `GetCurrentTimeStamp` (key store timestamps, 901c3b36)
- [x] Design decisions surfaced: run 2026-12-16-1 Q1-Q4, run 2026-12-16-2's list
