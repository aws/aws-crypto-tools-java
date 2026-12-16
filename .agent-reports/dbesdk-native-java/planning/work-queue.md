# Work queue for the dbesdk-native-java agent (handoff, 2026-12-09; updated by runs 2026-12-09-2, 2026-12-10-1, 2026-12-10-2, 2026-12-10-3, 2026-12-10-4, 2026-12-11-1, 2026-12-11-2, 2026-12-11-3, 2026-12-12-1, 2026-12-14-1, 2026-12-14-2, 2026-12-15-1 and 2026-12-16-1)

Written so a new agent instance can pick up the code work without the conversation that produced it.
The operator decides; this file says what is decided, what is open, and what to build next, in order.
Update it at the end of every run (done items out, new decisions in).

## Where things are
- Worktree: `/local/home/huaye/github/ct-java-se-exceptions`, branch `dbesdk-native-java-unverified`.
  Only one agent may write there at a time: check `pgrep -af "kiro-cli chat"` first, and check
  `git status --short` is empty before starting. Other sessions (the operator's PR agent, `hanabanaka`)
  also commit decision records here between runs.
- The branch was rebuilt on 2026-12-04 (one squashed commit on the remote tip 6c99d01, with
  origin/main merged); older history is in the local branch `backup/dbesdk-native-java-unverified-20261204`
  (never pushed; the hashes in `reviews/` and `runs/` refer to it).
- Examples: `dbesdk/examples/**` is origin/main's, plus PR #16's `ManipulationUtils.java` (D-026).
  Never merge an examples branch. PR #16 (`dbesdk-native-java-error-handling-examples`) defines the
  error-handling API; compile its `errorhandling/` folder in a scratch copy outside the repository after
  each component and report which files compile.
- Layout since D-130: `sel/` (package `software.amazon.cryptography.structuredencryption`), `dbesdk/`, `mpl/` on main's
  build files; Java 8 toolchains (mpl: javac 21 `--release 8` with Error Prone). `structured-encryption/` is gone.
- Push only with `skills/dbesdk-native-java-branching/scripts/push-branch.sh <worktree>` (never main,
  never force), after the temporary exception's five conditions (condition 1: every example on the branch
  compiles except `BasicSearchableEncryptionExample.java` (beacon component B) and
  `GetEncryptedDataKeyDescriptionExample.java` (D-012)). Watch the run: it passed on 2026-12-11 at 488ab1ff (48689599421). Then watch
  `.github/workflows/dbesdk-native-conformance.yml` with `gh run list/watch/view` (read-only): it passed on
  2026-12-10 (run 48447630113, at b218a4c; see run 2026-12-10-1 for the later push). `gh api`,
  `gh pr merge/comment/review` stay denied.
- `./gradlew -p dbesdk test` runs `checkAwsSdkVersion` first: bump `awsSdkVersion` in `dbesdk`, `mpl` and
  `test-server/dbesdk` `gradle.properties` together (all 2.31.48).
- Scratch compile of PR #16: the run 2026-12-10-1 report ("Scratch compile") has the init script and the
  per-file `javac` loop; the scratch folder was deleted. 15 of 24 compile (run 2026-12-10-4).
- Local checks (JDK 21 at `/usr/lib/jvm/java-21-amazon-corretto`): `./gradlew -p dbesdk test`,
  `./gradlew -p sel test`, `./gradlew -p mpl test` (about 27 minutes; run it only when
  `mpl/` changed), and in `test-server/dbesdk`:
  `./gradlew test -PmodelDir=<commons worktree>/dbesdk/test-server/model` with commons at
  `/local/home/huaye/github/aws-crypto-tools-commons-native-unverified`.
- Decisions: `decisions/` (index in its `README.md`; `approved` means build on it, `open` means list it,
  don't build). Process rules: `learned-preferences.md`. Run reports: `runs/`.
- Constraints that still hold: only `aws-crypto-tools-java` is written to (DB-ESDK and commons are read
  only); no Dafny-compiled code in the native APIs or the test runner; native MPL only; delete files by
  exact path, never with a wildcard; ask for hard-to-reverse actions.

## Read first
`blocked.md` has no open entry. **Run 2026-12-16-1 (D-130) is in the middle of merging origin/main and porting the branch
to main's layout, Java 8 and format; nothing of it is pushed.** Its plan is `planning/main-port-plan.md`; its report is
`runs/2026-12-16-1.md`. The operator's answers to N1-N7, P1-P6, items 29-37 and M1-M6 are recorded as D-130..D-157.

## Build next, in this order (one component per session when each is large; stop between components)
Run 2026-12-16-1's assignment (in `progress.json` `run.assignment` until run-end, and at the top of its report) is the
plan; its components 0-2 are done and 3 is half done. Component `MainMergePort` in `progress.json` (base d46b3305).
Commits so far, local only: c0785fd7 (decisions), f68b1066 (merge of origin/main f99a3f9f), 5df9b7a1 (sel/ move and
package rename), 37126a21 (build files), 3d516e95, 40ce2681, dd2111d3, 4dc7f4b0 (mpl: Error Prone scope, spotless,
duvet annotation style, Error Prone fixes), f38a045a (sel Java 8, 95 tests green), 85b78666 (dbesdk records, part 1).
1. **Component 3, dbesdk part (next):** port `dbesdk/src/main`, `src/test` and `dbesdk/examples` to Java 8 by the plan's
   rules: 11 sealed interfaces, 28 switches (2 with type patterns: `KeyStoreBeaconKeyProvider`, `VirtualTransforms`),
   about 70 `instanceof` patterns (list: `git grep -nE "instanceof [A-Z][A-Za-z0-9_.<>?]* [a-z][A-Za-z0-9]*\b"`),
   `List/Set/Map.of`/`copyOf` (main code: keep a null element failing where a public builder relied on it; tests:
   `/tmp` script `java8coll.py` is gone, the rule is in the plan), Java 9+ calls (28 files). Compile-driven:
   `./gradlew -p dbesdk compileJava compileTestJava compileExamplesJava`, with `-Xmaxerrs` raised by an init script.
   Check records nested in interfaces: the converter gave their constructors package access (a record's is public).
   Then `./gradlew -p dbesdk test` on Java 8 (jqwik 1.9.2 and ArchUnit 1.3.0 are expected to run on 8; unverified).
   Then the test server: it stays on JDK 21 (smithy-java), consumes the Java 8 jars; `./gradlew test -PmodelDir=...`.
2. Push after component 3 is green (`push-branch.sh`; the remote must always compile). Watch `dbesdk-native-java.yml`,
   `sel-native-java.yml`, `license-headers.yml`, the test-server and conformance workflows.
3. Components 4-6 of the run assignment: the examples and main's own problems (the run 2026-12-15-1 list), dropping the
   D-012 and D-096 exclusions; D-131/D-132, D-134, D-136 (rename `DynamoToStruct` to `DynamoDbStructuredConverter`),
   D-141 (test server `QueryOutputTransform`), D-146's message; whole-tree verification and push.
4. Decision Q1 (below) decides whether sel and dbesdk also get spotless and Error Prone.
5. Small, when next touching the files: `BeaconKeyIds` test gaps (no-values request, no-tenant output request, non-UTF-8
   branch key ID); D-157-style strict UTF-8 for key IDs (M5, a later component).

## Decisions still with the operator (list, don't build on them)
- Run 2026-12-16-1's report has the current list (Q1-Q4: spotless and Error Prone for sel and dbesdk, the two Error
  Prone suppressions in mpl, the duvet comment style on main, the MPL test server's location).
- Still the operator's as edits: the footer spec (D-085), and whether to raise the missing share-chain spec text with the
  DB-ESDK owners (D-061).
- Declaring `beacon-partitions` with `searchable-encryption` (O-032): rows they gate are in run 2026-12-14-2 (12 and 81).

## Only the operator can do
- Commons: add `multi: MultiKeyStore` to the test-server model's `BeaconKeySource` (exact text in run 2026-12-14-1's
  "Actions"), so the native server can serve the multi-tenant key source.
- Commons: add the two D-084 tests in `planning/commons-no-beacon-encrypted-field-tests.md`.
- Commons: register the native server in `dbesdk/test-server/config/server-config.json` on `main` (so
  `make orchestrate` can gate pushes); apply the `ci_summary.py` fix (lines 31-32) so java-native appears in
  the run summary; re-describe the smithy-java bug `java-deep-nesting-request-validation-overflow` in
  `bug-list.json`; add commons conformance tests for `ResolveAttributes`.
- DB-ESDK spec: `footer.md` 96 -> 103; optionally Dafny's share-chain and duplicate-shared-part rules.
- origin/main's error-handling examples (PR #16, merged 2026-12-15): the edits D-051 and the key store names need.
- The MPL owners: the error-metadata proposal (Chorus G3fLvrPe62fc); a retry-kind hook in `AbstractBuilder` (D-115), a
  raw-message accessor (D-119) and a failed-check accessor on `CryptographicException` (D-112); told of D-117 (built,
  80f47b0) and D-108 (built, 6aa04083..e1f5a2ff); `toBuilder()` on MPL exceptions (N6).
- origin/main: `CustomKeyringErrorsExample.java` line 216 needs `CryptographicException` (run 2026-12-11-3).
- DB-ESDK owners (D-100): `ConfigToInfo.dfy` 336 message says "<= 255" while 255 is rejected; and D-105 with M6
  (`GetValues` and `KeyIdFromPart` match `#name` by token text, so a `#name` key condition misses partitions).
