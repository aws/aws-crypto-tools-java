# Work queue for the dbesdk-native-java agent (handoff, 2026-12-09; updated by runs 2026-12-09-2, 2026-12-10-1, 2026-12-10-2, 2026-12-10-3, 2026-12-10-4, 2026-12-11-1, 2026-12-11-2, 2026-12-11-3, 2026-12-12-1, 2026-12-14-1, 2026-12-14-2, 2026-12-15-1, 2026-12-16-1 and 2026-12-16-2)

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
  compiles; none is excluded since d3bcd28a). Last push 1d8c294b (2026-12-16): dbesdk-native-java, sel-native-java,
  the test-server and conformance workflows green; license-headers failed in a Docker Hub pull. Then watch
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
`blocked.md` has no open entry. **The main merge and Java 8 port (D-130, D-158) is done and pushed** (cf527bbb..1d8c294b,
component `MainMergePort` done at c66a1030). Report: `runs/2026-12-16-2.md`; plan: `planning/main-port-plan.md`.
Layout now: `sel/`, `dbesdk/`, `mpl/` on main's build files; sel and dbesdk main and tests on javac 8 with
`-Xlint:all,-serial -Werror`; mpl on javac 21 `--release 8` with Error Prone and spotless; `dbesdk/examples` on a JDK 17
toolchain (D-158) and every example compiles (no exclusions); test servers on JDK 21.
Java 8 helpers: `dynamodb.internal.ImmutableCopies` (the `copyOf` stand-in, null-hostile on reads too), test-side
`TestMaps` and `TestStrings` in `dbesdk/src/test/.../dynamodb/`. Local checks: `./gradlew -p dbesdk build` (includes the
examples), `./gradlew -p sel build`, `./gradlew -p mpl test` (27 min; only when `mpl/` changed), the test server as below.
Before the done-check, make sure no stale `structured-encryption/` folder exists in the worktree (HF-21).

## Build next, in this order (one component per session when each is large; stop between components)
1. If license-headers on 1d8c294b is still red from the Docker Hub failure, the operator re-runs it (run report,
   "Actions"); confirm it is green before the next push.
2. Run 2026-12-16-1's component 5, each its own small component and commit(s): D-131/D-132 (StructuredEncryption
   `Optional` accessors and error code from the chain), D-134, D-136 (rename `DynamoToStruct` to
   `DynamoDbStructuredConverter`), D-141 (test server `QueryOutputTransform`), D-146's message. R1 (explicit table-name
   check in the transforms) fits here if the operator agrees.
3. Component 6: whole-tree verification against main's CI: `ci.yml`'s mpl jobs (build, spotlessCheck, Error Prone
   compile, per-test coverage, pitest smoke, `mpl/scripts/duvet.sh`, `apiCompatibility`, Java 11/17/21 test runs), the
   dbesdk and sel duvet jobs (`dbesdk/scripts/duvet.sh`, needs commons `specs/dbesdk` and `cargo install duvet`), and say
   which ran locally. Then push and watch every workflow.
4. Decision Q1 (below) decides whether sel and dbesdk also get spotless and Error Prone; R5 folds the de-recorded classes'
   unused `equals`/`hashCode`/`toString` and long lines into it.
5. Small, when next touching the files: `BeaconKeyIds` test gaps (no-values request, no-tenant output request, non-UTF-8
   branch key ID); D-157-style strict UTF-8 for key IDs (M5, a later component); review 16's kept non-blocking items
   (set-order test for `ImmutableCopies`, record `@param` tags, `Path.ofAttribute`'s copy).

## Decisions still with the operator (list, don't build on them)
- Run 2026-12-16-2's report has the current list (R1-R5, and Q1-Q4 from run 2026-12-16-1: spotless and Error Prone for sel and dbesdk, the two Error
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
