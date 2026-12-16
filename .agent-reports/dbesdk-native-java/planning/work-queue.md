# Work queue for the dbesdk-native-java agent (handoff, 2026-12-09; updated by runs 2026-12-09-2, 2026-12-10-1, 2026-12-10-2, 2026-12-10-3, 2026-12-10-4, 2026-12-11-1, 2026-12-11-2, 2026-12-11-3, 2026-12-12-1, 2026-12-14-1, 2026-12-14-2 and 2026-12-15-1)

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
  `./gradlew -p structured-encryption test`, `./gradlew -p mpl test` (about 27 minutes; run it only when
  `mpl/` changed), and in `test-server/dbesdk`:
  `./gradlew test -PmodelDir=<commons worktree>/dbesdk/test-server/model` with commons at
  `/local/home/huaye/github/aws-crypto-tools-commons-native-unverified`.
- Decisions: `decisions/` (index in its `README.md`; `approved` means build on it, `open` means list it,
  don't build). Process rules: `learned-preferences.md`. Run reports: `runs/`.
- Constraints that still hold: only `aws-crypto-tools-java` is written to (DB-ESDK and commons are read
  only); no Dafny-compiled code in the native APIs or the test runner; native MPL only; delete files by
  exact path, never with a wildcard; ask for hard-to-reverse actions.

## Read first
`blocked.md` has no open entry. Run 2026-12-15-1's report has the current combined list: N1-N7 first, then P1-P6, run
2026-12-12-1 items 29-37 and M1-M6. **N1 matters most: origin/main (08f87100) moved to a Java 8 toolchain, a `sel/`
module in package `software.amazon.cryptography.structuredencryption`, Error Prone, `-Werror` and google-java-format, and
merged PR #16's error-handling examples; it is not merged here.** Don't merge it before the operator answers N1.

## Build next, in this order (one component per session when each is large; stop between components)
Done and pushed through run 2026-12-14-2: see the earlier versions of this file in git history and the run reports.
Run 2026-12-15-1: D108-UndecoratedAwsMessage, D109-StructuredEncryptionErrorCode and NamingSweep (with D-098, the comment
nits and license headers on every Java file outside the examples), pushed up to da0957a6; specs in `dbesdk-behavior/`.
1. Whatever the operator decides for N1 (merging origin/main 08f87100): it changes the toolchain, module layout and format
   for everything after it, so do it before new feature work.
2. When the operator has edited main's `BasicSearchableEncryptionExample.java` (D-096; exact diff in run 2026-12-14-2's
   "Actions", line numbers now +2 for the license header) and it is merged here: drop its `examplesNotYet` entry in
   `dbesdk/build.gradle.kts`.
3. If approved: N2 (StructuredEncryption `Optional` accessors, with N3), N5 (`ClientIdGuardPropertyTest` pins
   `GenericServerError`), N7 (rename `DynamoToStruct`, name from the operator), P5 (the test server's
   `QueryOutputTransform` original request).
4. Small, when next touching the files: `BeaconKeyIds` test gaps (no-values request, no-tenant output request, non-UTF-8
   branch key ID).
Scratch-compile procedure: run 2026-12-15-1's report. 14 of 24 compile at PR #16 head fa313a00 (= origin/main's examples).

## Decisions still with the operator (list, don't build on them)
- Run 2026-12-15-1's report has the one combined list: N1-N7 (new: merging origin/main 08f87100, StructuredEncryption's
  nullable accessors, its copied error code, D-108's blank fallback, the SUSPECT `ClientIdGuardPropertyTest`, MPL
  `toBuilder()`, the `DynamoToStruct` class name), then P1-P6, run 2026-12-12-1 items 29-37 and M1-M6 (built as
  recommended; reversible until answered).
- Still the operator's as edits: the merged error-handling examples on main (D-051, D-082, D-094's lines), the footer spec
  (D-085), D-096's example edit on main, and whether to raise the missing share-chain spec text with the DB-ESDK owners
  (D-061).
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
