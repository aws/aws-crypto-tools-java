# Work queue for the dbesdk-native-java agent (handoff, 2026-12-09; updated by runs 2026-12-09-2, 2026-12-10-1, 2026-12-10-2, 2026-12-10-3 and 2026-12-10-4)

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
  `GetEncryptedDataKeyDescriptionExample.java` (D-012)). Then watch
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

## Build next, in this order (one component per session when each is large; stop between components)
Done and pushed: RetryableRename, WrappedMessages and Q9, DependencyTracking (run 2026-12-09-2);
ErrorFollowups (D-062..D-065) and CustomComponentErrors (run 2026-12-10-1); OneErrorFormat (run 2026-12-10-2,
pushed by the operator at e99a0c22); ComponentResources (D-067, D-069, D-091; run 2026-12-10-4, pushed f8f742e1).
Done in run 2026-12-10-4 (see its report for the pushed commit): QueryAndConfigChecks (D-083, D-084, D-061, D-060
checked), MplKeyStoreSdkErrors (D-068), EncryptedDataKeyDescription (D-094; library and exception only).
1. EncryptedDataKeyDescription in the test server: implement `GetEncryptedDataKeyDescription` in
   `test-server/dbesdk/.../handler/DbesdkTestServerHandlers.java` (now `notImplemented`, line ~310) with
   `EncryptedDataKeyDescription.fromItem`/`fromHeader`, and move `edk-description` to `supportedFeatures`.
   Read the builder-security skill first (it is a handler of a listening server). Then lift D-012's exclusion of
   `GetEncryptedDataKeyDescriptionExample.java` in `dbesdk/build.gradle.kts` only after its two assertions use the
   `Optional` form (the operator's edit on main, decision 7 in run 2026-12-10-4's report).
2. Mechanical sweep: no decision IDs in shipped code or Javadoc (D-050). One left at run 2026-12-10-4:
   `MplFailures.java` ~217 ("decision D-042"). Beacon follow-ups D-055..D-058 and the silent-skip report (D-053):
   not started; `StandardBeacon.virtualField()` (D-058) is still package-private (`StandardBeacon.java` 74).
3. Beacon component B (`StandardBeacon.numberOfPartitions`, `BeaconConfig.maximumNumberOfPartitions`,
   `defaultNumberOfPartitions`, `PartitionSelector`, `DynamoDbTableEncryptionConfig.partitionQueries(QueryRequest)`
   per D-027) and the multi-tenant key source (`BeaconKeySource.multipleBeaconKeys(String)`, O-028): a design
   proposal first for every new public type. Then take `BasicSearchableEncryptionExample.java` off the
   exclusion list and scratch-compile PR #16 again.
4. NamingSweep (D-059), last, mechanical commits only.
After 1 and again after 3: scratch-compile PR #16 `errorhandling/` (procedure in run 2026-12-10-1's report; run
2026-12-10-4 got 15 of 24, per-file reasons in its report).

## Decisions still with the operator (list, don't build on them)
- Run 2026-12-10-4's report lists 10 (resource names for lambdas, the materials manager cause chain, resource
  `toString`, the PutItem order, the D-084 message, the non-binary header kind, the description example on main,
  and three for the spec and MPL owners). None blocks the queue above.
- Still the operator's as edits: the PR #16 edits (D-051, D-082, D-094's lines), the footer spec (D-085), and
  whether to raise the missing share-chain spec text with the DB-ESDK owners (D-061).

## Only the operator can do
- Commons: add the two D-084 tests in `planning/commons-no-beacon-encrypted-field-tests.md`.
- Commons: register the native server in `dbesdk/test-server/config/server-config.json` on `main` (so
  `make orchestrate` can gate pushes); apply the `ci_summary.py` fix (lines 31-32) so java-native appears in
  the run summary; re-describe the smithy-java bug `java-deep-nesting-request-validation-overflow` in
  `bug-list.json`; add commons conformance tests for `ResolveAttributes`.
- DB-ESDK spec: `footer.md` 96 -> 103; optionally Dafny's share-chain and duplicate-shared-part rules.
- PR #16: the edits D-051 and the key store names need; post the description update.
- The MPL owners: the error-metadata proposal (Chorus G3fLvrPe62fc).
