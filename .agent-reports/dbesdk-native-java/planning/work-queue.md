# Work queue for the dbesdk-native-java agent (handoff, 2026-12-09; updated by runs 2026-12-09-2, 2026-12-10-1, 2026-12-10-2, 2026-12-10-3, 2026-12-10-4, 2026-12-11-1, 2026-12-11-2, 2026-12-11-3, 2026-12-12-1, 2026-12-14-1 and 2026-12-14-2)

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
`blocked.md` has no open entry. Run 2026-12-12-1's decisions 1-28 are answered (D-102 to D-129; decision N is
D-(101+N)). Run 2026-12-14-2's report has the current combined list: P1-P6, run 2026-12-12-1 items 29-37, M1-M6.

## Build next, in this order (one component per session when each is large; stop between components)
Done and pushed: RetryableRename, WrappedMessages and Q9, DependencyTracking (run 2026-12-09-2);
ErrorFollowups and CustomComponentErrors (run 2026-12-10-1); OneErrorFormat (run 2026-12-10-2); ComponentResources,
QueryAndConfigChecks, MplKeyStoreSdkErrors, EncryptedDataKeyDescription (run 2026-12-10-4);
EncryptedDataKeyDescriptionServer (edk-description declared), DecisionIdSweep (D-050), BeaconFollowups (D-055..D-058)
and the D-053 silent-skip report `planning/silent-skip-report.md` (run 2026-12-11-1, pushed 4f32ffda);
B1-PartitionConfiguration and B2-PartitionWritePath (run 2026-12-11-2, pushed 43951d79; specs in `dbesdk-behavior/`).
MergeMain, B3-PartitionQueryPath (B-3) and D097-D099-Followups (run 2026-12-12-1, pushed up to 69348945; the last
component's push is in that run's "Pushed"). MultiTenantKeySource (`BeaconKeySource.multipleBeaconKeys`, run 2026-12-14-1,
pushed dee74c66; spec `dbesdk-behavior/MultiTenantKeySource.md`, proposal `decisions/MultiTenantKeySource-open.md`).
Run 2026-12-14-2: merged origin/main a96aab1 (examples #31); PartitionQueries (`DynamoDbTableEncryptionConfig.
partitionQueries`, `DynamoDbEncryptionTransforms.numberOfQueries`, `internal.search.QueryCount`), B4-NumberOfQueriesServer
(the test server's `GetNumberOfQueries` and partition settings; `beacon-partitions` still undeclared, O-032) and
D117-D121-D122-Followups; pushed up to ec1ec442.
1. D-108 (run 2026-12-12-1 decision 7), its own component: in `mpl/.../internal/AwsErrors.from`, an
   `AwsServiceException`'s message is `awsErrorDetails().errorMessage()` (fall back to `getMessage()` when the details or
   their message are null; spec it first), so main's suffix doesn't repeat the service and request ID. Tests that pin the
   doubled text: `mpl/.../oldapi/materialproviders/KmsKeyringsNativeApiTest.java` 98 and
   `mpl/.../keystore/DynamoDbKeyStoreTest.java` 257 (both build the expected text from `cause.getMessage()`). MPL suite
   after. Then list it for the MPL owners.
2. D-109 (decision 8), its own component: StructuredEncryption's nullable `awsErrorCode()` becomes `Optional<String>
   errorCode()`, as the MPL and the DB-ESDK have it.
3. NamingSweep (D-059), last, mechanical commits only, with D-098: replace the "behavior spec §N" citations in shipped
   code (`git grep -ni "behavior spec"`) with the Dafny file and function each came from. Also the MPL Javadoc "a {@link
   InternalException}"-style article nits (review MergeMain-5) in `mpl/.../exceptions/` (running the MPL suite after);
   review D097-D099-Followups-1's two comment nits (`BeaconReferences` 158-163, `ExpressionTokenizer`'s `#name` example,
   now in `internal.search`); the missing license headers in `internal/search/ExpressionTokenizer.java` and its test.
   List every public rename and check no operator example needs a change. Then scratch-compile PR #16.
4. When the operator has edited main's `BasicSearchableEncryptionExample.java` (D-096; exact diff in run 2026-12-14-2's
   "Actions") and it is merged here: drop its `examplesNotYet` entry in `dbesdk/build.gradle.kts`.
5. Small, when next touching the files: `BeaconKeyIds` test gaps (no-values request, no-tenant output request, non-UTF-8
   branch key ID); P5 if approved (the test server's `QueryOutputTransform` original request).
Scratch-compile procedure: run 2026-12-10-1's report; runs 2026-12-12-1, 2026-12-14-1 and 2026-12-14-2 got 14 of 24 at
PR #16 head 5929f1b8 (`MultiTenantBeaconErrorsExample` blocked only by the key store names, D-082).

## Decisions still with the operator (list, don't build on them)
- Run 2026-12-14-2's report has the one combined list: P1-P6 (new: per-call beacon conversion in `partitionQueries`,
  the length check's home, an internal-API marker, empty wire maps, the server's `QueryOutputTransform` original request,
  a null table name), run 2026-12-12-1 items 29-37 (the operator's "as recommended" covered 28), and M1-M6 from run
  2026-12-14-1 (built as recommended; reversible until answered).
- Still the operator's as edits: the PR #16 edits (D-051, D-082, D-094's lines), the footer spec (D-085), D-096's example
  edit on main, and whether to raise the missing share-chain spec text with the DB-ESDK owners (D-061).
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
- PR #16: the edits D-051 and the key store names need; post the description update.
- The MPL owners: the error-metadata proposal (Chorus G3fLvrPe62fc); a retry-kind hook in `AbstractBuilder` (D-115), a
  raw-message accessor (D-119) and a failed-check accessor on `CryptographicException` (D-112); told of D-117 (built,
  80f47b0) and, once built, D-108.
- PR #16: `CustomKeyringErrorsExample.java` line 214 needs `CryptographicException` (run 2026-12-11-3).
- DB-ESDK owners (D-100): `ConfigToInfo.dfy` 336 message says "<= 255" while 255 is rejected; and D-105 with M6
  (`GetValues` and `KeyIdFromPart` match `#name` by token text, so a `#name` key condition misses partitions).
