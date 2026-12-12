# Work queue for the dbesdk-native-java agent (handoff, 2026-12-09; updated by runs 2026-12-09-2, 2026-12-10-1, 2026-12-10-2, 2026-12-10-3, 2026-12-10-4, 2026-12-11-1, 2026-12-11-2 and 2026-12-11-3)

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

## BLOCKED: read first
`blocked.md` has an open entry (MergeMain, run 2026-12-11-3): no run starts until the operator answers its decision
(a StructuredEncryption counterpart for the MPL kind `CUSTOM_COMPONENT`, O-019) and closes the entry. MergeMain's code is
committed locally on this worktree's branch and NOT pushed (502f280 merge of origin/main eb51b79e, 871aacc, bbd25ef,
ce0ed5d, 6ff2f2d). After the answer: build the counterpart (if (a)), re-run the full MPL suite (last full run green at
bbd25ef), AutoSDE in parts and the independent reviewer (MergeMain-5), `set-status MergeMain done`, push, watch the
conformance run. The review base used for MergeMain is the branch at 41bf972 plus main's nine exception files verbatim
(run 2026-12-11-3 "Done"); HF-19 explains why and how. Then scratch-compile PR #16 (14 of 24 after MergeMain).

## Build next, in this order (one component per session when each is large; stop between components)
Done and pushed: RetryableRename, WrappedMessages and Q9, DependencyTracking (run 2026-12-09-2);
ErrorFollowups and CustomComponentErrors (run 2026-12-10-1); OneErrorFormat (run 2026-12-10-2); ComponentResources,
QueryAndConfigChecks, MplKeyStoreSdkErrors, EncryptedDataKeyDescription (run 2026-12-10-4);
EncryptedDataKeyDescriptionServer (edk-description declared), DecisionIdSweep (D-050), BeaconFollowups (D-055..D-058)
and the D-053 silent-skip report `planning/silent-skip-report.md` (run 2026-12-11-1, pushed 4f32ffda);
B1-PartitionConfiguration and B2-PartitionWritePath (run 2026-12-11-2, pushed 43951d79; specs in `dbesdk-behavior/`).
0. MergeMain (D-095), blocked as above.
1. Beacon component B, per `planning/beacon-partitions-proposal.md` (read it first; it has Dafny's behavior with line
   numbers at 2c5c6d2e and the public shapes; its `OptionalInt` for the two `BeaconConfig` counts is superseded by
   O-035: they are resolved `int`s, see run 2026-12-11-2). B-1 and B-2 are done. Next: B-3 query path
   (`:aws_dbe_partition` via `DDBSupport.dfy` `ExtractPartition` 300-331, `QueryInputForBeacons` 334-365 including
   "Partition number was X but should have been less than number of queries", the `DoBeaconize` OR fan-out of
   `FilterExpr.dfy` 1872-1930 with `AddContext`/`MakeNewName` 1811-1870, Scan's `TestPartitionForScan` and its
   `DoBeaconize(..., 0, 1)` fan-out over every partition, `GetNumQueries` 1704-1730 with `lcmPartition` (`Util.dfy`
   169) and the compound `getNumQueries` (`CompoundBeacon.dfy` 135), and `DynamoDbTableEncryptionConfig.partitionQueries`
   per D-027; `ExtractPartition` rejects `:aws_dbe_partition` when the maximum is 1, so `partitionQueries` must not add
   it then; `SearchInfo.beaconizeQuery` and `filterResults` still pass partition 0); B-4 the test server's
   `GetNumberOfQueries` handler (`beacon-partitions` stays undeclared with `searchable-encryption`, O-032). Then the
   multi-tenant key source (`BeaconKeySource.multipleBeaconKeys(String)`, O-028). `BasicSearchableEncryptionExample.java`
   stays excluded until the operator edits main's example to `config.partitionQueries(queryRequest)` (D-096); once
   `partitionQueries` exists, list the exact replacement lines under "Actions for the operator". Scratch-compile PR #16 after B lands.
2. D-097: widen the constructor skip to every shared encrypted part (message-only; commit 97a104a9's idea) with the
   matching test (run 2026-12-11-1 decision 11). D-099: narrow `ExpressionTokenizer.makeAttr`'s catch to `TermLoc.make`'s
   parse failure only if it changes no Dafny behavior, else list it.
3. NamingSweep (D-059), last, mechanical commits only, with D-098: replace the "behavior spec §N" citations in shipped
   code (45 lines in 33 files, `git grep -ni "behavior spec"`) with the Dafny file and function each came from.
After B-3, scratch-compile PR #16.
Scratch-compile procedure: run 2026-12-10-1's report; run 2026-12-11-1 got 15 of 24 at PR #16 head 5929f1b8 (same files
as run 2026-12-10-4).

## Decisions still with the operator (list, don't build on them)
- Run 2026-12-11-3's report lists 9 from MergeMain; decision 1 (the `CUSTOM_COMPONENT` counterpart) unblocks it.
  D-095 to D-100 record run 2026-12-11-1's decisions 1, 2, 3, 7, 8 and 10 (answered "Sure").
- Run 2026-12-11-2's report lists 5 new (the beacon count's `OptionalInt`, `int` setters that can't unset, the
  selector's threading contract, `CallerComponents.partitionNumber`'s package, the selector's positional signature).
  None blocks B-3.
- Run 2026-12-11-1's decisions 4, 5, 6, 9 (and 11, which follows D-097) are still open.
- Run 2026-12-10-4's report lists 10 (resource names for lambdas, the materials manager cause chain, resource
  `toString`, the PutItem order, the D-084 message, the non-binary header kind, the description example on main,
  and three for the spec and MPL owners). Still open.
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
- The MPL owners: the error-metadata proposal (Chorus G3fLvrPe62fc); a retry-kind hook in `AbstractBuilder`, a
  raw-message accessor and a failed-check accessor on `CryptographicException` (run 2026-12-11-3 decisions 2, 4, 9).
- PR #16: `CustomKeyringErrorsExample.java` line 214 needs `CryptographicException` (run 2026-12-11-3).
- DB-ESDK owners (D-100): `ConfigToInfo.dfy` 336 message says "<= 255" while 255 is rejected.
