# Work queue for the dbesdk-native-java agent (handoff, 2026-12-09; updated by run 2026-12-09-2)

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
  2026-12-09 (run 48396923910, at 1719cf3). `gh api`, `gh pr merge/comment/review` stay denied.
- `./gradlew -p dbesdk test` runs `checkAwsSdkVersion` first: bump `awsSdkVersion` in `dbesdk`, `mpl` and
  `test-server/dbesdk` `gradle.properties` together (all 2.31.48).
- Scratch compile of PR #16: the run 2026-12-09-2 report ("Scratch compile") describes the method (an init
  script printing the examples compile classpath, then `javac` per file); the scratch folder was deleted.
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

## Small follow-ups from run 2026-12-09-2 (do first, one commit each, then the queue below)
- D-062: Javadoc that a component's or AWS message is copied as is, and a test that pins it.
- D-063: `StructuredEncryptionException.retryable()` from the MPL exception in the cause chain.
- D-064: StructuredEncryption's ten JCE conversions copy the JCE message.
- D-065: document 2.31.48 as the tested AWS SDK version. D-066: nothing to build.

## Build next, in this order (one component per session when each is large; stop between components)
The first three items of the earlier queue (RetryableRename, WrappedMessages and Q9,
DependencyTracking) are done and pushed (run 2026-12-09-2). Full task text for items 1-3 is in
`work-queue/brief-error-handling-doc2.md` (its components 6-8) and `work-queue/notes-error-handling-run.md`;
items 5-6 are in `work-queue/brief-beacon-followups2.md`.
1. CustomComponentErrors (D-015, doc Q5).
2. OneErrorFormat (D-016): delete `DynamoDbItemEncryptorException`, `DynamoDbEncryptionTransformsException`,
   `DynamoToStructException`, `BeaconException`; convert every site; decide the kind of an over-long
   Query/Scan expression (run 2026-12-04-3 decision 2) and of an `AttributeValue` with no member (D-054);
   Q13 positions; null arguments stay `NullPointerException`. Update `SecretsStayOutOfExceptionsTest`,
   which pins `BeaconException` and `DynamoDbEncryptionTransformsException` today, and rerun it.
3. EncryptedDataKeyDescription and `NoMatchingDataKeyException.encryptedDataKeys()` (shared-value rule
   from D-043): propose the shape from PR #16 first. It is the last blocker of `FailureHandler`,
   `NoMatchingDataKeyExample`, `TamperedItemExample` and `MissingEncryptionAttributesExample`.
4. Mechanical sweep: no decision IDs in shipped code or Javadoc (D-050).
5. Beacon follow-ups: D-055 (reject `virtualField` + `location`), D-056 (reject an unlisted virtual field),
   D-057 (widen the skips), D-058 (`StandardBeacon.virtualField()`); report, don't fix, every silent skip
   (D-053). Do not build D-060 and D-061: they are open.
6. NamingSweep (D-059): its own component, after everything above, mechanical commits only.
7. Beacon component B (partitions, `PartitionSelector`, `maximumNumberOfPartitions`, and `partitionQueries`
   on the table config, D-027) and the multi-tenant key source (`multipleBeaconKeys`). Not started.
   `BasicSearchableEncryptionExample` stays excluded until B lands.

## Decisions still with the operator (list, don't build on them)
- Run 2026-12-09-2: 1 (a secret in a dependency's own message is copied; built as copy, not pinned),
  2 (add `retryable()` to StructuredEncryption; proposed: yes), 3 (StructuredEncryption's JCE
  conversions copy the JCE message; proposed: yes), 4 (AWS SDK pin for consumers; proposed: build-only,
  document the tested version), 5 (Gradle dependency locking; proposed: not now).
- D-060 (does `StandardBeacon.equals` include the kept virtual field; proposed: no) and D-061 (share-chain
  message).
- Run 2026-12-08-1: 2 (a caller's exception wrapping a retryable AWS error is a non-retryable
  `CustomComponentException`), 3 (the shared retry rule lives in `mpl/.../internal/AwsErrors`; proposed:
  public MPL API later), 4 (missing credentials are a `ValidationException`), 5 (the six credentials error
  codes), 6 (`Optional` accessors only in the DB-ESDK).
- Run 2026-12-04-2: 1 (`RetryKind` constants `THROTTLING`, `TRANSIENT`, `SERVER`), 3 (`Resource` as an
  abstract class with a package-private constructor on Java 8), 7 (StructuredEncryption keeps the MPL's
  `Service` and `Resource`), 8 (builders take `retryKind(RetryKind)`), 9 (PR #16 uses
  `software.amazon.cryptography.keystore.BranchKeyStore`, `KmsConfiguration` and `awssdk.arns.Arn` in 8
  files; proposed: change PR #16 to the native MPL's names).
- Run 2026-12-04-3: 4 (swap the transact Put's check order to Dafny's), 5 (native skips `TestBeaconize` on a
  no-beacon Query/Scan, where Dafny refuses an expression that reads an `ENCRYPT_AND_SIGN` attribute;
  proposed: build it with a commons test), 6 (`footer.md` says 96 bytes, every implementation writes 103;
  the operator's to change).

## Only the operator can do
- Commons: register the native server in `dbesdk/test-server/config/server-config.json` on `main` (so
  `make orchestrate` can gate pushes); apply the `ci_summary.py` fix (lines 31-32) so java-native appears in
  the run summary; re-describe the smithy-java bug `java-deep-nesting-request-validation-overflow` in
  `bug-list.json`; add commons conformance tests for `ResolveAttributes`.
- DB-ESDK spec: `footer.md` 96 -> 103; optionally Dafny's share-chain and duplicate-shared-part rules.
- PR #16: the edits D-051 and the key store names need; post the description update.
- The MPL owners: the error-metadata proposal (Chorus G3fLvrPe62fc).
