# Work queue for the dbesdk-native-java agent (handoff, 2026-12-09; updated by runs 2026-12-09-2, 2026-12-10-1 and 2026-12-10-2)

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
  per-file `javac` loop; the scratch folder was deleted. 12 of 24 compile (unchanged since run 2026-12-09-1).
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
ErrorFollowups (D-062..D-065) and CustomComponentErrors (run 2026-12-10-1).
Done, NOT pushed (run 2026-12-10-2; the push failed on SAML SSO, see that report's "Actions for the
operator"): OneErrorFormat, local commits 4b61da34..3010a112. Push them before starting the next item. Full task text for items 2-3
is in `work-queue/brief-error-handling-doc2.md` (its components 7-8) and `work-queue/notes-error-handling-run.md`;
items 5-6 are in `work-queue/brief-beacon-followups2.md`.
3. EncryptedDataKeyDescription and `NoMatchingDataKeyException.encryptedDataKeys()` (shared-value rule
   from D-043): the shape is proposed in run 2026-12-10-2's report (decision 9); build after the operator
   answers, because PR #16's nullable accessors conflict with D-029's `Optional` rule. It is the last blocker of `FailureHandler`,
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
- Run 2026-12-10-2 (details in its report): 1-8 (kinds chosen in OneErrorFormat: over-long expression,
  no-member value, response that doesn't fit its request, query-value conversion, unreachable checks,
  unusable beacon materials, position wrapping and message-only position, `ExceptionBuilders` as a public
  internal class), 9 (`EncryptedDataKeyDescription` shape: nullable accessors per PR #16 or `Optional` per
  D-029).
- Run 2026-12-10-1 (details in its report): 1 (resource types for a materials manager, a branch key ID
  supplier, a cache; proposed: one `CustomComponentResource` naming the class), 2 (components the MPL calls
  inside its own keyrings: key store, cache, client supplier, MPL branch key ID supplier, multi keyring
  children on encrypt; proposed: the native hierarchical keyring converts a caller key store's AWS SDK
  exception, naming the branch key), 3 (a component's resource wins over its exception's own; built as
  D-034's wording; proposed: the exception's own when it has one), 4 (a DB-ESDK exception from a component
  gets no resource; proposed: keep), 5 (StructuredEncryption's `retryable()` walks the cause chain, the
  DB-ESDK reads the direct cause; proposed: keep), 6 (a DB-ESDK exception reported as an attempt is put in
  `failures()` of a new exception; proposed: keep).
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
