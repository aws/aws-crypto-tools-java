# Work queue for the dbesdk-native-java agent (handoff, 2026-12-09; updated by runs 2026-12-09-2, 2026-12-10-1, 2026-12-10-2 and 2026-12-10-3)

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
Done, NOT pushed: OneErrorFormat (run 2026-12-10-2, local commits 4b61da34..3010a112), and the
`.agent-reports/` commits of runs 2026-12-10-2 and 2026-12-10-3. Run 2026-12-10-3 tried the push again on
2026-12-10 after the operator re-authorized GitHub access: `gh` works (HTTPS token) but `push-branch.sh`
still fails with the SAML SSO message, because origin is the SSH remote and the SSH key is what needs SSO
authorization (HF-17). **First step of the next run:** push with push-branch.sh (re-verify the five
conditions at the pushed commit) and watch `dbesdk-native-conformance.yml`; if it fails with SAML again,
stop and report. Don't build on unpushed work.
All decisions below are approved (recorded 2026-12-10 as D-060, D-061, D-067..D-094). Full task text for
older items is in `work-queue/brief-error-handling-doc2.md`, `work-queue/notes-error-handling-run.md` and
`work-queue/brief-beacon-followups2.md`.
1. The approved answers that need code, each through the definition of done:
   - `CustomComponentResource` (D-067): design proposal under `planning/` first (shape from `KeyringResource`,
     Javadoc, equality, why one type), then build; say in the report that PR #16's
     `CustomBranchKeyIdSupplierErrorsExample` sentence "resource() names the component" holds.
   - Native MPL hierarchical keyring converts a caller key store's AWS SDK exception (D-068,
     `AwsErrors.from(sdk, null, BranchKeyResource.of(id))`); list the non-AWS case for the MPL owners. Needs
     `./gradlew -p mpl test` (about 27 minutes).
   - Resource rule (D-069, amends D-034): the exception's own resource wins; update the tests that pin the old rule.
   - Transact `Put` check order: reserved names, then the condition expression (D-083), with a test.
   - No-beacon Query/Scan refusal of an `ENCRYPT_AND_SIGN` attribute (D-084); write the commons conformance
     test text under "Actions for the operator".
   - D-061's share-chain message in `BeaconConfig.Builder.build()`; D-060 equality (check whether it already holds).
   - `InvalidMaterialsException` Javadoc says "a component" (D-091).
2. `EncryptedDataKeyDescription` and `NoMatchingDataKeyException.encryptedDataKeys()` with `Optional<String>`
   accessors (D-094). Put PR #16's two replacement lines (`keyProviderInfo() == null`,
   `branchKeyVersion() != null` to the `Optional` form) under "Actions for the operator".
   After items 1-2: scratch-compile PR #16 `errorhandling/` (fetch its head first) and report per file.
3. Mechanical sweep: no decision IDs in shipped code or Javadoc (D-050). Beacon follow-ups D-055..D-058 and
   the silent-skip report (D-053).
4. Beacon component B (`StandardBeacon.numberOfPartitions`, `BeaconConfig.maximumNumberOfPartitions`,
   `defaultNumberOfPartitions`, `PartitionSelector`, `DynamoDbTableEncryptionConfig.partitionQueries(QueryRequest)`
   per D-027) and the multi-tenant key source (`BeaconKeySource.multipleBeaconKeys(String)`, O-028): a design
   proposal first for every new public type. Then take `BasicSearchableEncryptionExample.java` off the
   exclusion list and scratch-compile PR #16 again.
5. NamingSweep (D-059), last, mechanical commits only.

## Decisions still with the operator (list, don't build on them)
- None open from the earlier lists (all recorded approved 2026-12-10). Still the operator's, not the agent's:
  the PR #16 edits (D-051, D-082, D-094's two lines), the footer spec (D-085), and whether to raise the missing
  share-chain spec text with the DB-ESDK owners (D-061).

## Only the operator can do
- Commons: register the native server in `dbesdk/test-server/config/server-config.json` on `main` (so
  `make orchestrate` can gate pushes); apply the `ci_summary.py` fix (lines 31-32) so java-native appears in
  the run summary; re-describe the smithy-java bug `java-deep-nesting-request-validation-overflow` in
  `bug-list.json`; add commons conformance tests for `ResolveAttributes`.
- DB-ESDK spec: `footer.md` 96 -> 103; optionally Dafny's share-chain and duplicate-shared-part rules.
- PR #16: the edits D-051 and the key store names need; post the description update.
- The MPL owners: the error-metadata proposal (Chorus G3fLvrPe62fc).
