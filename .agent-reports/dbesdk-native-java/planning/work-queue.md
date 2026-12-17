# Work queue for the dbesdk-native-java agent (handoff, 2026-12-09; updated by runs 2026-12-09-2, 2026-12-10-1, 2026-12-10-2, 2026-12-10-3, 2026-12-10-4, 2026-12-11-1, 2026-12-11-2, 2026-12-11-3, 2026-12-12-1, 2026-12-14-1, 2026-12-14-2, 2026-12-15-1, 2026-12-16-1, 2026-12-16-2, 2026-12-16-3, 2026-12-17-1, 2026-12-17-2 and 2026-12-17-4)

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
  compiles; none is excluded since d3bcd28a). Pushes of run 2026-12-17-1 (to 65b696ba, 5de03c2c, da06088e and the run's end): every
  workflow green, license-headers included. Then watch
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
`blocked.md` has no open entry. Run 2026-12-17-4 (report `runs/2026-12-17-4.md`) recorded D-184, finished
CoverGapReview (6 parity fixes from a whole-file review, O-044 opened), closed the 11 stale entries as superseded
(D-182), declared every catalog feature except `legacy-ddbec` (D-177, D-178, D-184; the hierarchical keyring now takes
the modeled branch key ID supplier), and added the Phase 2 tests (Phase2LocalCorrectness). Pushed to 126ec702 and
later; see the report for the final tip.
**The conformance workflow cannot run any row** until the operator fixes commons: its `server-config.json` points the
Dafny `java`, `rust` and `net` entries at the deleted DB-ESDK branch `huaye/dbesdk-test-server-edk-description`, and
DB-ESDK main's server configs lack `edk-description` (runs 50170208405, 50177774792). No row of `raw-rsa`,
`required-encryption-context-cmm`, the KMS features, `searchable-encryption` or `beacon-partitions` has run against the
native server yet. Once it runs, triage failures by feature (Dafny wins), undeclare a feature whose rows still fail
for a library reason after the retry limit.
Local test server checks in the sandbox: set `AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` to an empty file and
`AWS_REGION=us-west-2` (HF-23).
`ConformanceLanguagesInput` is in progress with no net change (a workflow input, reverted: the reusable workflow's
materialize step ignores `languages`); the operator may drop the entry.

## Build next, in this order (one component per session when each is large; stop between components)
1. Watch the conformance workflow once commons is fixed; triage per feature (assignment step 3 and 4).
2. Phase 2 follow-ups (non-blocking, `reviews/Phase2LocalCorrectness-3-independent.md`): concurrent encrypts on the
   ECDSA suite and through `DynamoDbItemEncryptor` with a real keyring; supplementary characters, decimals and sets in
   the property generator; `toString` on its `Field`; `@Example` cases for zero fields and empty values.
3. Phase 3 (D-181): the whole-surface review of the public API and examples against api-conventions section 7.
   `scripts/smithy-conformance` covers only `mpl` in `config.toml` and needs Python 3.11 (this host has 3.7); it
   checks that Java matches the Smithy shape, which constraint 2 rules out for sel and dbesdk, so use it at most as a
   coverage list. Write findings as rule-14 proposals; open items from CoverGapReview reviews to fold in: the public
   `internal` types in `StructuredEncryptionClient` signatures (Terminal, AuthItem, AuthenticateAction), nullable
   returns (`PartiqlStatement`), `ConstantTime` vs `MessageDigest.isEqual`, `PlaintextOverride` constant Javadoc.
4. Phase 4: benchmarks per `dbesdk-benchmark-methodology.md` (not started).
5. Phase 5 cleanup, then Phase 6 Duvet (not started).
6. Phase 7: Javadoc on public sel/dbesdk API (count with `-Xdoclint`), error messages, non-ASCII comments.
7. Whole-tree verification and the full `./gradlew -p mpl pitest` (not run since 2026-12-16; mpl unchanged this run).
8. Small, when next touching the files: one strict-UTF-8 helper if a fourth caller appears; the double header parse in
   `CmmMaterialResolver.forDecrypt`; the partition ID and logical key store name encodes (StrictUtf8KeyIds section 3).

## Decisions still with the operator (list, don't build on them)
- O-044 (new, run 2026-12-17-4): Dafny main's `GetNumber` misparses multi-digit list indexes; native parses correctly.
- Still the operator's as edits: the footer spec (D-085), and whether to raise the missing share-chain spec text with the
  DB-ESDK owners (D-061).

## Only the operator can do
- Commons: point the `java`, `rust`, `net` entries of `dbesdk/test-server/config/server-config.json` (on
  `dbesdk-native-java-unverified`) at a DB-ESDK ref that exists and declares `edk-description` (restore
  `huaye/dbesdk-test-server-edk-description`, or merge `edk-description` into DB-ESDK main's three server
  feature-configs and point them at `main`). Until then no conformance row runs.
- Delete the scratch branches `r4-cover-review-scratch` and `r4-cover-review2-scratch` (never pushed; `git branch -D`
  is denied to the agent).
- Commons: in `materials/RawRsaKeyringInteropTests.java` add `FeatureGate.require(Set.of("raw-rsa"), pair);` before lines 93 and 110; add `edk-description` to main's `config/feature-set.json` (it is on commons `dbesdk-native-java-unverified`, 9f7c2ad7).
- Commons: add `multi: MultiKeyStore` to the test-server model's `BeaconKeySource` (exact text in run 2026-12-14-1's
  "Actions"), so the native server can serve the multi-tenant key source.
- Commons: add the two D-084 tests in `planning/commons-no-beacon-encrypted-field-tests.md`.
- Commons: register the native server in `dbesdk/test-server/config/server-config.json` on `main` (so
  `make orchestrate` can gate pushes); apply the `ci_summary.py` fix (lines 31-32) so java-native appears in
  the run summary; re-describe the smithy-java bug `java-deep-nesting-request-validation-overflow` in
  `bug-list.json`; add commons conformance tests for `ResolveAttributes`.
- DB-ESDK spec: `footer.md` 96 -> 103; optionally Dafny's share-chain and duplicate-shared-part rules.
- origin/main's error-handling examples (PR #16, merged 2026-12-15): the edits D-051 and the key store names need.
- The MPL owners: the mpl test-setup fixes 14f46f90 and 4f34a3e0 (D-161), with the pull request to main; a failed-check
  signal for custom keyrings (D-168); the MPL test server's location (D-165); the error-metadata proposal (Chorus G3fLvrPe62fc); a retry-kind hook in `AbstractBuilder` (D-115), a
  raw-message accessor (D-119) and a failed-check accessor on `CryptographicException` (D-112); told of D-117 (built,
  80f47b0) and D-108 (built, 6aa04083..e1f5a2ff); `toBuilder()` on MPL exceptions (N6).
- origin/main: `CustomKeyringErrorsExample.java` line 216 needs `CryptographicException` (run 2026-12-11-3).
- DB-ESDK owners (D-100): `ConfigToInfo.dfy` 336 message says "<= 255" while 255 is rejected; and D-105 with M6
  (`GetValues` and `KeyIdFromPart` match `#name` by token text, so a `#name` key condition misses partitions).
