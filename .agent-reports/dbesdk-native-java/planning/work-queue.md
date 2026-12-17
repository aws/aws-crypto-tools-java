# Work queue for the dbesdk-native-java agent (handoff, 2026-12-09; updated by runs 2026-12-09-2, 2026-12-10-1, 2026-12-10-2, 2026-12-10-3, 2026-12-10-4, 2026-12-11-1, 2026-12-11-2, 2026-12-11-3, 2026-12-12-1, 2026-12-14-1, 2026-12-14-2, 2026-12-15-1, 2026-12-16-1, 2026-12-16-2, 2026-12-16-3 and 2026-12-17-1)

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
`blocked.md` has no open entry. Run 2026-12-17-1 recorded the operator's "as recommended" to S1-S3, Q1-Q4 and R1-R5 as
D-159..D-170 and built all of them: the converter is in `dynamodb.internal` (with `PublicApiTest`), StructuredEncryption's
`requestId()` reads the cause chain, every transform refuses a request with no table name, `KeyNotFoundExample` uses
`Arn` again, and sel and dbesdk apply main's `crypto-tools.java-library` (google-java-format, Error Prone, jacoco, pitest,
API report). Report: `runs/2026-12-17-1.md`.
Layout: `sel/`, `dbesdk/`, `mpl/` all on build-logic's plugin (javac 21 `--release 8` with Error Prone, tests on 8,
`spotlessCheck` in `build`); `dbesdk/examples` compile `--release 17`, outside spotless and Error Prone; test servers on
JDK 21. Before committing sel or dbesdk code, run `./gradlew -p <module> spotlessApply`; Error Prone findings show a few
at a time, so compile until clean.
Local checks: `./gradlew -p dbesdk build` (includes the examples), `./gradlew -p sel build` (the done-check does not run
it, HF-21), `./gradlew -p mpl test` (27 min; only when `mpl/` changed), the test server as below. `pitest` runs on all
three (report-only; sel 82% killed, dbesdk 74%, run 2026-12-17-1).

## Build next, in this order (one component per session when each is large; stop between components)
1. Whatever the operator answers among T1-T6 (run 2026-12-17-1's list).
2. `CmmMaterialResolver.merge` throws `IllegalStateException` where Dafny returns
   `E("Internal Error - Structured Encryption encryption context overlaps with Item Encryptor encryption context.")`
   (`AwsCryptographyDbEncryptionSdkStructuredEncryptionOperations.dfy` 795-798, 1154-1157): use the StructuredEncryption
   kind the error decisions give a generic Dafny error, after checking whether any input reaches it.
3. A full-module `./gradlew -p mpl pitest` with the final files (about 30+ minutes), to confirm main's mutation job.
4. Small, when next touching the files: `BeaconKeyIds` test gaps (no-values request, no-tenant output request, non-UTF-8
   branch key ID); D-156 strict UTF-8 for key IDs; review 16's kept non-blocking items (set-order test for
   `ImmutableCopies`, `Path.ofAttribute`'s copy); the unreachable `Unknown key location` branch in
   `KeyStoreBeaconKeyProvider`.

## Decisions still with the operator (list, don't build on them)
- Run 2026-12-17-1's list: T1 (`NumberNormalizer`/`FloatCompare` to `internal`), T2 (the public structure outputs'
  `equals`), T3 (Javadoc on the transforms), T4 (examples under format and lint), T5 (dbesdk's three Error Prone
  suppressions), T6 (JUnit 5.11.3 from the catalog).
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
- The MPL owners: the mpl test-setup fixes 14f46f90 and 4f34a3e0 (D-161), with the pull request to main; a failed-check
  signal for custom keyrings (D-168); the MPL test server's location (D-165); the error-metadata proposal (Chorus G3fLvrPe62fc); a retry-kind hook in `AbstractBuilder` (D-115), a
  raw-message accessor (D-119) and a failed-check accessor on `CryptographicException` (D-112); told of D-117 (built,
  80f47b0) and D-108 (built, 6aa04083..e1f5a2ff); `toBuilder()` on MPL exceptions (N6).
- origin/main: `CustomKeyringErrorsExample.java` line 216 needs `CryptographicException` (run 2026-12-11-3).
- DB-ESDK owners (D-100): `ConfigToInfo.dfy` 336 message says "<= 255" while 255 is rejected; and D-105 with M6
  (`GetValues` and `KeyIdFromPart` match `#name` by token text, so a `#name` key condition misses partitions).
