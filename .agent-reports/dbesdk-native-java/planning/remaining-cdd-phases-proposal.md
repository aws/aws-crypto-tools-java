# Proposal: the remaining CDD phases for dbesdk and sel

- Status: open (run 2026-12-17-2; no code)
- Evidence read at the branch tip of run 2026-12-17-2 (commands below), plus `progress.json`, `trust-ledger.json`
  and the run reports. Phases as in `correctness-driven-development.md` and dbesdk-native-java-overview.

## Where each phase stands

| Phase | Evidence of done | What is missing |
|---|---|---|
| 1 Port per feature | Every component in `progress.json` but the 12 November ones is `done` with the done-check; the server declares `raw-aes`, `aws-kms`, `structured-encryption`, `plaintext-override`, `ddb-transforms`, `edk-description`; the branch's conformance workflow passed on every push of run 2026-12-17-1 (runs 49950912762, 49954093242, 49958072192) | `make orchestrate` from commons `main` has never gated a push (commons main registers no `java-native`); `searchable-encryption` and `beacon-partitions` are built but undeclared (O-032), so their 81 + 12 commons rows have not run; the six features in `unsupported-features-proposal.md` |
| 2 Local correctness | ArchUnit `PublicApiTest`; resource and secret checks (`SecretsStayOutOfExceptionsTest`); MPL materials destroyed after copying (`CmmMaterialResolver`); 711 TRUSTED, 2 SUSPECT, 256 UNREVIEWED ledger rows | No concurrency test (`git grep -l -i "ExecutorService\|CountDownLatch\|parallel\|Thread("` over `sel/src/test` and `dbesdk/src/test`: none), so no IV/message-ID uniqueness test under concurrent load; no property-based test (jqwik is a dbesdk test dependency, `git grep -l "@Property"`: none); no customer-written keyring or CMM test beyond the error-kind ones; constant-time comparisons not reviewed as a set |
| 3 Public API settling | Design proposals and approved decisions for most public types (`decisions/`, `planning/*-proposal.md`); all 67 example files compile; `apiCompatibility` (japicmp, report only) runs from main's plugin; T1/T2 (D-171, D-172) closed this run | No first-time-customer review of the whole public surface against the §7 checklist; no coverage check of every Dafny Smithy option against the Java API (`scripts/smithy-conformance/` from main #39 now exists for mpl only; it could be pointed at sel and dbesdk); `@SdkInternalApi`-style marker deferred (D-139); API not frozen, so japicmp gates nothing |
| 4 Performance | none: no JMH source set (`dbesdk/src/jmh`, `sel/src/jmh` absent), no benchmark results | the whole phase |
| 5 Internal cleanup | D-170's formatter cleanup; review findings fixed per component; pitest report-only (sel 82% killed, dbesdk 74%, run 2026-12-17-1) | no pass over surviving mutants; a known double header parse in `CmmMaterialResolver.forDecrypt` (review ContextOverlapInternal-2) |
| 6 Duvet | `sel/.duvet/config.toml`, `dbesdk/.duvet/config.toml`, and the duvet CI jobs exist and pass | 0 annotations in `sel/src` and `dbesdk/src` (`git grep -c "// = "`), against 1223 in `mpl/src/main` |
| 7 Docs, examples, errors | error kinds settled through many decisions; examples compile | Javadoc: about 93 public methods in sel and 312 in dbesdk outside `internal` have none (a line-pattern count, not exact); the transforms' methods (D-173); the examples are outside format and lint (D-174) |

## Proposed order and size
1. **Close Phase 1 for the declared features** (operator actions first): register `java-native` on commons main and fix
   the catalog (`edk-description`), so `make orchestrate` gates pushes. Then the `unsupported-features-proposal.md`
   batches. Size: 1 run with credentials per batch.
2. **Phase 2 gaps**, one component each: (a) a concurrency test that encrypts many items from several threads with one
   item encryptor and checks message IDs and field IVs never repeat and every item decrypts; (b) jqwik properties for
   round trip over generated items and actions, ciphertext differs from plaintext, beacon determinism; (c) a
   customer keyring and a customer CMM driven through the public API. Size: 3 small components, 1 run.
3. **Phase 3**: run `scripts/smithy-conformance` against sel and dbesdk (it needs a `mappings` entry per library) and
   triage the gaps; one public-surface review against §7 by the independent reviewer, the findings listed for the
   operator; then decide the internal marker (D-139) and freeze, turning japicmp into a gate. Size: 2 runs plus the
   operator's decisions.
4. **Phase 4**: a JMH source set mirroring `db-esdk-performance-testing/benchmarks` (raw AES, 1 KB to 100 MB,
   concurrency 1-16) on the item encryptor; record a baseline; then fix only what a measurement shows. The JMH
   dependency and the CI job are a decision. Size: 1 run for the harness, more per optimization.
5. **Phase 5**: triage pitest survivors module by module, removing dead code or adding the missing test. Size: 1 run
   per module.
6. **Phase 6**: annotate sel first (its spec is `structured-encryption/`, smaller), then dbesdk by spec file, with the
   duvet skills; the CI job then fails on gaps once a file is complete. Size: 2-4 runs.
7. **Phase 7**: Javadoc on every public type and method (D-173), error-message review, examples into format and lint
   (D-174 revisited). Size: 2 runs.

## Options
- (a) The order above (CDD order: 1, 2, 3, then 4-7).
- (b) Phase 2 and Phase 6 for sel only first, because sel is the smaller, separate library and could reach "done
  through Phase 6" early, then the same for dbesdk.
- (c) Phase 3 first (freeze the API), then 2, because a frozen API makes the later phases' churn smaller.

Recommendation: (a). Phase 2's concurrency and property tests can find real defects, which CDD puts before polish;
Phase 4 and later must wait for Phase 3 anyway (rule 4).
