# D-005: Build against the Dafny-compiled MPL for now
- Status: superseded by D-009 (2026-11-27, run 2026-11-27-6)
- Decided: 2026-10-27 (recorded as "DECIDED" in the planning records)
- Recorded here: 2026-11-27, run 2026-11-27-1

## Decision
The native DB-ESDK compiles against the published Dafny-compiled MPL
(`software.amazon.cryptography:aws-cryptographic-material-providers`, `materialProvidersVersion` in
`dbesdk/gradle.properties`) until native MPL on `aws-crypto-tools-java` `main` provides what it
needs (rule 12).

## Sources
- `../planning/mpl-isolation-rewrite-plan.md`: "**DECIDED 2026-10-27: Dafny MPL now (O1).**" and
  "- **O1 (MPL target) — DECIDED 2026-10-27: Dafny MPL now.**"
- `../planning/mpl-bridge-P0-record.md`, "Confirmed decisions": "- **O1 — Dafny MPL now.**"

## Current consequence (2026-11-27)
Native MPL on `main` (4d06531) is a build scaffold with no `src/main`. It uses the same coordinates
as the Dafny MPL, so `dbesdk` cannot join the root composite build while it uses the Dafny MPL
(47a855f, `settings.gradle.kts`).

## Superseded (2026-11-27, run 2026-11-27-6)
The operator replaced this decision with D-008 (no Dafny-compiled code in the native APIs or the
test-runner setup) and D-009 (native MPL from the MPL working branch). Run 2026-11-27-6 switched
`structured-encryption/`, `dbesdk/` and `test-server/dbesdk/` to the in-repo `mpl/` build
(`includeBuild("../mpl")`, coordinates `software.amazon.cryptography:aws-cryptographic-material-providers:2.0.0-SNAPSHOT`).
The Dafny-compiled MPL and DB-ESDK remain only as an isolated test oracle for
`CrossDecryptParityTest` (the `dafnyOracle` configuration in `structured-encryption/build.gradle.kts`),
loaded in their own class loader because they declare the native MPL's class names.


## Note (2026-11-28, run 2026-11-28-2)
This branch's in-repo `mpl/` now carries MPL changes of its own on top of the merged MPL heads: the
error metadata that D-013 authorizes (`Service`, `Resource`, `KmsKeyResource`, `BranchKeyResource`,
`KeyStoreTableResource`, `KeyringResource`, and `service()`/`resource()`/`awsErrorCode()`/`requestId()`
on `MaterialProvidersException`; commits e39cf25 and 89fbf86). They are offered to the MPL owners in
`../planning/mpl-error-metadata-proposal.md`. When `mpl-native-java-unverified` or an MPL PR is merged
in again, keep these unless the MPL owners replaced them.
