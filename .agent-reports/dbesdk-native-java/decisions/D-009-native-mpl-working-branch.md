# D-009: Use the native MPL from the MPL working branch, with a merge precedence
- Status: approved
- Decided: 2026-11-27, by the operator, in the assignment for run 2026-11-27-6 (precedence
  corrected by the operator after stopping run 2026-11-27-5)
- Recorded: 2026-11-27, run 2026-11-27-6
- Supersedes: D-005 (Dafny-compiled MPL for now)

## Decision
Operator's words: "Use the native MPL from the MPL working branch, even where its API doesn't match
yet; it will keep getting updates from that branch."

- Merge `origin/mpl-native-java-unverified` and every open MPL pull request's branch into
  `dbesdk-native-java-unverified` (not `shbikram/mpl-api-review-code`, #14, "do not merge").
- When MPL sources disagree: `origin/main` first, then an open MPL PR's branch (newer and more
  reviewed than the work branch), then `mpl-native-java-unverified`.
- Build `dbesdk/` and `structured-encryption/` against the in-repo `mpl/` project. Where the native
  MPL API differs, adapt the DB-ESDK side. Never write or stub MPL functionality in DB-ESDK; when
  native MPL lacks something, record the gap and take the dependent feature out of the test
  server's `supportedFeatures`.
- Record the PR head SHAs merged in each run report, so later updates merge the same way.


## Note (2026-11-28, run 2026-11-28-2)
This branch's in-repo `mpl/` now carries MPL changes of its own on top of the merged MPL heads: the
error metadata that D-013 authorizes (`Service`, `Resource`, `KmsKeyResource`, `BranchKeyResource`,
`KeyStoreTableResource`, `KeyringResource`, and `service()`/`resource()`/`awsErrorCode()`/`requestId()`
on `MaterialProvidersException`; commits e39cf25 and 89fbf86). They are offered to the MPL owners in
`../planning/mpl-error-metadata-proposal.md`. When `mpl-native-java-unverified` or an MPL PR is merged
in again, keep these unless the MPL owners replaced them.
