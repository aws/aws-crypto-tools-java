# D-013: MPL error metadata types live in native MPL; DB-ESDK-detected resources stay in DB-ESDK
- Status: approved
- Decided: 2026-11-28, by the operator, in the assignment for run 2026-11-28-2 (step 0)
- Recorded: 2026-11-28, run 2026-11-28-2

## Decision
Operator's words: "Resources and services that native MPL detects are MPL types; resources the
DB-ESDK detects stay in the DB-ESDK (as `EncryptedTableResource` does). The operator authorizes
adding the MPL types to the native MPL copy in this branch, the in-repo `mpl/` project: this is the
one exception to 'never write MPL functionality' (rule 12), for exactly these types."

- Add to `software.amazon.cryptography.materialproviders.exceptions`, in native MPL's existing
  style (`ErrorKind`, `kind()`, `isRetryable()`, constructors): `Service` (at least KMS and
  DynamoDB) and the resource types `KmsKeyResource`, `BranchKeyResource`,
  `KeyStoreTableResource`, `KeyringResource`, shaped as the PR #16 error-handling examples use them.
- Add the accessors the examples call on MPL exceptions (`resource()`, `service()`,
  `awsErrorCode()`, and any others they use), populated at every native MPL throw site that knows
  the value; where a site can't know a value, leave it empty and say so in Javadoc.
- Write `planning/mpl-error-metadata-proposal.md` for the native MPL owners.

## Scope
Only these types and accessors. Every other MPL gap is still recorded for the operator, not
written in this branch (rule 12, D-009).
