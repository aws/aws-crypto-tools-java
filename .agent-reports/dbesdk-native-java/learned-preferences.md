# Learned Preferences & Conventions

Earlier entries did not survive on this branch; rebuilt 2026-11-27 from the operator's assignment
for run 2026-11-27-1.

## Preferences

- **Bring the branch up to date by merging origin/main, never rebasing, and never merge an examples
  branch.** The operator (2026-12-04, D-026): "Those examples commits should not be on the
  unverified branch"; examples come only from origin/main, plus PR #16's `ManipulationUtils.java`.
  "Never rebase or force anything" still holds, because other worktrees share these branches.
- **Dafny versions on the test servers and the test classpath are the operator's to change.** The
  native server and `dbesdk` tests use Dafny DB-ESDK 3.8.1 and MPL 1.10.1 (2026-11-27). Report the
  versions in each run report; don't bump them, because the operator is reworking that code.

- **Never build a public bridge, registry or "not public API" class to hide a getter or reach
  across packages.** The operator, 2026-12-01, on `internal.ConfigAccess`: "ConfigAccess should be
  removed. It should never exist in the first place." Java can't hide a member from customers that
  another package of the library can call, so such a class is public API with a misleading name. If
  a decision seems to need one, stop and ask the operator with the options instead of building it.

## Conventions

- **A new branch means a branch in the operator's checkout, not a new folder.** On 2026-12-09 the
  operator asked for a skeleton branch and the agent made it in a new worktree,
  `aws-crypto-tools-java-skeleton`. The operator: "I don't want a second folder. I want a new working
  branch." When asked for a new branch, check that `/local/home/huaye/github/aws-crypto-tools-java` is
  clean and switch it to the branch; if it has uncommitted changes, ask before touching it.
- **Worktrees.** The agent's `aws-crypto-tools-java` worktree for `dbesdk-native-java-unverified`
  is `/local/home/huaye/github/ct-java-se-exceptions`. The operator's checkout,
  `/local/home/huaye/github/aws-crypto-tools-java`, is often on another branch with work in
  progress, so never switch, edit, stash or commit there. For commons, use a worktree at
  `origin/main` (`/local/home/huaye/github/aws-crypto-tools-commons-main`), because the operator's
  commons checkout is usually on a feature branch.
- **Examples live in `dbesdk/examples/`**, taken from origin/main (D-026), plus PR #16's
  `ManipulationUtils.java`. PR #16's `errorhandling/` examples define the error-handling API but are
  compiled only in a scratch copy outside the repository. They use the D-004 exception names.

## Do not fail silently
Operator, 2026-12-04: "Sure. Do not fail silently." Where the native code would skip, ignore or swallow
something Dafny rejects, fail with an exception that says what to change (D-053).

## Names are full words
Operator, 2026-12-04: "make sure there is no shorthanded names like loc. The code should be idiomatic,
consistent, and easy to read." No abbreviated identifiers (D-059).

## Shipped code cites sources, not decision IDs
No comment, Javadoc or message names a D-, O- or HF- ID: a reader on main cannot look it up (D-050).
