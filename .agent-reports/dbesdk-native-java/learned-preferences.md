# Learned Preferences & Conventions

Earlier entries did not survive on this branch; rebuilt 2026-11-27 from the operator's assignment
for run 2026-11-27-1.

## Preferences

- **Bring the branch up to date by merging, never rebasing.** The operator asked for `origin/main`
  and `origin/dbesdk-native-java-error-handling-examples` to be merged into
  `dbesdk-native-java-unverified`, with "Never rebase or force anything", because other worktrees
  and the remote share these branches and a rewrite would orphan their commits.
- **Dafny versions on the test servers and the test classpath are the operator's to change.** The
  native server and `dbesdk` tests use Dafny DB-ESDK 3.8.1 and MPL 1.10.1 (2026-11-27). Report the
  versions in each run report; don't bump them, because the operator is reworking that code.

- **Never build a public bridge, registry or "not public API" class to hide a getter or reach
  across packages.** The operator, 2026-12-01, on `internal.ConfigAccess`: "ConfigAccess should be
  removed. It should never exist in the first place." Java can't hide a member from customers that
  another package of the library can call, so such a class is public API with a misleading name. If
  a decision seems to need one, stop and ask the operator with the options instead of building it.

## Conventions

- **Worktrees.** The agent's `aws-crypto-tools-java` worktree for `dbesdk-native-java-unverified`
  is `/local/home/huaye/github/ct-java-se-exceptions`. The operator's checkout,
  `/local/home/huaye/github/aws-crypto-tools-java`, is often on another branch with work in
  progress, so never switch, edit, stash or commit there. For commons, use a worktree at
  `origin/main` (`/local/home/huaye/github/aws-crypto-tools-commons-main`), because the operator's
  commons checkout is usually on a feature branch.
- **Examples live in `dbesdk/examples/`**, taken from `dbesdk-native-java-error-handling-examples`
  (the operator's branch). They are the usage reference for rule 11 and use the D-004 exception
  names.
