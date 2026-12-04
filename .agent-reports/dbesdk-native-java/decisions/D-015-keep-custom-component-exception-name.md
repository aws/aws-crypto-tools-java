# D-015: Keep the name `CustomComponentException`
- Status: approved
- Decided: 2026-11-30, by the operator, in an interactive review of the PR #16 error-handling examples
- Recorded: 2026-11-30

## Decision
Operator's words: "Keep CustomComponentException".

The operator had proposed a narrower name such as `BranchKeySupplierFailedException`, on the
condition that the exception has no other use. It has other uses: proposal 4D
(`error-handling/dbesdk-error-handling-design-proposal.md:171`,
`error-handling/proposed-error-api-names.md:38`) uses it for an exception from any
caller-supplied keyring, CMM, branch key ID supplier, partition selector, materials cache or key
store that is neither an MPL exception nor an AWS SDK exception. PR #16 has examples for the
keyring, key store, branch key ID supplier and partition selector cases
(`errorhandling/customcomponent/`).

## Rejected
- A per-component name (`BranchKeySupplierFailedException`): wrong for the other five components.
- `CallerSuppliedComponentException`, `UserCodeException`.

## Still open
Whether the MPL `ClientSupplier` and the DB-ESDK `LegacyDynamoDbEncryptor` belong in the 4D list
was raised the same day and not checked.
