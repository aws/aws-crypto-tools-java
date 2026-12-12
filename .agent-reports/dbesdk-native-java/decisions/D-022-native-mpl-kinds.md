# D-022: Native MPL kinds split and renamed (extends D-013's authorization to write mpl/)
- Status: approved; its MPL kinds superseded by D-095 (main's ErrorKind, 2026-12-11)
- Decided: 2026-11-30 to 2026-12-03 (decision 12), by the operator
- Recorded: 2026-12-04, run 2026-12-04-2 (from that run's assignment)

## Decision
From the assignment (item 7): split `CryptographicException` into `VerificationFailedException` and
`SecurityProviderException`; rename `DispatchException` to `NoResponseException`; add
`IncorrectDataKeyException` for "this data key is for another key"; nullable accessors; keep public
constructors; `Resource` sealed; `KmsKeyResource.keyId()` instead of `arn()`; `KeyringResource`
unchanged. The MPL owners may decide differently later; then the code follows.
