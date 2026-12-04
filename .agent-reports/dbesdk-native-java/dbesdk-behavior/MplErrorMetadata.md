# MplErrorMetadata: service and resource on native MPL exceptions (D-013)

Not a Dafny port: the Dafny MPL surfaces the AWS SDK exception itself (or `OpaqueError`), so there is
no Dafny behavior to match beyond keeping every exception kind and message unchanged. The design,
every throw site, and the open points are in `../planning/mpl-error-metadata-proposal.md`.

## Invariants
- No exception kind, message, or cause changes; only `service()`, `resource()`, `awsErrorCode()`,
  `requestId()` are added. The existing two constructors of each kind leave them null.
- `awsErrorCode()` and `requestId()` come only from a direct `AwsServiceException` cause.
- `NoMatchingDataKeyException` has none of its own; its `failures()` carry theirs.
