# D-042: The priority order for several failed attempts follows the native Rust MPL
- Status: approved
- Decided: by the operator in chat, 2026-12-08 ("For the fixed priority, follow Rust"), answering
  D-031's open item and run 2026-12-08-1's decision 1 (option (a), keep the Rust order)
- Recorded: 2026-12-09, after run 2026-12-08-1 ended
- Closes: D-031's open item (the order after `ACCESS_DENIED`)

## Decision
When several attempts fail, none is retryable, and they don't share one kind, the thrown kind is the
first of these that any attempt has:

`ACCESS_DENIED`, `RESOURCE_NOT_FOUND`, `THROTTLING`, `NO_RESPONSE`, `SERVICE`, `INVALID_MATERIALS`,
`VERIFICATION_FAILED`, `SECURITY_PROVIDER`, `NO_MATCHING_DATA_KEY`.

A kind not listed comes after every listed one, in the order tried.

## Source
`aws-crypto-tools-rust` `origin/main` `ffed590e` (2026-11-20; not fetched, the host has no SSH key),
`mpl/src/error.rs:370-380` `AGGREGATE_PRIORITY`: `AccessDenied, ResourceNotFound, Throttling,
Dispatch, Service, InvalidMaterials, EncryptionContextMismatch, Cryptographic, NoMatchingDataKey`; an
unlisted kind falls back to the first error's (`shared_or_priority_kind`, `error.rs:346-365`).

Mapping to DB-ESDK kinds: `Dispatch` is `NO_RESPONSE` (D-022); `EncryptionContextMismatch` and
`Cryptographic` are both `VERIFICATION_FAILED` (doc Q16). Rust has no `SECURITY_PROVIDER`; it goes
after `VERIFICATION_FAILED`, as run 2026-12-08-1 built.

## What is built
Run 2026-12-08-1 built exactly this order as `MplFailures.KIND_PRIORITY` (commit 2199ec5), marked
provisional. Its Javadoc's "provisional" wording can now go.

## Unchanged
Doc Q15: which kind several attempts resolve to may change in a minor release. The examples don't
depend on the order (operator, 2026-12-08).
