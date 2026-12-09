# D-043: Several failed attempts keep a detail only when every attempt has the same one; only the all-failed rule applies
- Status: approved
- Decided: by the operator in chat, 2026-12-08 ("Rust also says service/resource are kept only where
  every attempt agrees, Java should say the same"; "look into Rust's allFailed vs anyFailed")
- Recorded: 2026-12-09, after run 2026-12-08-1 ended
- Amends: D-031 and run 2026-12-08-1's build of run 2026-12-04-2's decision 6 ("details and retry kind
  come from the deciding attempt")

## Decision
For an exception that reports several failed attempts:
- `service()`, `resource()`, `errorCode()`, `requestId()` and `NoMatchingDataKeyException.encryptedDataKeys()`
  return a value only when every attempt has the same value; otherwise they are empty.
- `retryKind()` stays the deciding attempt's, as in Rust.

Rust source (`ffed590e`): `ErrorData::shared_remote` (`mpl/src/error/generated.rs:204-222`) keeps
service, resource, code and request ID only when all collected errors agree; `collect` (`:615-640`)
does the same for the reason, the metadata and a no-matching-data-key error's data keys.

## All-failed, not any-failed
Rust has two collections (`prim/src/error.rs:459-471`): `AllFailed`, attempts at one goal where one
success was enough (retryable if any attempt is), and `AnyFailed`, steps that all had to succeed (not
retryable if any step is permanent). Rust's own code builds only `all_failed`
(`raw_aes_keyring.rs:513,526`, `hierarchical_keyring.rs:798`); `any_failed` is offered to
custom-keyring authors (`mpl/src/keyring/mod.rs:70`).

The DB-ESDK has no any-failed path without making calls Dafny doesn't make: DB-ESDK Dafny builds no
`CollectionOfErrors`; the MPL multi keyring stops at the first failing keyring on encrypt
(`MultiKeyring.dfy:246,295`, MPL `dab800a2a`); Query and BatchGetItem stop at the first item that
fails (`QueryTransform.dfy:91-92`, `BatchGetItemTransform.dfy:63`, DB-ESDK `2c5c6d2e`). So only the
all-failed rule (D-031, D-042) applies. An any-failed constructor for custom keyrings would be native
MPL API (constraint 12); neither native MPL branch has one.

## Library follow-up
`MplFailures.decryptMaterialsFailure` copies the deciding attempt's service and resource; change it
to the shared rule.

## No all-failed or any-failed marker (operator, 2026-12-09)
The DB-ESDK has no counterpart of Rust's `collection()` (`AllFailed`, `AnyFailed`). Every DB-ESDK
collection of attempts is all-failed, so a marker would tell a caller nothing that a non-empty
`failures()` doesn't. Revisit only if native MPL adds `allFailed` and `anyFailed` for custom keyrings.
