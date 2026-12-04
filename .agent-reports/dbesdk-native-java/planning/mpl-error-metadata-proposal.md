# Proposal for the native MPL owners: error metadata on MPL exceptions

- From: the dbesdk native Java agent, run 2026-11-28-2, under operator decision D-013.
- Where: `aws-crypto-tools-java` branch `dbesdk-native-java-unverified`, in-repo `mpl/` project.
  This is the only MPL functionality written on the DB-ESDK branch; take it into
  `mpl-native-java-unverified`, or ask for changes, and the DB-ESDK branch will merge yours back.
- Commit: see "Commits" at the end.

## Why

The DB-ESDK error-handling examples (operator's branch `dbesdk-native-java-error-handling-examples`,
PR #16) decide what to do about a failure from which AWS service answered, which resource it is
about, and AWS's error code. The DB-ESDK copies those details from the MPL exception it wraps, so the
MPL has to carry them. Each `TODO(native MPL error handling)` in the examples marks the gap:

| Example (path under `dbesdk/examples/src/main/java/.../examples/`) | What it reads |
|---|---|
| `errorhandling/FailureHandler.java` 21-24 (imports), 205-219, 229-262, 288-320 | `resource() instanceof KmsKeyResource` (`arn()`, `region()`), `KeyStoreTableResource` (`name()`), `BranchKeyResource` (`id()`); `service()` compared with `Service.DYNAMODB` / `Service.KMS`; `awsErrorCode()` null or `"InvalidCiphertextException"`; `requestId()` |
| `errorhandling/awsservice/KeyNotFoundExample.java` 17-18, 161-164, 183-186 | `BranchKeyResource.id()` for a missing branch key, `KmsKeyResource.arn()` for a missing KMS key |
| `errorhandling/customcomponent/CustomKeyStoreErrorsExample.java` 19, 214-219 | `BranchKeyResource.id()` and `awsErrorCode()` when a custom key store's AWS call fails |
| `errorhandling/customcomponent/CustomKeyringErrorsExample.java` 22, 157-160 | `KeyringResource.name()` for the keyring that throttled |
| `ManipulationUtils.java` 12, 69-71 | `service() == Service.KMS` and `awsErrorCode()` `"InvalidCiphertextException"` |

Those examples read the values on DB-ESDK exceptions; the DB-ESDK copies them from the MPL cause.

## New types (`software.amazon.cryptography.materialproviders.exceptions`)

| Type | Shape | Notes |
|---|---|---|
| `Service` | enum `KMS`, `DYNAMODB` | "more may be added; a switch needs a default", as `ErrorKind` says |
| `Resource` | `interface Resource extends Serializable {}` | Supertype for `resource()`. Not in the examples; an interface so the DB-ESDK's `EncryptedTableResource` can implement it. Open: the name, and whether it should be closed |
| `KmsKeyResource` | `of(String keyIdentifier)`, `arn()`, `region()` | `arn()` is the identifier as passed to KMS (a key or alias ARN, or a bare key ID / alias name; the examples' comment allows the non-ARN cases). `region()` is the ARN's Region, null for a non-ARN. `equals` on `arn()` |
| `BranchKeyResource` | `of(String branchKeyId)`, `id()` | |
| `KeyStoreTableResource` | `of(String tableName)`, `name()` | the table name as configured |
| `KeyringResource` | `of(String name)`, `name()` | The MPL fills it with the keyring's class name, because `Keyring` has no name. Open: a better name source |

All are final, immutable, with `equals`/`hashCode`/`toString`, serializable (they are fields of a
serializable exception).

## New accessors on `MaterialProvidersException`

| Accessor | Value | Null when |
|---|---|---|
| `Service service()` | the service that failed or answered | the failure didn't come from an AWS call; or a caller's component built the exception without one |
| `Resource resource()` | what the failure is about | the throw site doesn't know one |
| `String awsErrorCode()` | `awsErrorDetails().errorCode()` of the cause, when the cause is an `AwsServiceException` | no AWS SDK service exception is the direct cause, including a service answer that failed validation |
| `String requestId()` | `requestId()` of that cause | as above |

Nullable rather than `Optional`, matching `AwsServiceException.awsErrorDetails()` /
`SdkServiceException.requestId()` (AWS SDK for Java v2 2.31.0, `aws-core` sources jar,
`AwsServiceException.java` line 58 and its null checks at 66 and 103) and the examples, which test
`== null`. This is a choice for you to confirm: the MPL's builders use `Optional` for optional
settings (`AwsKmsHierarchicalKeyring.cache()`, `partitionId()`).

Every subclass except `NoMatchingDataKeyException` gets a public constructor
`(String message, Throwable cause, Service service, Resource resource)`; the existing two
constructors are unchanged and leave both null. `awsErrorCode()` and `requestId()` are derived from
the cause, so they need no constructor parameter. `NoMatchingDataKeyException` aggregates several
failures and has no single resource; read each of its `failures()`.

`internal.AwsErrors.from(SdkException)` became `from(SdkException, Service, Resource)`.

## Throw sites that set the values

| Site | `service()` | `resource()` |
|---|---|---|
| `internal/KmsDataKeys.java`: GenerateDataKey, Encrypt, Decrypt failures (`AwsErrors.from`) and invalid responses (`ServiceException`) | KMS | `KmsKeyResource` of the keyring's key ID |
| `keyrings/AwsKmsEcdhKeyring.java`: DeriveSharedSecret, GetPublicKey | KMS | `KmsKeyResource` of the configured identifier |
| `keyrings/AwsKmsRsaKeyring.java`: Decrypt failure, invalid response, digest length, digest mismatch | KMS | `KmsKeyResource` of `kmsKeyId` |
| `internal/keystore/KeyStoreKms.java`: GenerateDataKeyWithoutPlaintext, ReEncrypt, Decrypt and their invalid responses | KMS | `KmsKeyResource` of the key the call used |
| `internal/keystore/KeyStoreTable.java`: DescribeTable, CreateTable, GetItem, TransactWriteItems | DYNAMODB | `KeyStoreTableResource` |
| `KeyStoreTable.get`: no item (`ResourceNotFoundException`), invalid item (`InvalidMaterialsException`) | DYNAMODB | `BranchKeyResource` |
| `internal/keystore/KeyStoreOperations.createKeyStore`: table ARN mismatch | DYNAMODB | `KeyStoreTableResource` |
| `keyrings/AwsKmsHierarchicalKeyring.java`: EDK too short, unwrap length, unwrap AES-GCM failure | null | `BranchKeyResource` |
| `keyrings/MultiKeyring.java`: a child keyring's `onEncrypt` failed (`InvalidMaterialsException`) | null | `KeyringResource` of the child's class name |

Not set, and why:
- The hierarchical keyring doesn't wrap its key store's exceptions, so a `DynamoDbKeyStore` failure
  carries the key store's own values, and a custom key store's exception propagates unchanged (the
  package Javadoc's rule). `CustomKeyStoreErrorsExample` expects `BranchKeyResource` on a custom key
  store's AWS failure; that would need the hierarchical keyring (or the DB-ESDK) to wrap it. Open.
- A customer keyring's own exception isn't wrapped by the MPL either, so `KeyringResource` on the
  example's throttling keyring has to come from the DB-ESDK. The only MPL wrap is the multi keyring's.
- Client construction failures (`KeyStoreOperations.build`, `DefaultClientSupplier`): no AWS call was made.
- `StormTracker`'s `ThrottlingException`: no service or resource.

## Tests

`mpl/src/test/java/.../exceptions/ErrorMetadataTest.java` (against the in-repo fake KMS and
DynamoDB) pins the accessors at the KMS keyring (an AWS error and an invalid answer), the key
store's DynamoDB and KMS calls, a missing branch key through the hierarchical keyring, the multi
keyring's child failure, the KMS keyring's decrypt, key creation's KMS and DynamoDB calls, the
direct-cause rule, and `KmsKeyResource.region()`. `AwsErrorsTest` checks that every kind carries the
service, resource and error code it is given. Mutation probes are recorded in the DB-ESDK trust ledger.

## Commits
- e39cf25 `feat(mpl): name the AWS service and resource on MPL exceptions`
- 89fbf86 `fix(mpl): review follow-ups for the MPL error metadata` (RSA digest mismatch names its key; Javadoc; more tests)

Independent review: `reviews/MplErrorMetadata-1-independent.md` (0 blocking, 17 non-blocking; the open points below come from it).

## Open points for the MPL owners
- `Resource`: name, and open interface vs closed set.
- Nullable accessors (as SDK exceptions) vs `Optional` (as MPL builders); `KmsKeyResource.region()` likewise.
- 4-argument constructors vs an SDK-style exception builder.
- `KeyringResource` names a keyring by class name, which can't tell two children of one class apart.
- `KmsKeyResource.arn()` can hold an alias or key ID; the SDK calls this value `keyId`.
- A multi keyring's wrapper names the child (`KeyringResource`) but not the child's service or AWS error code; the DB-ESDK must read the cause for those, or the wrapper could inherit them.
- `KeyStoreTable`'s no-item and invalid-item failures say `Service.DYNAMODB` with no AWS error code, which the FailureHandler example reads as "DynamoDB returned a mismatched response".
- Not set: `EcdhEdkWrapping.derive`'s KDF input check (shared by raw and KMS ECDH, so it doesn't know a KMS key).
