# D108-UndecoratedAwsMessage (D-108; run 2026-12-12-1 decision 7)

Native-MPL message text only; no Dafny behavior changes. Dafny MPL origin/main 9a450ab61 (no `.dfy` or `.smithy`
change since dab800a2): the Dafny-era Java wraps a KMS SDK exception with `nativeValue.getMessage()`
(`ComAmazonawsKms/runtimes/java/src/main/smithy-generated/.../kms/internaldafny/ToDafny.java` 3989-3992), the SDK's
decorated text. Exact message text is not a parity requirement (dbesdk-java-api-conventions §5); the error kind, the
cause, the service, the resource, the error code and the request ID are unchanged.

## Why
AWS SDK 2.31.48 `AwsServiceException.getMessage()` (aws-core sources, lines 63-84) returns the raw message (or, when it
is null, `awsErrorDetails().errorMessage()`) followed by `(Service: <name>, Status Code: <n>, Request ID: <id>)` and, when
set, `(SDK Attempt Count: <n>)`. `MaterialProvidersException.getMessage()` then appends the service, resource, error
code and request ID again, so the request ID appeared twice.

## Behavior
- `AwsErrors.from(e, service, resource)` with an `AwsServiceException` builds the library exception with:
  1. `e.awsErrorDetails().errorMessage()` when the details are non-null and their message is not blank (every character `Character.isWhitespace`, as utils 2.31.48
     `StringUtils.isBlank` 185-190, which the SDK uses for this choice; the JSON
     unmarshaller sets an empty `errorMessage` for `"message": ""` and then a raw message `Service returned error code
     <code>`; aws-json-protocol 2.31.48 `AwsJsonProtocolErrorUnmarshaller` 86-91, 121-131, per review -1);
  2. otherwise `e.rawMessage()` (`SdkException.rawMessage()`, public: the message without the SDK's diagnostics, which
     the SDK itself uses first);
  3. which may be null; the library exception's `getMessage()` is then its suffix alone (unchanged behavior of
     `MaterialProvidersException.getMessage()` for a null message).
- For any other `SdkException` (a client-side or transport failure, no `awsErrorDetails`) the message stays
  `e.getMessage()`: it carries no service diagnostics, so nothing is doubled.
- The SDK exception stays the cause, so `getCause().getMessage()` still has the SDK's full text, including the status
  code and attempt count that the library's suffix doesn't repeat.

## Tests that pinned the doubled text
`mpl/.../internal/AwsErrorsTest.errorCodes` (76), `mpl/.../oldapi/materialproviders/KmsKeyringsNativeApiTest` (98),
`mpl/.../keystore/DynamoDbKeyStoreTest.failureKinds` (257): each built the expected text from `cause.getMessage()`.

## Discovery checklist
- [x] Dafny source read for the message the Dafny-era MPL gives (generated `ToDafny`, above).
- [x] SDK source read for the decorated and raw messages (aws-core and sdk-core 2.31.48 sources jars).
- [x] Every caller of `AwsErrors.from` listed (`git grep -n "AwsErrors.from" -- mpl`: `KmsDataKeys`, `KeyStoreKms`,
      `KeyStoreTable`, `AwsKmsEcdhKeyring`, `AwsKmsHierarchicalKeyring`, `AwsKmsRsaKeyring`); none reads the message.
- [x] No design decision open: D-108 approved.
