# MplKeyStoreSdkErrors (D-068)

The native MPL hierarchical keyring converts an AWS SDK exception that its key store lets through.
MPL origin/main dab800a2a (fetched 2026-12-10, run 2026-12-10-4).

## 1. Dafny has no such case
In Dafny the hierarchical keyring's key store is a `KeyStoreReference` (`AwsCryptographicMaterialProviders/dafny/
AwsCryptographicMaterialProviders/Model/key-store.smithy:10`, used at `keyrings.smithy:336`), which is not
`@extendable` (`git grep @extendable` over the MPL models lists only cmms.smithy:11, keyrings.smithy:11, 298 and
kms.smithy:37). A customer can't supply a key store in Dafny, so there is no Dafny behavior to keep. The native MPL
takes any `keystore.KeyStore`, which a caller can implement.

## 2. Rule
In `AwsKmsHierarchicalKeyring.branchKey`, a key store read (`getActiveBranchKey` on encrypt, `getBranchKeyVersion` on
decrypt) that throws an AWS SDK exception (`SdkException`) becomes `AwsErrors.from(e, null, BranchKeyResource.of(id))`:
the MPL kind the MPL's own key store gives that AWS error (`ResourceNotFoundException` for DynamoDB
"ResourceNotFoundException", throttling, access denied, ...), cause the SDK exception, resource the branch key, no
service. On encrypt it is thrown; on decrypt it is that encrypted data key's attempt in the keyring's
`NoMatchingDataKeyException`. The MPL's own `DynamoDbKeyStore` converts the `SdkException`s of its AWS calls (`catch (SdkException` in
`internal/keystore/KeyStoreTable.java:96`, `KeyStoreKms.java:106, 167, 212`, `KeyStoreOperations.java:142`), so in
practice the catch sees a caller's key store; I did not prove that no other path leaks one.
Anything else a caller's key store throws passes unchanged (only the caller knows what it means).

## 3. Non-goals, listed for the MPL owners
A non-AWS exception from a caller's key store, cache or client supplier inside an MPL keyring passes raw; on encrypt
it reaches the DB-ESDK caller unconverted, because StructuredEncryption catches only MPL exceptions. The cache read and
put in `branchKey` are not converted either.

## 4. Source pointers
`mpl/src/main/java/.../keyrings/AwsKmsHierarchicalKeyring.java` `onEncrypt`, `decrypt`, `branchKey`;
`internal/AwsErrors.from` (lines 120-140); MPL model files above.
