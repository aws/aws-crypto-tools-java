# DeclareKmsAndSearchFeatures — Behavior Spec (declare the KMS features, D-178, and the search features, D-184)

> Read 2026-12-17 against DB-ESDK `origin/main` `b2ae6f06`, MPL `origin/main` `e22395add`, commons
> `origin/dbesdk-native-java-unverified` `9f7c2ad7` (the ref the conformance workflow uses).

## 0. Scope
Move `aws-kms-mrk`, `aws-kms-rsa`, `aws-kms-hierarchical` (D-178), then `searchable-encryption` and
`beacon-partitions` (D-184) from `unsupportedFeatures` to `supportedFeatures` in `test-server/dbesdk/feature-config.json`.
Afterwards only `legacy-ddbec` (D-179) stays unsupported; the union of both lists stays the 14-feature commons catalog.
One component, two commits, because neither batch's rows can run in CI this run (§3), so separate components would
add only review overhead.

## 1. What already exists (read, not assumed)
- Keyrings: `ItemEncryptorFactory.buildKeyring` builds native MPL `AwsKmsMrkKeyring`, `AwsKmsMrkMultiKeyring`,
  `AwsKmsMrkDiscoveryKeyring`, `AwsKmsRsaKeyring` and `AwsKmsHierarchicalKeyring` from the model. Review 1 found
  that the hierarchical keyring ignored the model's `branchKeyIdSupplier` (`DdbKeyBranchKeyIdSupplier`: route by the
  String value of `routeAttribute` in the item's key), which `wire/EncryptedDataKeyDescriptionTests.
  branchKeyIdSupplierRoutesPerItemBranchKey` uses; the server now builds it as an `ItemBranchKeyIdSupplier` with the
  Dafny Java server's rules (`test-server/java-v3-server` `ItemEncryptorFactory.buildBranchKeyIdSupplier` at DB-ESDK
  b2ae6f06: a missing or non-String route attribute, or an unrouted value, fails the item).
- Search: `BeaconConfigFactory` reads every getter of the generated `SearchConfig`, `BeaconVersion`, `StandardBeacon`,
  `CompoundBeacon`, `VirtualField`, `VirtualPart`, `Constructor`, `ConstructorPart`, `EncryptedPart`, `SignedPart`,
  `BeaconStyle` (and its members), `BeaconKeyStore`, `SingleKeyStore` and `BeaconKeySource` (checked by listing the
  generated getters and grepping `src/main/java` for each); the partition counts are passed through. The
  `GetNumberOfQueries` handler exists (`GetNumberOfQueriesHandler`).
- The commons model's `BeaconKeySource` has only `single`; no row can ask for the multi-tenant key source, so no row
  depends on the commons change `multi: MultiKeyStore` (listed for the operator as before).

## 2. Commons rows that start running (FeatureGate references at 9f7c2ad7)
- `aws-kms-mrk` 7 (`materials/AwsKmsMrkDiscoveryKeyringInteropTests`, `AwsKmsMrkMultiKeyringInteropTests`,
  `MultiRegionKmsKeyringInteropTests`); `aws-kms-rsa` 10 (`materials/KmsRsaKeyringInteropTests`,
  `wire/EncryptedDataKeyDescriptionTests`); `aws-kms-hierarchical` 5 (`materials/HierarchicalKeyringInteropTests`,
  `wire/EncryptedDataKeyDescriptionTests`).
- `searchable-encryption` 81 (`search/CompoundAndVirtualSearchMetadataTests`, `SearchConfigurationValidationTests`,
  `SearchMetadataMaterializationAndRewriteTests`, `SearchMetadataPartitioningTests`, `SearchMetadataStyleSemanticsTests`);
  `beacon-partitions` 12 (`search/GetNumberOfQueriesTests`, `SearchMetadataPartitioningTests`).
- The Dafny `java` server on DB-ESDK main declares `beacon-partitions` unsupported, so the `beacon-partitions` rows run
  only on pairs of the native server with itself, `rust` and `net`.

## 3. Why no row result this run
Every one of these rows needs live AWS (KMS keys, the branch key store table). The conformance workflow for
6a86fd76 (run 50170208405) failed before any test: commons `server-config.json` points the Dafny entries at DB-ESDK
branch `huaye/dbesdk-test-server-edk-description`, which is gone, and DB-ESDK main's server configs lack
`edk-description`. The workflow launches every server, so no narrowing in this repository avoids it
(ConformanceLanguagesInput, reverted). Locally there are no credentials for the test account (370957321024).

Declaring before a row run follows the assignment for this run, which says for U1 and U2: "declare the features in
`feature-config.json`, keep `supportedFeatures` + `unsupportedFeatures` equal to the commons Feature_Catalog, push,
and use the conformance workflow (CI has the AWS credentials through OIDC) to run their rows", and to undeclare a
feature whose rows still fail after the fixes. The rows run once commons can launch every server again.

## 4. Non-goals
`legacy-ddbec` (D-179); the multi-tenant key source in the test server (needs the commons model change).
