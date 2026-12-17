# DeclareRawRsaRequiredEc — Behavior Spec (declare `raw-rsa` and `required-encryption-context-cmm`, D-177)

> Read 2026-12-17 against DB-ESDK `origin/main` `b2ae6f06`, MPL `origin/main` `e22395add`, commons
> `origin/dbesdk-native-java-unverified` `9f7c2ad7` (the ref the conformance workflow uses) and `origin/main` `060747b9`.

## 0. Scope
Move `raw-rsa` and `required-encryption-context-cmm` from `unsupportedFeatures` to `supportedFeatures` in
`test-server/dbesdk/feature-config.json`, so the commons rows gated on them run against the native server in the
branch's conformance workflow (`.github/workflows/dbesdk-native-conformance.yml`, commons reusable workflow with OIDC KMS
credentials). No library code is planned; a red row is triaged against Dafny first.

## 1. What already exists (read, not assumed)
- Native MPL `RawRsaKeyring` and `RequiredEncryptionContextCryptographicMaterialsManager`
  (`mpl/src/main/java/software/amazon/cryptography/materialproviders/`).
- The server builds both from the model: `ItemEncryptorFactory.buildKeyring` (`rawRsa` branch) and `buildCmm`
  (`requiredEncryptionContext` branch).
- The library wraps the configured CMM in a Required Encryption Context CMM over the version-2 keys
  (`ContextOverlapInternal.md` §4: one wrap over the union, Dafny wraps twice; read as equivalent, not tested).

## 2. Commons rows that start running
- `raw-rsa`: `wire/EncryptedDataKeyDescriptionTests` (raw-RSA header and item variants) and
  `materials/RawRsaKeyringInteropTests` (the latter already ran: it gates only on paddings, the U4 gap).
- `required-encryption-context-cmm`: `materials/RequiredEncryptionContextCmmInteropTests` (4 tests; an AWS KMS keyring).
Each runs once per server pair with the native server on one leg (`focus: java-native`).

## 3. Dafny behavior the rows check
- Raw RSA: MPL `Keyrings/RawRSAKeyring.dfy` (OAEP padding schemes, PEM keys). EDK description of a raw RSA data
  key: its provider ID does not start with `aws-kms`, so `keyProviderInfo`, `branchKeyId` and `branchKeyVersion` are
  empty (`EncryptedDataKeyDescription.md` §2).
- Required EC CMM: MPL `CMMs/RequiredEncryptionContextCMM.dfy`: encrypt fails unless every required key is in the
  context; decrypt fails unless the reproduced context holds every required key, and the keys are added to the
  materials' required keys.

## 4. Non-goals
`aws-kms-*` (D-178, next component), `legacy-ddbec` (D-179), `searchable-encryption` and `beacon-partitions` (O-032).
