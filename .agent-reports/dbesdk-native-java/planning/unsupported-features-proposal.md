# Proposal: the six features the native server declares unsupported

- Status: open (run 2026-12-17-2; no code)
- Read from: `test-server/dbesdk/feature-config.json` and `test-server/dbesdk/src/main/java/.../config/ItemEncryptorFactory.java`
  at the branch tip of run 2026-12-17-2; native MPL `mpl/src/main/java/software/amazon/cryptography/materialproviders/`;
  commons `origin/main` 060747b9 (fetched 2026-12-17) with `git show`/`git grep`; DB-ESDK origin/main b2ae6f06.
- Rows: the commons tests that call `FeatureGate.require(Set.of("<feature>"), ...)`. Each test runs once per
  server pair (or per server for single-target tests), so the number of results is these tests times the pairs the
  orchestrator builds. None of these rows has run against the native server. `make orchestrate` was not run (commons
  main registers no `java-native` server, and this run had no AWS credentials).

## Per feature

| Feature | Library (native) | Server wiring today | Commons tests gated | Needs AWS |
|---|---|---|---|---|
| `raw-rsa` | `RawRsaKeyring` in native MPL | `ItemEncryptorFactory` builds it (lines 331-344) | `wire/EncryptedDataKeyDescriptionTests` 2 (`rawRsaHeaderVariantDescribesEdk`, `rawRsaItemVariantDescribesEdk`). `materials/RawRsaKeyringInteropTests` 2 more, but they call only `requireRawRsaPaddings`, not `require("raw-rsa")` (lines 93, 110), so they already run against any server that declares no padding list (see Commons gap below) | no (offline PEM pair) |
| `aws-kms-mrk` | `AwsKmsMrkKeyring`, `AwsKmsMrkMultiKeyring`, `AwsKmsMrkDiscoveryKeyring`, `AwsKmsMrkDiscoveryMultiKeyring` | built (lines 369-411) | `AwsKmsMrkDiscoveryKeyringInteropTests` 2, `AwsKmsMrkMultiKeyringInteropTests` 2, `MultiRegionKmsKeyringInteropTests` 3: 7 | yes (KMS, two regions) |
| `aws-kms-rsa` | `AwsKmsRsaKeyring` | built (line 409); fetches the public key with `kms:GetPublicKey` when none is inline | `KmsRsaKeyringInteropTests` 2, `EncryptedDataKeyDescriptionTests` 4: 6 | yes |
| `aws-kms-hierarchical` | `AwsKmsHierarchicalKeyring`, `DynamoDbKeyStore` | built | `HierarchicalKeyringInteropTests` 2, `EncryptedDataKeyDescriptionTests` 3: 5 | yes (KMS and the key store table) |
| `required-encryption-context-cmm` | `RequiredEncryptionContextCryptographicMaterialsManager` | built (lines 284-289) | `RequiredEncryptionContextCmmInteropTests` 4 | yes (the tests' keyring is AWS KMS, lines 81-83) |
| `legacy-ddbec` | missing: no legacy override in `DynamoDbItemEncryptor` or the table config; `ItemEncryptorConfig`'s Javadoc lists the legacy override as out of scope | the factory rejects a `legacyOverride` (`NativeItemEncryptorClient` Javadoc line 12) | `LegacyDdbecCompatibilityTests` 4 | no for the frozen-vector read; the write rows need the legacy encryptor |

So five of the six are "the library already has it, the server just doesn't declare it": every keyring and the CMM
exist in native MPL, and the server already builds each from the model. What none of them has is a run against the
commons rows. `legacy-ddbec` is the one the library lacks.

## What declaring each would take
1. Move the feature to `supportedFeatures` in `test-server/dbesdk/feature-config.json` (one line each).
2. Run the gated rows against the native server before trusting them: from a commons worktree on the branch that
   registers `java-native` (`dbesdk-native-java-unverified`), `make orchestrate TESTS=<class>` per class above, with
   AWS credentials for the four KMS features. Triage every red row against Dafny (rule 6), ledger and probe the
   rows that matter.
3. The pre-push conformance run then covers them for good.

Risk: low for `raw-rsa` (offline, MPL code exists and has its own tests); medium for the KMS ones (live KMS, MRK
replica keys in two regions, and the hierarchical key store's table, which the CI role may not reach); medium for
`required-encryption-context-cmm` (the native StructuredEncryption wraps the CMM once over every base and version-2 key,
where Dafny's item encryptor and StructuredEncryption wrap it twice; the run 2026-12-17-2 behavior spec
`ContextOverlapInternal.md` §4 argues they are equivalent, but that is not tested).

## `legacy-ddbec` and `legacyOverride`
- Dafny's `LegacyOverride` (`DynamoDbEncryption.smithy`, `DynamoDbTableEncryptionConfig.legacyOverride`) has a
  `policy` (`FORCE_LEGACY_ENCRYPT_ALLOW_LEGACY_DECRYPT`, `FORBID_LEGACY_ENCRYPT_ALLOW_LEGACY_DECRYPT`,
  `FORBID_LEGACY_ENCRYPT_FORBID_LEGACY_DECRYPT`), an `encryptor` (the `LegacyDynamoDbEncryptor` extension point, an
  `@extendable` resource) and `attributeActionsOnEncrypt`. In Dafny Java the encryptor is the legacy DynamoDB
  Encryption Client (`runtimes/java/src/main/sdkv2`, `itemencryptor/internaldafny/legacy/`).
- It can be expressed in native Java: a `LegacyOverride` value class on the table and item-encryptor configs, and a
  customer-implemented `LegacyDynamoDbEncryptor` interface that encrypts and decrypts one item. The DB-ESDK only
  routes: an item with the legacy signature attributes (and none of `aws_dbe_head`/`aws_dbe_foot`) goes to the legacy
  encryptor under an "allow legacy decrypt" policy, and every write goes there under "force legacy encrypt".
- What it needs that does not exist: the public types (a rule-14 design: interface shape, sync, threading, error kinds
  of a legacy failure), the routing in `ItemEncryptorCore` per `InternalLegacyOverride.dfy`, and for the test server an
  implementation of the legacy format. The commons server model passes a legacy encryptor configuration, so the
  native server would need a native legacy DDBEC (a port of `sdkv2`'s encryptor, or a dependency on the legacy client,
  which is AWS SDK v1 based and would bring SDK v1 onto the server's classpath).

## Commons gap found
`materials/RawRsaKeyringInteropTests` lines 93 and 110 call only `FeatureGate.requireRawRsaPaddings(...)`. Its Javadoc
(FeatureGate.java line 168) says it runs after `require`, which gates the `raw-rsa` feature itself; these two tests skip
that call, so a server that declares `raw-rsa` unsupported still runs them. Exact text to add before each
`requireRawRsaPaddings` line: `        FeatureGate.require(Set.of("raw-rsa"), pair);`

Also: commons main's catalog (`dbesdk/test-server/config/feature-set.json`) lists 13 features without `edk-description`,
which the native `feature-config.json` declares supported; it is on commons `dbesdk-native-java-unverified` (9f7c2ad7).
The two must agree before commons main can register the native server.

## Options
- (a) Declare `raw-rsa` and `required-encryption-context-cmm` first (smallest risk; `raw-rsa` offline), after a
  narrowed orchestrated run of their rows; then the three KMS features in one batch with credentials; leave
  `legacy-ddbec` unsupported until its design is decided.
- (b) Declare all five library-backed features at once after one orchestrated run with credentials.
- (c) Leave all six unsupported until commons main registers the native server, so every declaration is gated by the
  same pre-push run.
- For `legacy-ddbec`: (i) leave it unsupported and out of the native API for now; (ii) design the public
  `LegacyOverride` and `LegacyDynamoDbEncryptor` types now (a proposal, then build), with the server feature still
  unsupported until a native legacy encryptor exists; (iii) as (ii) plus port the legacy encryptor for the server.

Recommendation: (a), and (i) for `legacy-ddbec` until the operator wants legacy reads in the native client; the
next step for (a) is one assigned run that has AWS credentials for a narrowed `make orchestrate`.
