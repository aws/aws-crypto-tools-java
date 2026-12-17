# Design decisions (rule 14)

One file per decision. Each records its status, the source it was read from, and the date.

- `approved`: the source says the operator chose it. Build on it.
- `open`: proposed or implied, but no source says the operator settled it. Don't build on it;
  list it under "Decisions waiting on the operator" in the run report.

Rebuilt 2026-11-27 (run 2026-11-27-1). Earlier records did not survive, so this index was rebuilt
from the operator's notes vault (read only) and the planning records under `../planning/`.

| ID | Decision | Status |
|---|---|---|
| D-001 | StructuredEncryption is a separate, database-agnostic library that calls the CMM | approved |
| D-002 | StructuredEncryption wraps dependency failures in its own exception of the same kind | superseded by D-030 (2026-12-08) |
| D-003 | StructuredEncryption's table name input becomes `namespace` | approved |
| D-004 | Native exception kind names | approved (confirmed 2026-11-27) |
| D-005 | MPL target for now: the Dafny-compiled MPL | superseded by D-009 (2026-11-27) |
| D-006 | One dbesdk module; every MPL call confined to `dynamodb.internal.mpl` | approved; layout superseded by D-007 |
| D-007 | StructuredEncryption library layout (`structured-encryption/`) | approved direction; layout superseded by D-130 (2026-12-16: `sel/`) |
| D-008 | No Dafny-compiled code in the native APIs or the test-runner setup; test-only oracles allowed | approved (2026-11-27) |
| D-009 | Native MPL from the MPL working branch and open MPL PRs, precedence main > PR > work branch; supersedes D-005 | approved (2026-11-27) |
| D-010 | The examples (outside `errorhandling/`) define the public API; native code matches them; Dafny wins on behavior | approved (2026-11-28) |
| D-011 | Error-handling examples don't need to compile yet; the others must | superseded by D-130 (2026-12-16: every example compiles) |
| D-012 | Gate GetEncryptedDataKeyDescription in the conformance suite; implement later | approved (2026-11-28) |
| O-001 | Exception hierarchy: unchecked parent `DynamoDbEncryptionException`, `ValidationException` subclasses (proposal 1E); StructuredEncryption keeps its own parent | approved, with a change (2026-11-27) |
| O-002 | Remaining error-handling proposal questions 1F, 1H, 1I, 3B, 4A, 4D, 4E, 4F | approved: take the proposal (1F, 1I, 4E need the proposal text) |
| O-003 | Public package root `software.amazon.cryptography.dbencryptionsdk.*`, same as Dafny | approved (2026-11-27); StructuredEncryption's root superseded by D-130 (2026-12-16) |
| O-004 | Rename the implemented StructuredEncryption exception classes to the D-004 names | approved (2026-11-27) |
| D-013 | MPL error metadata (`Service`, resource types, accessors) added to the in-repo native MPL; DB-ESDK-detected resources stay in DB-ESDK | approved (2026-11-28) |
| O-005 | Expose `ParsedHeader` on the item-encryptor responses, option (a) | approved (2026-11-28) |
| O-006 | DB-ESDK exceptions built SDK v2 style: `XException.builder()` returning a narrowing `Builder` interface | approved (2026-11-30) |
| O-007 | Branch key ID supplier context failures and selector-context failures throw `InvalidItemException` | approved (2026-11-30) |
| O-008 | StructuredEncryption's `CryptoAction` moves out of `internal` and is the one public enum everywhere (revised 2026-11-30) | approved (2026-11-30) |
| O-009 | Public DB-ESDK types may expose MPL value types (`EncryptedDataKey`, `EncryptionContext`) | approved (2026-11-30) |
| D-014 | Branch key ID request keeps `attributes()` only; Javadoc names the version-2 keys | approved (2026-11-30) |
| O-010 | Public getters on example-built types: only what an example reads or Dafny outputs; `ParsedHeader.signedAttributeActions()` gets a proposal | approved (2026-11-30); amended by O-014, O-021 |
| O-011 | An unconfigured table's `itemEncryptor` throws the DB-ESDK `ValidationException` | approved (2026-11-30) |
| O-012 | `ParsedHeader.signedAttributeActions()` stays `Map<String, CryptoAction>` | approved (2026-11-30) |
| O-013 | StructuredEncryption MPL-facing exceptions; chain DB-ESDK -> SE -> MPL -> AWS SDK | superseded by D-030 (2026-12-08) |
| O-014 | Single-value config getters restored; `internal.ConfigAccess` removed (amends O-010) | approved (2026-11-30); amended by O-021 |
| O-015 | `ItemEncryptorConfig` internal; test server on the public builders | approved (2026-11-30) |
| O-016 | Table config missing table name or schema: `InvalidConfigurationException` | approved (2026-11-30) |
| O-017 | Beacon configuration points (a)-(e) | approved (2026-11-30); (b) amended by O-033 |
| O-018 | MPL decrypt failure surfaces as one DB-ESDK kind per case; classification next to `MplFailures`; built with O-020 | superseded by D-031 (2026-12-08) |
| O-019 | StructuredEncryption has a counterpart for every MPL kind that can reach it; `default` wraps in `InternalException` | approved (2026-11-30) |
| O-020 | No StructuredEncryption or MPL class escapes a DB-ESDK operation; builds O-018 | approved (2026-11-30) |
| O-021 | `ConfigAccess` deleted; collection settings get public read-only (unmodifiable) getters | approved (2026-12-01) |
| O-022 | `aws-crypto-` names reserved and unsupported everywhere, allowed-unsigned included (diverges from Dafny) | approved (2026-12-01) |
| O-023 | `EncryptedDataKeyDescription` proposed in a later run; `encryptedDataKeys()` then | approved (2026-12-01) |
| O-024 | `retryKind()`, `isCredentialsFailure()` built with the MPL error metadata work | approved (2026-12-01); name amended by D-029 |
| O-025 | Beacon key reads convert every MPL failure into its DB-ESDK kind (no SE level) | approved (2026-12-01) |
| O-026 | `internal.search` stays public; `DynamoDbEncryptionTransforms.itemEncryptor(String)`; interceptor takes encryptors from its transforms | approved (2026-12-01) |
| O-027 | Keep `ItemEncryptionSchema.attributeActionsOnEncrypt()` | approved (2026-12-01) |
| O-028 | Multi-tenant key source (`multipleBeaconKeys`) is its own component after C | approved (2026-12-01) |
| O-029 | A beacon object passed in configuration must equal (value equality) the listed one of that name; after O-031 | approved (2026-12-01) |
| O-030 | Keep Dafny's duplicate shared-part rule; raise upstream | approved (2026-12-01) |
| O-031 | `toBuilder`/`equals`/`hashCode`/`toString` on every public model class; own component after C | approved (2026-12-01); amended by O-036 |
| O-032 | Beacon components gated on `ddb-transforms` until the search features can be declared | approved (2026-12-01); wait ended by D-184 |
| O-033 | `BeaconKeySource.cache` takes the native MPL cache; supersedes O-017 (b)'s `cache(CacheType)` | approved (2026-12-01) |
| O-034 | Runtime `BeaconException` settled in the next error-handling run ("one error format for the whole DB-ESDK") | approved direction (2026-12-01) |
| O-035 | `equals`/`hashCode` compare resolved values; `toBuilder()` keeps what was configured; `logicalTableName` defaults to the table name (examples) | approved (2026-12-02) |
| O-036 | Plain `toBuilder()`; no `CopyableBuilder`/`ToCopyableBuilder` (amends O-031) | approved (2026-12-02) |
| O-037 | No builders for `BeaconStyle`, `CompoundBeaconConstructor`, `CompoundBeaconConstructorPart` | approved (2026-12-02) |
| O-038 | `transforms.ExprContext` package-private if unused publicly; responses unchanged | approved (2026-12-02) |
| O-039 | `BeaconStyle.sharedWith()` returns `Optional<StandardBeacon>`; constructor parts expose `encryptedPart()`/`signedPart()` | approved (2026-12-02) |
| O-040 | Beacon object check runs in `BeaconConfig.Builder.build()`; differs from Dafny's error order | approved (2026-12-02) |
| O-041 | `CompoundBeaconConstructorPart` keeps `encryptedPart()`/`signedPart()`, no `type()` | approved (2026-12-03) |
| O-042 | `StandardBeacon` keeps its `VirtualField`; `BeaconConfig.build()` checks it equals the listed one | approved (2026-12-03) |
| O-043 | Object check skips a standard beacon name listed twice and a constructor part whose own encrypted part's beacon is unlisted | approved (2026-12-03) |
| O-044 | Dafny main misparses multi-digit list indexes in beacon locations (`GetNumber`, #1872) | open |
| D-015 | Keep the name `CustomComponentException` (covers every caller-supplied component in 4D) | approved (2026-11-30) |
| D-016 | One error format: only `dynamodb.exceptions` classes leave the DB-ESDK; the four module-specific exception types go | approved (2026-12-03) |
| D-017 | A custom component's own failed check: MPL `VerificationFailedException` -> DB-ESDK `VerificationFailedException` | approved (2026-12-03) |
| D-018 | `CustomComponentException.getCause()` is the customer's exception; StructuredEncryption has its own | approved (2026-12-03) |
| D-019 | Encryption context mismatch stays `VerificationFailedException` | approved (2026-12-03) |
| D-020 | Decrypt: an AWS-answered error keeps its own kind (amends O-018) | superseded by D-031 (2026-12-08) |
| D-021 | DB-ESDK's own `Service`, `RetryKind` and resource types; no MPL error type in a DB-ESDK signature | approved (2026-12-03); names amended by D-029 |
| D-022 | Native MPL kinds: split `CryptographicException`, `NoResponseException`, `IncorrectDataKeyException`, sealed `Resource`, `keyId()` | approved (2026-12-03); nullable accessors replaced by D-029; MPL kinds superseded by D-095 |
| D-023 | `DynamoDbEncryptionException.failures()` | approved (2026-12-03) |
| D-024 | `EncryptedDataKeyDescription`, `encryptedDataKeys()`, `retryKind()`, `isCredentialsFailure()` in the error-handling run | approved (2026-12-03); name amended by D-029 |
| D-025 | Null arguments stay `NullPointerException` | approved (2026-12-03) |
| D-026 | Examples on the unverified branch only from origin/main (+ PR #16 `ManipulationUtils.java`); never merge an examples branch | approved (2026-12-04); amended by D-130 (examples may be edited here to compile) |
| D-027 | `partitionQueries` is a method of `DynamoDbTableEncryptionConfig`, not of a separate transforms client or the interceptor | approved (2026-12-04) |
| D-028 | Every exception has `kind()` returning an `ErrorKind`, one kind per class (doc Q2, Q16); replaces proposal 1C | approved (2026-12-08) |
| D-029 | `Optional` accessors; `errorCode()`, `isCredentials()`, `findCause(Class)` (doc Q8, Q5); replaces D-021's names, D-022's nullable accessors | approved (2026-12-08); `isRetryable()` renamed by D-045 |
| D-030 | Flat causes: the original outside exception, library exceptions suppressed (doc Q6); replaces D-002, O-013 | superseded by D-044 (2026-12-09) |
| D-031 | Kind of several failed attempts (doc Q12); replaces D-020, O-018 | approved (2026-12-08); order set by D-042, details amended by D-043 |
| D-032 | Every DB-ESDK exception extends `DynamoDbEncryptionException`, unchecked (doc Q1) | approved (2026-12-08) |
| D-033 | Every library and JCE exception is converted; only DynamoDB's answer and a null argument pass through (doc Q3, Q4) | approved (2026-12-08); amended by D-045 |
| D-034 | A custom component's failure: same kind for a library class, the AWS kind for an AWS SDK error, else `CustomComponentException` (doc Q5) | approved (2026-12-08); resource rule amended by D-069 |
| D-035 | A read failure reaches the caller as the DB-ESDK exception itself (doc Q7) | approved (2026-12-08) |
| D-036 | No secret or item key value in an exception (doc Q9) | approved (2026-12-08) |
| D-037 | No caller relies on message text (doc Q10) | approved (2026-12-08); amended by D-045 |
| D-038 | AWS errors follow the AWS SDK for Java v2 default retry rules (doc Q11) | approved (2026-12-08) |
| D-039 | A failed multi-item read names the item by position (doc Q13) | approved (2026-12-08) |
| D-040 | Parity of failing inputs; a `switch` over `kind()` needs `default` (doc Q14, Q15) | approved (2026-12-08) |
| D-041 | The kind names may still change; keep them in one enum (doc Q16) | approved (2026-12-08) |
| D-042 | Priority order for several failed attempts follows the native Rust MPL; closes D-031's open item | approved (2026-12-09) |
| D-043 | Several failed attempts keep a detail only when every attempt shares it; only the all-failed rule applies | approved (2026-12-09) |
| D-044 | Causes follow the AWS SDK: each library sets what it caught as the cause, full chain kept; replaces D-030 | approved (2026-12-09) |
| D-045 | `retryable()`; messages copied from the wrapped exception; pinned dependency versions (doc Q3, Q8, Q10, Q11) | approved (2026-12-09); messages refined by D-046 |
| D-046 | A converted exception copies the dependency's message, one layer; a DB-ESDK exception has its own message | approved (2026-12-09) |
| D-047 | `retryable()` on the MPL and StructuredEncryption exceptions too, one name in all three libraries | approved (2026-12-09); amends D-045 |
| D-048 | MPL `NoMatchingDataKeyException`: one attempt is the cause, several are suppressed | approved (2026-12-09) |
| D-049 | The MPL's `awsErrorCode()`/`requestId()` read only the direct cause | approved (2026-12-09) |
| D-050 | Shipped code and Javadoc cite sources, not decision IDs | approved (2026-12-09) |
| D-051 | PR #16 `FailureHandler.handleResourceNotFound` looks in `failures()` when `resource()` is empty | approved (2026-12-09); an edit to PR #16 |
| D-052 | Resolve methods: no `version` argument; each computes both halves | approved (2026-12-04) |
| D-053 | A beacon source Dafny rejects fails the write clearly; never skip silently | approved (2026-12-04) |
| D-054 | `AttributeValue` with no member: `BeaconException` until OneErrorFormat settles the kind | approved (2026-12-04); kind set by D-087 |
| D-055 | `virtualField(...)` combined with `location(...)` is rejected in `build()` | approved (2026-12-04) |
| D-056 | A beacon whose `virtualField(f)` is not listed in `virtualFields` is rejected in `BeaconConfig.build()` | approved (2026-12-04) |
| D-057 | The beacon object check skips more cases so Dafny's error is reported | approved (2026-12-04); widened by D-097 |
| D-058 | `StandardBeacon.virtualField()` accessor | approved (2026-12-04) |
| D-059 | No abbreviated names in identifiers | approved (2026-12-04) |
| D-060 | `StandardBeacon` equality leaves out the kept virtual field | approved (2026-12-10) |
| D-061 | Share chains and cycles fail `build()` with an actionable message | approved (2026-12-10) |
| D-062 | A dependency's message is copied as is; documented and pinned by a test | approved (2026-12-09) |
| D-063 | StructuredEncryption exceptions get `retryable()` from the MPL exception in the cause chain | approved (2026-12-09) |
| D-064 | StructuredEncryption's JCE conversions copy the JCE message | approved (2026-12-09) |
| D-065 | AWS SDK pinned in this repository's builds; 2.31.48 documented as the tested version | approved (2026-12-09) |
| D-066 | No Gradle dependency locking for now | approved (2026-12-09) |
| D-067 | One `CustomComponentResource` naming the class, for components with no resource type (run 2026-12-10-1 d1) | approved (2026-12-10) |
| D-068 | Native MPL hierarchical keyring converts a caller key store's AWS SDK exception (run 2026-12-10-1 d2) | approved (2026-12-10) |
| D-069 | An exception's own resource wins over its component's; amends D-034 (run 2026-12-10-1 d3) | approved (2026-12-10) |
| D-070 | A DB-ESDK exception from a component gets no component resource (run 2026-12-10-1 d4) | approved (2026-12-10) |
| D-071 | SE `retryable()` walks the chain; DB-ESDK reads the direct cause (run 2026-12-10-1 d5) | approved (2026-12-10) |
| D-072 | A DB-ESDK exception reported as an attempt gives a new exception of its kind (run 2026-12-10-1 d6) | approved (2026-12-10) |
| D-073 | A caller's exception wrapping a retryable AWS error is non-retryable `CustomComponentException` (run 2026-12-08-1 d2) | approved (2026-12-10) |
| D-074 | Shared retry rule stays in `mpl/.../internal/AwsErrors` (run 2026-12-08-1 d3) | approved (2026-12-10) |
| D-075 | Missing credentials are a `ValidationException` (run 2026-12-08-1 d4) | approved (2026-12-10) |
| D-076 | The six credentials error codes (run 2026-12-08-1 d5) | approved (2026-12-10) |
| D-077 | `Optional` accessors only in the DB-ESDK (run 2026-12-08-1 d6) | approved (2026-12-10); superseded for the MPL by D-095 |
| D-078 | `RetryKind` constants `THROTTLING`, `TRANSIENT`, `SERVER` (run 2026-12-04-2 d1) | approved (2026-12-10) |
| D-079 | `Resource` abstract class, package-private constructor (run 2026-12-04-2 d3) | approved (2026-12-10) |
| D-080 | StructuredEncryption keeps the MPL's `Service` and `Resource` (run 2026-12-04-2 d7) | approved (2026-12-10) |
| D-081 | Builders take `retryKind(RetryKind)` (run 2026-12-04-2 d8) | approved (2026-12-10) |
| D-082 | PR #16 uses the native MPL key store names; the operator's edit (run 2026-12-04-2 d9) | approved (2026-12-10) |
| D-083 | Transact `Put` checks reserved names before the condition expression (run 2026-12-04-3 d4) | approved (2026-12-10) |
| D-084 | Refuse a Query/Scan reading an `ENCRYPT_AND_SIGN` attribute even with no beacon (run 2026-12-04-3 d5) | approved (2026-12-10) |
| D-085 | The footer spec change is the operator's (run 2026-12-04-3 d6) | approved (2026-12-10) |
| D-086 | Over-long Query/Scan expression: `UnsupportedRequestException` (run 2026-12-10-2 d1) | approved (2026-12-10) |
| D-087 | No-member `AttributeValue`: `InvalidItemException` in an item, `UnsupportedRequestException` in a query value (run 2026-12-10-2 d2) | approved (2026-12-10) |
| D-088 | A DynamoDB response that doesn't fit its request: `ServiceException` (run 2026-12-10-2 d3) | approved (2026-12-10) |
| D-089 | Query value rejected by a write-path check: `UnsupportedRequestException`, cause `InvalidItemException` (run 2026-12-10-2 d4) | approved (2026-12-10) |
| D-090 | Unreachable checks `InternalException`, except "no KeyId found in query" (run 2026-12-10-2 d5) | approved (2026-12-10) |
| D-091 | Unusable beacon materials: `InvalidMaterialsException`, Javadoc says "a component" (run 2026-12-10-2 d6) | approved (2026-12-10) |
| D-092 | Item position: new exception of its kind, position in the message only (run 2026-12-10-2 d7) | approved (2026-12-10) |
| D-093 | `internal.ExceptionBuilders` stays public in `internal` (run 2026-12-10-2 d8) | approved (2026-12-10) |
| D-094 | `EncryptedDataKeyDescription` with `Optional<String>` accessors; `encryptedDataKeys()` (run 2026-12-10-2 d9) | approved (2026-12-10) |
| D-095 | Merge origin/main's MPL base exception (#34); main supersedes D-077 for the MPL (run 2026-12-11-1 d1) | approved (2026-12-11) |
| D-096 | The operator edits main's `BasicSearchableEncryptionExample` to call `config.partitionQueries` (run 2026-12-11-1 d2) | approved (2026-12-11) |
| D-097 | Constructor skip widened to every shared encrypted part (run 2026-12-11-1 d3) | approved (2026-12-11) |
| D-098 | "behavior spec §N" citations in shipped code become Dafny file and function, in NamingSweep (run 2026-12-11-1 d7) | approved (2026-12-11) |
| D-099 | Narrow `ExpressionTokenizer.makeAttr`'s catch, if no Dafny behavior changes (run 2026-12-11-1 d8) | approved (2026-12-11) |
| D-100 | Keep Dafny's rejection of maximum 255; raise the message with the DB-ESDK owners (run 2026-12-11-1 d10) | approved (2026-12-11) |
| D-101 | StructuredEncryption `CustomComponentException`, the counterpart of MPL `CUSTOM_COMPONENT` (run 2026-12-11-3 d1, option a) | approved (2026-12-12) |
| D-102 | `ExpressionTokenizer` and the query count move to a public class in an internal package; `partitionQueries` built on it; `DynamoDbEncryptionTransforms.numberOfQueries(QueryRequest)` added (run 2026-12-12-1 d1) | approved (2026-12-14) |
| D-103 | `partitionQueries` rejects a query that already holds `:aws_dbe_partition` with `ValidationException` (run 2026-12-12-1 d2) | approved (2026-12-14) |
| D-104 | Partition query failures stay `UnsupportedRequestException` (run 2026-12-12-1 d3) | approved (2026-12-14) |
| D-105 | Keep Dafny's `#name`-in-a-key-condition query count; raise it with the DB-ESDK owners (run 2026-12-12-1 d4) | approved (2026-12-14) |
| D-106 | An unconstrained (0-partition) standard beacon counts as the maximum number of queries (run 2026-12-12-1 d5) | approved (2026-12-14) |
| D-107 | The DB-ESDK `CustomComponentException`'s cause is the customer's own exception; StructuredEncryption's level is dropped (run 2026-12-12-1 d6) | approved (2026-12-14) |
| D-108 | MPL `AwsErrors.from` copies the SDK's undecorated message (run 2026-12-12-1 d7) | approved (2026-12-14) |
| D-109 | StructuredEncryption exposes `Optional<String> errorCode()` instead of nullable `awsErrorCode()` (run 2026-12-12-1 d8) | approved (2026-12-14) |
| D-110 | MPL `CustomComponentException` Javadoc vs `ErrorKind.CUSTOM_COMPONENT` is left to the MPL owners (run 2026-12-12-1 d9) | approved (2026-12-14) |
| D-111 | Branch key IDs stay in copied messages (main's `branch key <id>` suffix) (run 2026-12-12-1 d10) | approved (2026-12-14) |
| D-112 | Ask the MPL owners for an accessor choosing failed check vs provider failure; keep the cause-class rule until then (run 2026-12-12-1 d11) | approved (2026-12-14) |
| D-113 | The `CRYPTOGRAPHIC` split by cause stays (run 2026-12-12-1 d12) | approved (2026-12-14) |
| D-114 | MPL subclasses keep public constructors next to builders (run 2026-12-12-1 d13) | approved (2026-12-14) |
| D-115 | A retry-kind hook in `AbstractBuilder` is for the MPL owners; the copies stay until then (run 2026-12-12-1 d14) | approved (2026-12-14) |
| D-116 | A raw keyring's per-key mismatch stays a nested `NoMatchingDataKeyException` (run 2026-12-12-1 d15) | approved (2026-12-14) |
| D-117 | An explicit null retry kind on `NoMatchingDataKeyException.Builder` is final (run 2026-12-12-1 d16) | approved (2026-12-14) |
| D-118 | A no-match failure's retry kind is the first attempt's with a kind (run 2026-12-12-1 d17) | approved (2026-12-14) |
| D-119 | Ask for a raw-message accessor on main; the old-API adapter stays until then (run 2026-12-12-1 d18) | approved (2026-12-14) |
| D-120 | `StandardBeacon.numberOfPartitions()` stays `OptionalInt` (run 2026-12-12-1 d19) | approved (2026-12-14) |
| D-121 | The three optional partition count setters take `Integer`, null meaning unset (run 2026-12-12-1 d20) | approved (2026-12-14) |
| D-122 | `PartitionSelector` and `ItemBranchKeyIdSupplier` are documented as called from several threads (run 2026-12-12-1 d21) | approved (2026-12-14) |
| D-123 | `CallerComponents.partitionNumber` stays in `internal.mpl` (run 2026-12-12-1 d22) | approved (2026-12-14) |
| D-124 | The partition selector keeps O-017's three positional parameters (run 2026-12-12-1 d23) | approved (2026-12-14) |
| D-125 | Other configurations Dafny rejects before a compound beacon still get `build()`'s object messages (run 2026-12-12-1 d24) | approved (2026-12-14) |
| D-126 | A copy of a field-built beacon can't be repointed (run 2026-12-12-1 d25) | approved (2026-12-14) |
| D-127 | A beacon listed twice and built over an unlisted field gets the unlisted-field message (run 2026-12-12-1 d26) | approved (2026-12-14) |
| D-128 | MPL tests citing "open decision X1" are left for the MPL owners (run 2026-12-12-1 d27) | approved (2026-12-14) |
| D-129 | The name of a lambda or anonymous component in `CustomComponentResource` stays as built, documented (run 2026-12-12-1 d28) | approved (2026-12-14) |
| D-130 | Merge origin/main directly and port the branch to main's layout, Java 8 and format; main wins (run 2026-12-15-1 decision N1 (option (a))) | approved (2026-12-16) |
| D-131 | StructuredEncryption's `service()`, `resource()` and `requestId()` return `Optional` (run 2026-12-15-1 decision N2 (option (a))) | approved (2026-12-16) |
| D-132 | StructuredEncryption's error code: read it from the cause chain if N2 makes that simpler (run 2026-12-15-1 decision N3) | approved (2026-12-16) |
| D-133 | D-108's blank fallback to the SDK's raw message is kept (run 2026-12-15-1 decision N4 (option (a))) | approved (2026-12-16) |
| D-134 | `ClientIdGuardPropertyTest` asserts the error type (run 2026-12-15-1 decision N5 (option (a))) | approved (2026-12-16) |
| D-135 | `toBuilder()` on MPL exceptions is raised with the MPL owners (run 2026-12-15-1 decision N6 (option (a))) | approved (2026-12-16) |
| D-136 | Rename the public class `DynamoToStruct` to `DynamoDbStructuredConverter` (run 2026-12-15-1 decision N7 (option (a))) | approved (2026-12-16) |
| D-137 | `partitionQueries` keeps converting the beacons per call until Phase 4 measures it (run 2026-12-14-2 decision P1) | approved (2026-12-16) |
| D-138 | `QueryCount` keeps the general 4096-character expression check (run 2026-12-14-2 decision P2) | approved (2026-12-16) |
| D-139 | No marker on public classes in `internal` packages for now; raise before Phase 3 (run 2026-12-14-2 decision P3) | approved (2026-12-16) |
| D-140 | The test server keeps dropping empty name and value maps (run 2026-12-14-2 decision P4) | approved (2026-12-16) |
| D-141 | The test server's `QueryOutputTransform` maps the full original request (run 2026-12-14-2 decision P5) | approved (2026-12-16) |
| D-142 | `partitionQueries` with no table name keeps `ValidationException` (run 2026-12-14-2 decision P6) | approved (2026-12-16) |
| D-143 | The cause chain for a caller's materials manager is kept (run 2026-12-12-1 decision 29) | approved (2026-12-16) |
| D-144 | The resource `toString` form is kept (run 2026-12-12-1 decision 30) | approved (2026-12-16) |
| D-145 | PutItem's check order is kept (run 2026-12-12-1 decision 31) | approved (2026-12-16) |
| D-146 | D-084's message uses the clearer no-beacon text (run 2026-12-12-1 decision 32) | approved (2026-12-16) |
| D-147 | `fromItem` on a non-binary `aws_dbe_head` is `MalformedHeaderOrFooterException` (run 2026-12-12-1 decision 33) | approved (2026-12-16) |
| D-148 | `GetEncryptedDataKeyDescriptionExample` is edited on main by the operator, or here under D-130 (run 2026-12-12-1 decision 34) | approved (2026-12-16) |
| D-149 | The converter's unreachable share-chain check stays as a backstop (run 2026-12-12-1 decision 35) | approved (2026-12-16) |
| D-150 | Spec disagreements are raised with the DB-ESDK owners (run 2026-12-12-1 decision 36) | approved (2026-12-16) |
| D-151 | A raw non-AWS exception from a caller's component inside an MPL keyring is listed on the Chorus proposal (run 2026-12-12-1 decision 37) | approved (2026-12-16) |
| D-152 | `BeaconKeySource` keeps one class with two `Optional` accessors (run 2026-12-14-1 decision M1) | approved (2026-12-16) |
| D-153 | A multi-tenant write whose data keys can't name a beacon key is `InvalidConfigurationException` (run 2026-12-14-1 decision M2) | approved (2026-12-16) |
| D-154 | A Query/Scan result item with more than one data key on a multi-tenant table is `InvalidItemException` (run 2026-12-14-1 decision M3) | approved (2026-12-16) |
| D-155 | The two-tenants message leaves the values out (run 2026-12-14-1 decision M4) | approved (2026-12-16) |
| D-156 | A strict UTF-8 encoder for key IDs, in a later component (run 2026-12-14-1 decision M5) | approved (2026-12-16) |
| D-157 | A compound beacon named through the names map keeps Dafny's behavior; raised with the DB-ESDK owners (run 2026-12-14-1 decision M6) | approved (2026-12-16) |
| D-158 | Java 8 for the native code (mpl, sel, dbesdk main code and tests), not for the examples or the test servers | approved (2026-12-16), corrected the same day |
| D-159 | `DynamoDbStructuredConverter` moves to `dynamodb.internal` (run 2026-12-16-3 decision S1) | approved (2026-12-17) |
| D-160 | StructuredEncryption's `requestId()` is read from the cause chain; its setter is dropped (run 2026-12-16-3 decision S2) | approved (2026-12-17) |
| D-161 | The two MPL test-setup fixes stay here and go to the MPL owners with the pull request to main (run 2026-12-16-3 decision S3) | approved (2026-12-17) |
| D-162 | Apply main's `crypto-tools.java-library` plugin set to `sel` and `dbesdk` (run 2026-12-16-1 decision Q1) | approved (2026-12-17) |
| D-163 | Keep mpl's three Error Prone suppressions (run 2026-12-16-1 decision Q2) | approved (2026-12-17) |
| D-164 | Keep the duvet comment style and send it to main with the format commit (run 2026-12-16-1 decision Q3) | approved (2026-12-17) |
| D-165 | The MPL test server's location is left to the MPL owners (run 2026-12-16-1 decision Q4) | approved (2026-12-17) |
| D-166 | An explicit table-name guard in every transform, after checking Dafny (run 2026-12-16-2 decision R1) | approved (2026-12-17) |
| D-167 | `KeyNotFoundExample` uses the SDK `arns` module again (run 2026-12-16-2 decision R2) | approved (2026-12-17) |
| D-168 | Ask the MPL owners for an explicit failed-check signal; keep the cause-less rule meanwhile (run 2026-12-16-2 decision R3) | approved (2026-12-17) |
| D-169 | Accept the abstract-class form of `VirtualTransform` and `Resource` (run 2026-12-16-2 decision R4) | approved (2026-12-17) |
| D-170 | Fold the unused generated members and long lines into Q1's formatter component (run 2026-12-16-2 decision R5) | approved (2026-12-17) |
| D-171 | `NumberNormalizer` and `FloatCompare` move to `dynamodb.internal` (run 2026-12-17-1 decision T1) | approved (2026-12-17) |
| D-172 | `MapStructureOutput` and `PathStructureOutput` drop `equals`/`hashCode` (run 2026-12-17-1 decision T2) | approved (2026-12-17) |
| D-173 | Javadoc on every public transform method is Phase 7 work (run 2026-12-17-1 decision T3) | approved (2026-12-17) |
| D-174 | The examples stay outside spotless and Error Prone for now (run 2026-12-17-1 decision T4) | approved (2026-12-17) |
| D-175 | Keep dbesdk's three Error Prone suppressions (run 2026-12-17-1 decision T5) | approved (2026-12-17) |
| D-176 | Keep the catalog's JUnit 5.11.3 (run 2026-12-17-1 decision T6) | approved (2026-12-17) |
| D-177 | Declare `raw-rsa` and `required-encryption-context-cmm` in the native test server (run 2026-12-17-2 decision U1) | approved (2026-12-17) |
| D-178 | Declare `aws-kms-mrk`, `aws-kms-rsa`, `aws-kms-hierarchical` as one batch after U1 (run 2026-12-17-2 decision U2) | approved (2026-12-17) |
| D-179 | `legacy-ddbec` stays unsupported and out of the native API (run 2026-12-17-2 decision U3) | approved (2026-12-17) |
| D-180 | The two commons edits (raw-rsa gate, `edk-description` in the catalog) are the operator's to apply (run 2026-12-17-2 decision U4) | approved (2026-12-17) |
| D-181 | The remaining CDD phases run in CDD order (run 2026-12-17-2 decision P1) | approved (2026-12-17) |
| D-182 | Close the 11 stale progress entries as superseded, naming the covering components (run 2026-12-17-2 decision B1) | approved (2026-12-17) |
| D-183 | A non-UTF-8 branch key ID on a multi-tenant write stays `InvalidMaterialsException` (run 2026-12-17-2 decision K1) | approved (2026-12-17) |
| D-184 | Implement and declare `searchable-encryption` and `beacon-partitions` (ends O-032's wait) | approved (2026-12-17) |

O-numbered records keep their IDs after approval so earlier run reports stay readable.
