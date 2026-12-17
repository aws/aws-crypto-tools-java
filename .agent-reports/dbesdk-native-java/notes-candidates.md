# Notes candidates

Items worth filing in the operator's notes vault (sidekirb files them). Newest last.

## 2026-11-27 | Dafny DB-ESDK now keeps reserved attributes on encrypt, so the version tag is stored
DB-ESDK #2402 (`2c5c6d2e`, 2026-11-22) changed the `StructuredToItemEncrypt` by-method to keep
`aws_dbe_*` attributes from the plaintext item. Before it, the `aws_dbe_v_1` version tag added by
the beacon layer was dropped from every encrypted item, while the functional body kept it.
Source: `DynamoDbEncryption/dafny/DynamoDbEncryption/src/DynamoToStruct.dfy`; behavior spec
`dbesdk-behavior/DynamoToStruct.md` §1a.

## 2026-11-27 | DBE header commitment uses SHA-512 in Dafny although the spec says HmacSha384
`Header.dfy` computes the commitment with `alg.commitment.HKDF.hmac`, which is SHA-512 for both
DBE suites (MPL `AlgorithmSuites.dfy`), while `specification/structured-encryption/header.md`
says "the first 32 bytes of an HmacSha384". The footer signature is 103 bytes (`Footer.dfy`).
Source: DB-ESDK `origin/main` `2c5c6d2e`; behavior spec `dbesdk-behavior/StructuredEncryption.md` §4.5.

## 2026-11-27 | A Gradle configuration can opt out of composite-build substitution, which lets a test load a same-coordinates oracle
`resolutionStrategy.useGlobalDependencySubstitutionRules.set(false)` on a configuration keeps it on the published artifact even when an included build has the same coordinates. StructuredEncryption uses it (`dafnyOracle`) to resolve the Dafny DB-ESDK and MPL 1.x next to the native MPL 2.0, then loads them in an isolated class loader because they share class names.
Sources: `structured-encryption/build.gradle.kts`, `structured-encryption/src/test/.../parity/DafnyStructuredEncryption.java`, `mpl/reference-mpl/build.gradle.kts`.

## 2026-11-28 | Dafny's ComputeSetToSequence does not sort
`SortedSets.ComputeSetToSequence` is an `{:extern}` whose Java body returns the set's iteration order, so Dafny code that loops over a map's keys this way (e.g. the transforms config's tables) has no defined order. Source: MPL `StandardLibrary/src/Sets.dfy` 28-37, `runtimes/java/src/main/java/SortedSets/__default.java` 38-43; behavior spec PublicTableEncryption.md §2.

## 2026-11-28 | DB-ESDK items store no encryption context in the header
The item encryptor passes its whole base context to StructuredEncryption as required keys, so `storedEncryptionContext` is empty and decrypt rebuilds the context from the item. Source: structured-encryption `StructuredEncryptionClient.storedEncryptionContext`; ParsedHeaderTest.

## 2026-11-30 | Dafny's KMS keyrings never surface a KMS error directly on decrypt
The native MPL KMS keyring collects each EDK's KMS failure into NoMatchingDataKeyException
(`mpl/.../internal/KmsDataKeys.java` 287-303), so "a tampered encryption context is a
ServiceException with InvalidCiphertextException" (proposal 3B) needs an explicit unwrapping rule.
Source: `dbesdk-behavior/ServiceAndVerificationErrors.md` §3.

## 2026-11-30 | Native MPL keyrings report "EDK for another key" as a causeless ValidationException
The raw AES keyring adds `new ValidationException(KeyringNames.incorrectRawDataKeys(...))` per non-matching EDK, the same type as a malformed EDK under its own key, so the DB-ESDK can't tell them apart by type. Sources: `mpl/.../keyrings/RawAesKeyring.java:166, 209-211`; `dbesdk-behavior/DbEsdkExceptionBoundary.md` §1.

## 2026-12-01 | Dafny rejects a compound beacon whose constructors name the same shared part twice
ConfigToInfo.dfy `GetGlobalPartsFrom` adds a global part through `PartSet.add` once per constructor mention, so two constructors naming one global part fail with "Duplicate part name X in Global Parts List." Source: DB-ESDK origin/main 2c5c6d2e ConfigToInfo.dfy 741-748, 1024-1050; dbesdk-behavior/BeaconConfiguration.md §4.

## 2026-12-02 | DB-ESDK reads a beacon or virtual-field source as a string with TermToString, not "S only"
Dafny `TermLoc.AttrValueToString` turns `N` into its stored text, `BOOL` into `true`/`false`, `NULL` into
`null`, and fails for `B`, sets, `L` and `M`; virtual.md's "not a plain string value -> no value" is wrong.
That is why the VirtualBeacon example's boolean `hasTestResult` gives "CAt". Source: `TermLoc.dfy` 155-170
at 2c5c6d2e; `dbesdk-behavior/AttributeResolution.md` §3.

## 2026-12-03 | Dafny resolves a standard beacon's default location at once, but not a signed part's
StandardBeacon: `GetLocStr(name, loc)` then `MakeTermLoc`, so unset == name as a path. SignedPart: `GetLoc` gives `TermLocMap(name)` (the name as one attribute, not parsed) when unset, so unset differs from `location(name)` when the name has `.` or `[`.
Source: DB-ESDK 2c5c6d2e `ConfigToInfo.dfy` 718-734; `dbesdk-behavior/ModelValueMethods.md` §2.3.

## 2026-12-03 | Dafny never compares a compound beacon's own signed and own encrypted part names
Own vs shared and shared signed vs shared encrypted duplicates are rejected; own signed vs own encrypted is accepted, and a constructor resolves the name to the signed part (`MakeConstructor2` takes the first of signed + encrypted).
Source: `ConfigToInfo.dfy` 762-766, 1104-1126, 1167-1187; `dbesdk-behavior/BeaconObjectMatch.md` §2.4.

## 2026-12-04 | AWS SDK v2 marks a 5xx service error not retryable by `retryable()`
`SdkServiceException.retryable()` stays false unless a subclass overrides it; the SDK's own retry policy uses status codes instead, so a library that copies `retryable()` treats a KMS 500 as final.
Source: sdk-core 2.31.48 `SdkException.java` 84-86, `SdkServiceException.java` 95-103; `dbesdk-behavior/DbEsdkErrorTypes.md` §3.

## 2026-12-04 | `AEADBadTagException` extends `BadPaddingException`
Only the tag subclass means "wrong key or changed data"; other JCA failures in AES-GCM decrypt mean the provider couldn't run it.
Source: `mpl/.../internal/primitives/AesGcm.java` `decryptFailure`; `dbesdk-behavior/NativeMplKinds.md` §3.

## 2026-12-04 | smithy-java's request Validator can't carry a DynamoDB item nested ~20 levels deep
`Validator.ShapeValidator.pushPath` resizes its path array to `min(maxDepth - depth, 1.5 * depth)`, which falls below the current depth near the limit (core 1.4.0 to 1.9.1), and `HandlerAssembler` always installs it, so every Java test server fails before the handler. Source: `dbesdk-behavior/NestingDepthLimit.md` §3.

## 2026-12-14 | A multi-tenant DB-ESDK write never reads the tenant field: the beacon key is the branch key that wrapped the data key
`GetKeyIdFromHeader` requires exactly one `aws-kms-hierarchy` data key and uses its provider info (the branch key ID); a Query/Scan takes the tenant from the beacon key field it compares and silently drops other tenants' result items.
Source: `DynamoDbMiddlewareSupport.dfy` 140-178, `FilterExpr.dfy` `GetBeaconKeyId`; `dbesdk-behavior/MultiTenantKeySource.md` §3-5.

## 2026-12-14 | AWS SDK v2 request builders copy the collections you pass them
`QueryRequest.Builder.expressionAttributeValues(map)` stores `ExpressionAttributeValueMapCopier.copy(map)`, an
unmodifiable copy, so one mutable map can be reused across several `build()` calls. Source: dynamodb 2.31.48
`QueryRequest.java` 2911-2912; used in `DynamoDbTableEncryptionConfig.partitionQueries` (run 2026-12-14-2).

## 2026-12-15 | AwsServiceException.getMessage() is decorated; rawMessage() and awsErrorDetails().errorMessage() are not
`getMessage()` appends "(Service: ..., Status Code: ..., Request ID: ...)" and "(SDK Attempt Count: n)" to `rawMessage()`
(or to `errorMessage()` when the raw message is null). The JSON unmarshaller sets the raw message to the service's text, or
to "Service returned error code <code>" when it is blank. Source: aws-core 2.31.48 `AwsServiceException.java` 63-84,
sdk-core `SdkException.rawMessage()`; used in `mpl/.../internal/AwsErrors.from` (D-108, run 2026-12-15-1).


## 2026-12-16 | google-java-format breaks duvet annotations unless the comment style changes
It turns `//=` and `//#` into `// =` and `// #` and wraps long quotes onto plain `//` lines, which duvet drops. Fix: wrap
each quote line by hand with the `// #` prefix and set `comment-style = { meta = "// =", content = "// #" }` on every
`[[source]]` in `.duvet/config.toml` (duvet 0.4 schema `CommentStyle`). Checked in aws-crypto-tools-java `dd2111d3`:
`mpl/scripts/duvet.sh` reports the same 1988 annotations and 3330 references before and after.

## 2026-12-16 | Differential tests that compare exception messages break on newer JDKs
Java 11+ appends class-loader names to ClassCastException messages and Java 15+ names local variables in
NullPointerException messages, so native-vs-reference message comparisons pass on 8 and fail on 11/17/21; PIT's child
JVMs also need the test task's system properties (set them on the pitest extension's `jvmArgs`).
Source: `mpl/build.gradle.kts`, `mpl/src/test/.../oldapi/materialproviders/ReferenceMpl.java`, run 2026-12-16-3.

## 2026-12-17 | The Dafny-compiled Java throws NullPointerException for a request with no TableName before any Dafny check
TableName is a required member in Dafny, so Dafny can't express the request; the smithy-dafny `ToDafny` conversion
dereferences it first. Source: dbesdk-behavior/TableNameGuard.md; MPL `ComAmazonawsDynamodbTypes.dfy` 2170-2171.


## 2026-12-17 | Dafny's StructuredEncryption decrypt trusts the header version, not the legend, for the version-2 context
A version-1 header whose legend still marks a field `c` decrypts with the caller's encryption context alone; Dafny never
checks that the version matches the legend on decrypt (`head.version == 2` guard, Operations.dfy 1144). The native
resolver added the entries for any version until run 2026-12-17-2. Source: dbesdk-behavior/ContextOverlapInternal.md.

## 2026-12-17 | Dafny DB-ESDK v3.9+ misparses multi-digit list indexes in beacon locations
`TermLoc.dfy` `GetNumber` reads `s[0]` at every step since #1872 (eb7679afa), so `a[12]` is element 11. Found by the
CoverGapReview independent review; open as O-044. Source: DB-ESDK origin/main b2ae6f06 TermLoc.dfy 206-221.
