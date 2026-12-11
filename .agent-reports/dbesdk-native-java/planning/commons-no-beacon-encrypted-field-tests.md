# Commons conformance tests for D-084 (for the operator to add)

Target file: `aws-crypto-tools-commons/dbesdk/test-server/tests/src/test/java/aws/cryptography/dbesdk/testserver/tests/transforms/SearchInputTransformPassthroughTests.java`
(read at commons `9f7c2ad7`). Add the two methods below inside the class, and these imports:

```java
import aws.cryptography.testserver.tests.LanguageServerTarget;
import static aws.cryptography.dbesdk.testserver.tests.DbeTestHelpers.SECRET;
```

The behavior is in Dafny `DDBSupport.dfy` `QueryInputForBeacons`/`ScanInputForBeacons` (`Filter.TestBeaconize`) at
DB-ESDK main 2c5c6d2e, and already in v3.8.1 (`DDBSupport.dfy` lines 219 and 289 at tag v3.8.1), so the Java Dafny
server needs no known-bug entry. It is target-local, so it runs once per target. The message is not pinned (it
differs by language); the modeled error type is.

```java
    /**
     * With no beacon SearchConfig, a Query whose expression reads an ENCRYPT_AND_SIGN
     * attribute is refused (Dafny {@code DDBSupport.dfy} {@code QueryInputForBeacons}:
     * {@code Filter.TestBeaconize} before the no-beacon return). DynamoDB holds only
     * the ciphertext, so the query could never match.
     */
    @ParameterizedTest(name = "[transform] QueryInputTransform without beacons refuses an encrypted attribute {0}")
    @MethodSource("aws.cryptography.dbesdk.testserver.tests.DbeTestHelpers#targets")
    void queryInputTransformWithoutBeaconsRefusesAnEncryptedAttribute(LanguageServerTarget target) {
        FeatureGate.require(Set.of("ddb-transforms"), target);
        DBESDKTestServerClient client = DbeTestServerClients.forEndpoint(target.endpoint());
        String clientId = DbeTestHelpers.newTransformsClient(client, TABLE);
        QueryInput readsSecret = QueryInput.builder()
            .tableName(TABLE)
            .keyConditionExpression("PK = :p")
            .filterExpression("#s = :v")
            .expressionAttributeNames(Map.of("#s", SECRET))
            .build();
        assertThrows(DBESDKClientError.class,
            () -> client.queryInputTransform(QueryInputTransformInput.builder()
                .clientId(clientId).sdkInput(readsSecret).build()),
            "a Query filter on the ENCRYPT_AND_SIGN attribute must be refused on " + target);
    }

    /** Scan counterpart ({@code ScanInputForBeacons}). */
    @ParameterizedTest(name = "[transform] ScanInputTransform without beacons refuses an encrypted attribute {0}")
    @MethodSource("aws.cryptography.dbesdk.testserver.tests.DbeTestHelpers#targets")
    void scanInputTransformWithoutBeaconsRefusesAnEncryptedAttribute(LanguageServerTarget target) {
        FeatureGate.require(Set.of("ddb-transforms"), target);
        DBESDKTestServerClient client = DbeTestServerClients.forEndpoint(target.endpoint());
        String clientId = DbeTestHelpers.newTransformsClient(client, TABLE);
        ScanInput readsSecret = ScanInput.builder()
            .tableName(TABLE)
            .filterExpression(SECRET + " = :v")
            .build();
        assertThrows(DBESDKClientError.class,
            () -> client.scanInputTransform(ScanInputTransformInput.builder()
                .clientId(clientId).sdkInput(readsSecret).build()),
            "a Scan filter on the ENCRYPT_AND_SIGN attribute must be refused on " + target);
    }
```

Not compiled: I can't write to commons. `SECRET` is `public static final` in `DbeTestHelpers` (line 80);
`targets()` returns `List<LanguageServerTarget>` (line 148); `FeatureGate.require(Set, LanguageServerTarget)` is the
form `LegacyDdbecCompatibilityTests` uses (line 120).
