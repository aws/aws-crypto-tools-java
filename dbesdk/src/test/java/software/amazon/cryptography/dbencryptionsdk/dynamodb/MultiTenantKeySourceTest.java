// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.awssdk.services.dynamodb.model.QueryRequest;
import software.amazon.awssdk.services.dynamodb.model.QueryResponse;
import software.amazon.awssdk.services.dynamodb.model.ScanRequest;
import software.amazon.awssdk.services.dynamodb.model.ScanResponse;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.BeaconKeyDerivation;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.StandardBeaconHasher;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.PlaintextOverride;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms.DynamoDbEncryptionTransforms;
import software.amazon.cryptography.materialproviders.EncryptionContext;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.AwsKmsHierarchicalKeyring;
import software.amazon.cryptography.materialproviders.keyrings.MultiKeyring;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;
import software.amazon.cryptography.materialproviders.keystore.BeaconKeyMaterials;
import software.amazon.cryptography.materialproviders.keystore.BranchKeyMaterials;
import software.amazon.cryptography.materialproviders.keystore.GetActiveBranchKeyRequest;
import software.amazon.cryptography.materialproviders.keystore.GetActiveBranchKeyResponse;
import software.amazon.cryptography.materialproviders.keystore.GetBeaconKeyRequest;
import software.amazon.cryptography.materialproviders.keystore.GetBeaconKeyResponse;
import software.amazon.cryptography.materialproviders.keystore.GetBranchKeyVersionRequest;
import software.amazon.cryptography.materialproviders.keystore.GetBranchKeyVersionResponse;
import software.amazon.cryptography.materialproviders.keystore.GetKeyStoreInfoRequest;
import software.amazon.cryptography.materialproviders.keystore.GetKeyStoreInfoResponse;
import software.amazon.cryptography.materialproviders.keystore.KeyStore;
import software.amazon.cryptography.materialproviders.keystore.KmsConfiguration;

/**
 * A table whose beacons use a different beacon key per tenant (ConfigToInfo.dfy MakeKeySource over
 * MultiKeyStore; DynamoDbMiddlewareSupport.dfy GetKeyIdFromHeader on writes; FilterExpr.dfy
 * GetBeaconKeyId on Query and Scan; QueryTransform.dfy and ScanTransform.dfy Output, which drop
 * other tenants' items).
 *
 * <p>Items are written with a real hierarchical keyring over a key store that gives each branch key
 * ID its own branch key and beacon key, so a beacon computed with the wrong tenant's key does not
 * match.
 */
class MultiTenantKeySourceTest {

  private static final String TABLE = "table";
  private static final String TENANT = "tenant";
  private static final String SECRET = "secret";
  private static final String HINT = "hint";
  private static final String BRANCH_KEY_VERSION = "8d8d1d6c-7c4b-4d8a-9a5f-0a8b6c1e2f30";

  // Each branch key ID gets its own branch key and beacon key, and every beacon key read is
  // recorded.
  private static final class TenantKeyStore implements KeyStore {

    private final List<String> beaconKeyReads = new ArrayList<>();

    @Override
    public GetActiveBranchKeyResponse getActiveBranchKey(GetActiveBranchKeyRequest request) {
      return GetActiveBranchKeyResponse.builder()
          .branchKeyMaterials(branchKey(request.branchKeyId()))
          .build();
    }

    @Override
    public GetBranchKeyVersionResponse getBranchKeyVersion(GetBranchKeyVersionRequest request) {
      return GetBranchKeyVersionResponse.builder()
          .branchKeyMaterials(branchKey(request.branchKeyId()))
          .build();
    }

    @Override
    public GetBeaconKeyResponse getBeaconKey(GetBeaconKeyRequest request) {
      beaconKeyReads.add(request.branchKeyId());
      return GetBeaconKeyResponse.builder()
          .beaconKeyMaterials(
              BeaconKeyMaterials.builder()
                  .beaconKeyIdentifier(request.branchKeyId())
                  .encryptionContext(EncryptionContext.empty())
                  .beaconKey(beaconKey(request.branchKeyId()))
                  .build())
          .build();
    }

    @Override
    public GetKeyStoreInfoResponse getKeyStoreInfo(GetKeyStoreInfoRequest request) {
      return GetKeyStoreInfoResponse.builder()
          .keyStoreId("id")
          .keyStoreName("key-store")
          .logicalKeyStoreName("logical")
          .kmsConfiguration(KmsConfiguration.kmsKeyArn("arn:aws:kms:us-west-2:111122223333:key/k"))
          .build();
    }

    private static BranchKeyMaterials branchKey(String id) {
      return BranchKeyMaterials.builder()
          .branchKeyId(id)
          .branchKeyVersion(BRANCH_KEY_VERSION)
          .encryptionContext(EncryptionContext.empty())
          .branchKey(sha256("branch:" + id))
          .build();
    }
  }

  private static byte[] beaconKey(String tenant) {
    return sha256("beacon:" + tenant);
  }

  private static byte[] sha256(String text) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  // The hierarchical keyring picks each item's branch key from its partition key, the tenant.
  private static Keyring hierarchicalKeyring(KeyStore keyStore) {
    ItemBranchKeyIdSupplier byTenant = request -> request.attributes().get(TENANT).s();
    return AwsKmsHierarchicalKeyring.builder()
        .keyStore(keyStore)
        .branchKeyIdSupplier(byTenant)
        .ttl(Duration.ofSeconds(60))
        .build();
  }

  private static Keyring rawAesKeyring() {
    return RawAesKeyring.builder()
        .keyNamespace("ns")
        .keyName("name")
        .wrappingKey(new byte[32])
        .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
        .build();
  }

  private static ItemEncryptionSchema.Builder schema() {
    return ItemEncryptionSchema.builder().partitionKeyName(TENANT).encryptAndSign(SECRET);
  }

  private static StandardBeacon secretBeacon() {
    return StandardBeacon.builder().name(SECRET).bitLength(16).build();
  }

  private static BeaconKeySource multipleBeaconKeys(String beaconKeyFieldName) {
    return BeaconKeySource.multipleBeaconKeys(beaconKeyFieldName)
        .cacheTtl(Duration.ofSeconds(60))
        .build();
  }

  private static DynamoDbEncryptionTransforms transforms(
      ItemEncryptionSchema.Builder schema, Keyring keyring, BeaconConfig.Builder beacons) {
    return DynamoDbEncryptionTransforms.builder()
        .tableConfigs(
            DynamoDbTableEncryptionConfig.builder()
                .tableName(TABLE)
                .schema(schema.build())
                .keyring(keyring)
                .beaconConfig(beacons.build())
                .build())
        .build();
  }

  private static BeaconConfig.Builder tenantBeacons(KeyStore keyStore) {
    return BeaconConfig.builder()
        .standardBeacons(secretBeacon())
        .keyStore(keyStore)
        .keySource(multipleBeaconKeys(TENANT));
  }

  private static DynamoDbEncryptionTransforms tenantTable(TenantKeyStore keyStore) {
    return transforms(schema(), hierarchicalKeyring(keyStore), tenantBeacons(keyStore));
  }

  private static Map<String, AttributeValue> item(String tenant, String secret) {
    return TestMaps.mapOf(
        TENANT, AttributeValue.fromS(tenant), SECRET, AttributeValue.fromS(secret));
  }

  private static Map<String, AttributeValue> put(
      DynamoDbEncryptionTransforms transforms, Map<String, AttributeValue> item) {
    return transforms
        .putItemInputTransform(PutItemRequest.builder().tableName(TABLE).item(item).build())
        .item();
  }

  // The beacon of SECRET's value "alpha" under the tenant's beacon key.
  private static AttributeValue alphaBeacon(String tenant) {
    return StandardBeaconHasher.create(SECRET, 16, SECRET, false, 1)
        .getBeaconValue(
            AttributeValue.fromS("alpha"),
            BeaconKeyDerivation.deriveBeaconKey(beaconKey(tenant), SECRET),
            false,
            0);
  }

  private static QueryRequest queryForAlpha(String keyCondition, Map<String, String> names) {
    QueryRequest.Builder query =
        QueryRequest.builder()
            .tableName(TABLE)
            .keyConditionExpression(keyCondition)
            .filterExpression(SECRET + " = :s")
            .expressionAttributeValues(
                TestMaps.mapOf(
                    ":t", AttributeValue.fromS("tenant1"), ":s", AttributeValue.fromS("alpha")));
    if (!names.isEmpty()) {
      query.expressionAttributeNames(names);
    }
    return query.build();
  }

  // --- configuration ---------------------------------------------------------------------------

  // The source names the field, not a key ID, and a copy keeps it.
  @Test
  void aMultipleBeaconKeysSourceNamesItsFieldAndHasNoBeaconKeyId() {
    BeaconKeySource source = multipleBeaconKeys(TENANT);

    assertEquals(Optional.of(TENANT), source.beaconKeyFieldName());
    assertEquals(Optional.empty(), source.beaconKeyId());
    assertEquals(source, source.toBuilder().build());
    assertEquals(source.hashCode(), source.toBuilder().build().hashCode());
    assertNotEquals(multipleBeaconKeys("other").hashCode(), source.hashCode());
    assertEquals("BeaconKeySource(beaconKeyFieldName=tenant, cacheTtl=PT1M)", source.toString());
    assertNotEquals(multipleBeaconKeys("other"), source);
    assertNotEquals(
        BeaconKeySource.singleBeaconKey(TENANT).cacheTtl(Duration.ofSeconds(60)).build(), source);
  }

  @Test
  void anEncryptedBeaconKeyFieldIsRejected() {
    TenantKeyStore keyStore = new TenantKeyStore();
    BeaconConfig.Builder beacons = tenantBeacons(keyStore).keySource(multipleBeaconKeys(HINT));

    InvalidConfigurationException e =
        assertThrowsExactly(
            InvalidConfigurationException.class,
            () -> transforms(schema().encryptAndSign(HINT), rawAesKeyring(), beacons));
    assertEquals(
        "Beacon key field name hint is configured as ENCRYPT_AND_SIGN which is not allowed.",
        e.getMessage());
  }

  @Test
  void aBeaconNamedLikeTheBeaconKeyFieldIsRejected() {
    TenantKeyStore keyStore = new TenantKeyStore();
    StandardBeacon named =
        StandardBeacon.builder().name(HINT).location(SECRET).bitLength(16).build();
    BeaconConfig.Builder beacons =
        tenantBeacons(keyStore).standardBeacons(named).keySource(multipleBeaconKeys(HINT));

    InvalidConfigurationException e =
        assertThrowsExactly(
            InvalidConfigurationException.class,
            () -> transforms(schema(), rawAesKeyring(), beacons));
    assertEquals(
        "A beacon key field name of hint was configured, but there's also a beacon of that name.",
        e.getMessage());
  }

  @Test
  void aVirtualFieldNamedLikeTheBeaconKeyFieldIsRejected() {
    TenantKeyStore keyStore = new TenantKeyStore();
    VirtualField field =
        VirtualField.builder()
            .name(HINT)
            .parts(VirtualPart.builder().location(TENANT).build())
            .build();
    BeaconConfig.Builder beacons =
        tenantBeacons(keyStore).virtualFields(field).keySource(multipleBeaconKeys(HINT));

    InvalidConfigurationException e =
        assertThrowsExactly(
            InvalidConfigurationException.class,
            () -> transforms(schema(), rawAesKeyring(), beacons));
    assertEquals(
        "A beacon key field name of hint was configured, but there's also a virtual field of that name.",
        e.getMessage());
  }

  // --- writes ----------------------------------------------------------------------------------

  // The beacon key ID is the branch key ID in the item's one data key, so tenant1's item is hashed
  // with tenant1's beacon key and tenant2's with tenant2's.
  @Test
  void aWriteUsesTheBeaconKeyOfTheBranchKeyItsDataKeyIsWrappedWith() {
    TenantKeyStore keyStore = new TenantKeyStore();
    DynamoDbEncryptionTransforms transforms = tenantTable(keyStore);

    AttributeValue first = put(transforms, item("tenant1", "alpha")).get("aws_dbe_b_secret");
    AttributeValue second = put(transforms, item("tenant2", "alpha")).get("aws_dbe_b_secret");

    assertEquals(alphaBeacon("tenant1"), first);
    assertEquals(alphaBeacon("tenant2"), second);
    assertNotEquals(first, second);
    assertEquals(Arrays.asList("tenant1", "tenant2"), keyStore.beaconKeyReads);
  }

  // A key field outside the schema is not written; a signed one is.
  @Test
  void aBeaconKeyFieldOutsideTheSchemaIsNotWritten() {
    TenantKeyStore keyStore = new TenantKeyStore();
    DynamoDbEncryptionTransforms transforms =
        transforms(
            schema(),
            hierarchicalKeyring(keyStore),
            tenantBeacons(keyStore).keySource(multipleBeaconKeys(HINT)));
    Map<String, AttributeValue> withHint = new HashMap<>(item("tenant1", "alpha"));
    withHint.put(HINT, AttributeValue.fromS("tenant1"));

    Map<String, AttributeValue> written = put(transforms, withHint);

    assertFalse(written.containsKey(HINT));
    assertTrue(written.containsKey(TENANT));
  }

  @Test
  void aSignedBeaconKeyFieldIsWritten() {
    TenantKeyStore keyStore = new TenantKeyStore();
    DynamoDbEncryptionTransforms transforms =
        transforms(
            schema().signOnly(HINT),
            hierarchicalKeyring(keyStore),
            tenantBeacons(keyStore).keySource(multipleBeaconKeys(HINT)));
    Map<String, AttributeValue> withHint = new HashMap<>(item("tenant1", "alpha"));
    withHint.put(HINT, AttributeValue.fromS("tenant1"));

    assertEquals(AttributeValue.fromS("tenant1"), put(transforms, withHint).get(HINT));
  }

  @Test
  void aBeaconKeyFieldInTheEncryptionContextIsWritten() {
    TenantKeyStore keyStore = new TenantKeyStore();
    DynamoDbEncryptionTransforms transforms =
        transforms(
            schema()
                .signAndIncludePrimaryKeysInEncryptionContext(true)
                .signAndIncludeInEncryptionContext(HINT),
            hierarchicalKeyring(keyStore),
            tenantBeacons(keyStore).keySource(multipleBeaconKeys(HINT)));

    assertEquals(AttributeValue.fromS("tenant1"), put(transforms, hinted("tenant1")).get(HINT));
  }

  @Test
  void anUnsignedBeaconKeyFieldIsNotWritten() {
    TenantKeyStore keyStore = new TenantKeyStore();
    DynamoDbEncryptionTransforms transforms =
        transforms(
            schema().doNothing(HINT),
            hierarchicalKeyring(keyStore),
            tenantBeacons(keyStore).keySource(multipleBeaconKeys(HINT)));

    assertFalse(put(transforms, hinted("tenant1")).containsKey(HINT));
  }

  // The item says hint = tenant1, but its branch key is tenant2's, and the beacon follows the
  // branch key: a write never reads the beacon key field's value.
  @Test
  void aWriteIgnoresTheBeaconKeyFieldsValue() {
    TenantKeyStore keyStore = new TenantKeyStore();

    AttributeValue beacon =
        put(hintTable(keyStore, hierarchicalKeyring(keyStore)), hinted("tenant2"))
            .get("aws_dbe_b_secret");

    assertEquals(alphaBeacon("tenant2"), beacon);
    assertNotEquals(alphaBeacon("tenant1"), beacon);
  }

  // The failure the PR #16 example MultiTenantBeaconErrorsExample shows: a Raw AES keyring's data
  // key names no branch key.
  @Test
  void aWriteWhoseDataKeyIsNotAHierarchicalKeyringsIsRejected() {
    TenantKeyStore keyStore = new TenantKeyStore();
    DynamoDbEncryptionTransforms transforms =
        transforms(schema(), rawAesKeyring(), tenantBeacons(keyStore));

    InvalidConfigurationException e =
        assertThrowsExactly(
            InvalidConfigurationException.class, () -> put(transforms, item("tenant1", "alpha")));
    assertEquals("In multi-tenant mode, keyProviderId must be aws-kms-hierarchy", e.getMessage());
    assertEquals(Collections.emptyList(), keyStore.beaconKeyReads);
  }

  @Test
  void aWriteWithTwoDataKeysIsRejected() {
    TenantKeyStore keyStore = new TenantKeyStore();
    // The first data key is not a hierarchical keyring's either: the count is checked first.
    Keyring twoKeys =
        MultiKeyring.builder()
            .generator(rawAesKeyring())
            .childKeyrings(hierarchicalKeyring(keyStore))
            .build();
    DynamoDbEncryptionTransforms transforms =
        transforms(schema(), twoKeys, tenantBeacons(keyStore));

    InvalidConfigurationException e =
        assertThrowsExactly(
            InvalidConfigurationException.class, () -> put(transforms, item("tenant1", "alpha")));
    assertEquals("Encrypt header has more than one Encrypted Data Key", e.getMessage());
  }

  // The default cache keeps more than one tenant's keys (1000 entries; a single key gets 1).
  @Test
  void theDefaultCacheKeepsSeveralTenantsKeys() {
    TenantKeyStore keyStore = new TenantKeyStore();
    DynamoDbEncryptionTransforms transforms = tenantTable(keyStore);

    put(transforms, item("tenant1", "alpha"));
    put(transforms, item("tenant2", "alpha"));
    put(transforms, item("tenant1", "beta"));

    assertEquals(Arrays.asList("tenant1", "tenant2"), keyStore.beaconKeyReads);
  }

  // --- Query and Scan input ---------------------------------------------------------------------

  @Test
  void aQueryUsesTheBeaconKeyOfTheTenantItNames() {
    TenantKeyStore keyStore = new TenantKeyStore();

    QueryRequest rewritten =
        tenantTable(keyStore)
            .queryInputTransform(queryForAlpha(TENANT + " = :t", Collections.emptyMap()));

    assertEquals(alphaBeacon("tenant1"), rewritten.expressionAttributeValues().get(":s"));
    assertEquals(Collections.singletonList("tenant1"), keyStore.beaconKeyReads);
  }

  // test/DDBSupport.dfy TestMulti: the field may be named through the names map.
  @Test
  void theTenantMayBeNamedThroughTheNamesMap() {
    TenantKeyStore keyStore = new TenantKeyStore();

    QueryRequest rewritten =
        tenantTable(keyStore)
            .queryInputTransform(queryForAlpha("#t = :t", Collections.singletonMap("#t", TENANT)));

    assertEquals(alphaBeacon("tenant1"), rewritten.expressionAttributeValues().get(":s"));
  }

  // The failure the PR #16 example shows: a search with a beacon that names no tenant.
  @Test
  void aScanWithABeaconThatNamesNoTenantIsRejected() {
    ScanRequest scan =
        ScanRequest.builder()
            .tableName(TABLE)
            .filterExpression(SECRET + " = :s")
            .expressionAttributeValues(
                Collections.singletonMap(":s", AttributeValue.fromS("alpha")))
            .build();
    TenantKeyStore keyStore = new TenantKeyStore();

    UnsupportedRequestException e =
        assertThrowsExactly(
            UnsupportedRequestException.class,
            () -> tenantTable(keyStore).scanInputTransform(scan));
    assertEquals("Need KeyId because of beacon secret but no KeyId found in query", e.getMessage());
  }

  @Test
  void aQueryNamingTwoTenantsIsRejected() {
    QueryRequest query =
        QueryRequest.builder()
            .tableName(TABLE)
            .keyConditionExpression(TENANT + " = :t")
            .filterExpression(TENANT + " = :u OR " + SECRET + " = :s")
            .expressionAttributeValues(
                TestMaps.mapOf(
                    ":t", AttributeValue.fromS("tenant1"),
                    ":u", AttributeValue.fromS("tenant2"),
                    ":s", AttributeValue.fromS("alpha")))
            .build();

    UnsupportedRequestException e =
        assertThrowsExactly(
            UnsupportedRequestException.class,
            () -> tenantTable(new TenantKeyStore()).queryInputTransform(query));
    assertEquals("Multiple values found for tenant in query.", e.getMessage());
  }

  @Test
  void aTenantNamedTwiceIsOneTenant() {
    QueryRequest query =
        QueryRequest.builder()
            .tableName(TABLE)
            .keyConditionExpression(TENANT + " = :t")
            .filterExpression(TENANT + " = :t AND " + SECRET + " = :s")
            .expressionAttributeValues(
                TestMaps.mapOf(
                    ":t", AttributeValue.fromS("tenant1"), ":s", AttributeValue.fromS("alpha")))
            .build();

    QueryRequest rewritten = tenantTable(new TenantKeyStore()).queryInputTransform(query);

    assertEquals(alphaBeacon("tenant1"), rewritten.expressionAttributeValues().get(":s"));
  }

  // The tenant is looked for before anything else, so a value the request lacks is reported by
  // that search.
  @Test
  void aValueTheRequestLacksIsRejected() {
    ScanRequest scan =
        ScanRequest.builder()
            .tableName(TABLE)
            .filterExpression(SECRET + " = :s AND " + TENANT + " = :x")
            .expressionAttributeValues(
                Collections.singletonMap(":s", AttributeValue.fromS("alpha")))
            .build();

    UnsupportedRequestException e =
        assertThrowsExactly(
            UnsupportedRequestException.class,
            () -> tenantTable(new TenantKeyStore()).scanInputTransform(scan));
    assertEquals(":x not found in ExpressionAttributeValueMap", e.getMessage());
  }

  // FilterExpr.dfy KeyIdFromPart looks the compound beacon up by its token as written, so one
  // named through the names map gives no tenant (the same rule as the number of queries).
  @Test
  void aCompoundBeaconNamedThroughTheNamesMapGivesNoTenant() {
    TenantKeyStore keyStore = new TenantKeyStore();
    DynamoDbEncryptionTransforms transforms =
        transforms(
            schema(),
            hierarchicalKeyring(keyStore),
            tenantBeacons(keyStore).compoundBeacons(tenantSecretCompound(true)));
    ScanRequest scan =
        ScanRequest.builder()
            .tableName(TABLE)
            .filterExpression("#c = :c")
            .expressionAttributeNames(Collections.singletonMap("#c", "compound"))
            .expressionAttributeValues(
                Collections.singletonMap(":c", AttributeValue.fromS("T-tenant1.S-alpha")))
            .build();

    UnsupportedRequestException e =
        assertThrowsExactly(
            UnsupportedRequestException.class, () -> transforms.scanInputTransform(scan));
    assertEquals("Need KeyId for beacon secret but no KeyId found in query.", e.getMessage());
  }

  // A search that computes no beacon needs no tenant, and reads no beacon key.
  @Test
  void aScanThatNeedsNoBeaconNeedsNoTenant() {
    ScanRequest scan =
        ScanRequest.builder()
            .tableName(TABLE)
            .filterExpression(TENANT + " = :t")
            .expressionAttributeValues(Collections.singletonMap(":t", AttributeValue.fromN("1")))
            .build();
    TenantKeyStore keyStore = new TenantKeyStore();

    ScanRequest rewritten = tenantTable(keyStore).scanInputTransform(scan);

    assertEquals(TENANT + " = :t", rewritten.filterExpression());
    assertEquals(Collections.emptyList(), keyStore.beaconKeyReads);
  }

  private static CompoundBeacon tenantSecretCompound(boolean withEncryptedPart) {
    CompoundBeacon.Builder compound =
        CompoundBeacon.builder()
            .name("compound")
            .separator('.')
            .signed(SignedPart.builder().name(TENANT).prefix("T-").build());
    if (withEncryptedPart) {
      compound.encrypted(EncryptedPart.builder().beacon(secretBeacon()).prefix("S-").build());
    }
    return compound.build();
  }

  // FilterExpr.dfy KeyIdFromPart: the tenant may come from a compound beacon's signed part.
  @Test
  void theTenantMayComeFromACompoundBeaconsSignedPart() {
    TenantKeyStore keyStore = new TenantKeyStore();
    DynamoDbEncryptionTransforms transforms =
        transforms(
            schema(),
            hierarchicalKeyring(keyStore),
            tenantBeacons(keyStore).compoundBeacons(tenantSecretCompound(true)));
    ScanRequest scan =
        ScanRequest.builder()
            .tableName(TABLE)
            .filterExpression("compound = :c")
            .expressionAttributeValues(
                Collections.singletonMap(":c", AttributeValue.fromS("T-tenant1.S-alpha")))
            .build();

    transforms.scanInputTransform(scan);

    assertEquals(Collections.singletonList("tenant1"), keyStore.beaconKeyReads);
  }

  // A compound value of signed parts only needs no beacon key, so no tenant either.
  @Test
  void aCompoundBeaconOfSignedPartsNeedsNoTenant() {
    TenantKeyStore keyStore = new TenantKeyStore();
    DynamoDbEncryptionTransforms transforms =
        transforms(
            schema(),
            hierarchicalKeyring(keyStore),
            tenantBeacons(keyStore)
                .keySource(multipleBeaconKeys(HINT))
                .compoundBeacons(tenantSecretCompound(false)));
    ScanRequest scan =
        ScanRequest.builder()
            .tableName(TABLE)
            .filterExpression("compound = :c")
            .expressionAttributeValues(
                Collections.singletonMap(":c", AttributeValue.fromS("T-tenant1")))
            .build();

    assertEquals(
        AttributeValue.fromS("T-tenant1"),
        transforms.scanInputTransform(scan).expressionAttributeValues().get(":c"));
  }

  @Test
  void aCompoundBeaconWithAnEncryptedPartNeedsATenant() {
    TenantKeyStore keyStore = new TenantKeyStore();
    DynamoDbEncryptionTransforms transforms =
        transforms(
            schema(),
            hierarchicalKeyring(keyStore),
            tenantBeacons(keyStore)
                .keySource(multipleBeaconKeys(HINT))
                .compoundBeacons(tenantSecretCompound(true)));
    ScanRequest scan =
        ScanRequest.builder()
            .tableName(TABLE)
            .filterExpression("compound = :c")
            .expressionAttributeValues(
                Collections.singletonMap(":c", AttributeValue.fromS("T-tenant1.S-alpha")))
            .build();

    UnsupportedRequestException e =
        assertThrowsExactly(
            UnsupportedRequestException.class, () -> transforms.scanInputTransform(scan));
    assertEquals("Need KeyId for beacon secret but no KeyId found in query.", e.getMessage());
  }

  // --- Query and Scan output --------------------------------------------------------------------

  // Both items say hint = tenant1 and match the filter, but the second one's data key is wrapped
  // with tenant2's branch key, so it is left out, and Count follows.
  @Test
  void aResultItemOfAnotherTenantIsDropped() {
    TenantKeyStore keyStore = new TenantKeyStore();
    DynamoDbEncryptionTransforms transforms = hintTable(keyStore, hierarchicalKeyring(keyStore));
    Map<String, AttributeValue> mine = put(transforms, hinted("tenant1"));
    Map<String, AttributeValue> theirs = put(transforms, hinted("tenant2"));

    ScanResponse response =
        transforms.scanOutputTransform(
            scanForHintAndAlpha(),
            ScanResponse.builder().items(Arrays.asList(mine, theirs)).count(2).build());

    assertEquals(Collections.singletonList(hinted("tenant1")), response.items());
    assertEquals(1, response.count());
  }

  // The tenant check runs only when the request names a tenant (QueryTransform.dfy and
  // ScanTransform.dfy Output), so a request that names none gets every tenant's items. The filter
  // compares a value with the tenant attribute, but the table's beacon key field is the hint
  // attribute, so the value names no tenant.
  @Test
  void aRequestThatNamesNoTenantKeepsEveryTenantsItems() {
    TenantKeyStore keyStore = new TenantKeyStore();
    DynamoDbEncryptionTransforms transforms = hintTable(keyStore, hierarchicalKeyring(keyStore));
    Map<String, AttributeValue> mine = put(transforms, hinted("tenant1"));
    Map<String, AttributeValue> theirs = put(transforms, hinted("tenant2"));
    ScanRequest scan =
        ScanRequest.builder()
            .tableName(TABLE)
            .filterExpression(TENANT + " <> :t")
            .expressionAttributeValues(
                Collections.singletonMap(":t", AttributeValue.fromS("nobody")))
            .build();

    ScanResponse response =
        transforms.scanOutputTransform(
            scan, ScanResponse.builder().items(Arrays.asList(mine, theirs)).count(2).build());

    assertEquals(Arrays.asList(hinted("tenant1"), hinted("tenant2")), response.items());
    assertEquals(2, response.count());
  }

  // QueryTransform.dfy and ScanTransform.dfy Output encode the named tenant before checking any
  // item; a lone surrogate has no UTF-8 form.
  @Test
  void aResultOfARequestNamingATenantThatIsNotUnicodeIsRejected() {
    TenantKeyStore keyStore = new TenantKeyStore();
    DynamoDbEncryptionTransforms transforms = hintTable(keyStore, hierarchicalKeyring(keyStore));
    // An item whose header can't be parsed fails if it is decrypted, so a check after the
    // items would report that failure instead.
    Map<String, AttributeValue> broken = new HashMap<>(put(transforms, hinted("tenant1")));
    broken.put("aws_dbe_head", AttributeValue.fromB(SdkBytes.fromByteArray(new byte[] {9})));
    ScanRequest scan =
        ScanRequest.builder()
            .tableName(TABLE)
            .filterExpression(HINT + " = :h")
            .expressionAttributeValues(
                Collections.singletonMap(":h", AttributeValue.fromS("tenant\uD800")))
            .build();
    ScanResponse response =
        ScanResponse.builder().items(Collections.singletonList(broken)).count(1).build();

    UnsupportedRequestException thrown =
        assertThrowsExactly(
            UnsupportedRequestException.class,
            () -> transforms.scanOutputTransform(scan, response));
    assertEquals("A beacon key ID in the request is not valid UTF-8.", thrown.getMessage());
  }

  // An item with no header was read as plaintext under the plaintext policy; it has no tenant to
  // check, so it is kept.
  @Test
  void aPlaintextResultItemIsKept() {
    TenantKeyStore keyStore = new TenantKeyStore();
    DynamoDbEncryptionTransforms transforms =
        DynamoDbEncryptionTransforms.builder()
            .tableConfigs(
                DynamoDbTableEncryptionConfig.builder()
                    .tableName(TABLE)
                    .schema(schema().build())
                    .keyring(hierarchicalKeyring(keyStore))
                    .beaconConfig(tenantBeacons(keyStore).build())
                    .plaintextOverride(
                        PlaintextOverride.FORBID_PLAINTEXT_WRITE_ALLOW_PLAINTEXT_READ)
                    .build())
            .build();
    Map<String, AttributeValue> encrypted = put(transforms, item("tenant1", "alpha"));

    QueryResponse response =
        transforms.queryOutputTransform(
            queryForAlpha(TENANT + " = :t", Collections.emptyMap()),
            QueryResponse.builder()
                .items(Arrays.asList(encrypted, item("tenant1", "alpha")))
                .build());

    assertEquals(
        Arrays.asList(item("tenant1", "alpha"), item("tenant1", "alpha")), response.items());
  }

  // An item written with two data keys (here by a multi keyring) can't be attributed to one tenant.
  @Test
  void aResultItemWithTwoDataKeysIsRejected() {
    TenantKeyStore keyStore = new TenantKeyStore();
    Keyring twoKeys =
        MultiKeyring.builder()
            .generator(hierarchicalKeyring(keyStore))
            .childKeyrings(rawAesKeyring())
            .build();
    BeaconConfig.Builder singleKey =
        tenantBeacons(keyStore)
            .keySource(
                BeaconKeySource.singleBeaconKey("tenant1")
                    .cacheTtl(Duration.ofSeconds(60))
                    .build());
    Map<String, AttributeValue> twoKeyItem =
        put(transforms(schema().signOnly(HINT), twoKeys, singleKey), hinted("tenant1"));
    DynamoDbEncryptionTransforms reader = hintTable(keyStore, hierarchicalKeyring(keyStore));

    InvalidItemException e =
        assertThrowsExactly(
            InvalidItemException.class,
            () ->
                reader.scanOutputTransform(
                    scanForHintAndAlpha(),
                    ScanResponse.builder().items(Collections.singletonList(twoKeyItem)).build()));
    assertEquals(
        "Scan result item at index 0 has more than one Encrypted Data Key", e.getMessage());
  }

  // The key field is a signed attribute other than the partition key, so an item can name tenant1
  // while its branch key is the partition key's tenant.
  private static DynamoDbEncryptionTransforms hintTable(KeyStore keyStore, Keyring keyring) {
    return transforms(
        schema().signOnly(HINT),
        keyring,
        tenantBeacons(keyStore).keySource(multipleBeaconKeys(HINT)));
  }

  private static Map<String, AttributeValue> hinted(String tenant) {
    return TestMaps.mapOf(
        TENANT, AttributeValue.fromS(tenant),
        HINT, AttributeValue.fromS("tenant1"),
        SECRET, AttributeValue.fromS("alpha"));
  }

  private static ScanRequest scanForHintAndAlpha() {
    return ScanRequest.builder()
        .tableName(TABLE)
        .filterExpression(HINT + " = :h AND " + SECRET + " = :s")
        .expressionAttributeValues(
            TestMaps.mapOf(
                ":h", AttributeValue.fromS("tenant1"), ":s", AttributeValue.fromS("alpha")))
        .build();
  }
}
