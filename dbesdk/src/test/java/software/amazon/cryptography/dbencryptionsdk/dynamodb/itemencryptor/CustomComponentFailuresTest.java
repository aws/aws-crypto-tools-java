// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.BeaconKeySource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.DynamoDbTableEncryptionConfig;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.StandardBeacon;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestKeyStore;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestMaps;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.AccessDeniedException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.BranchKeyResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.CustomComponentException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.CustomComponentResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KeyStoreTableResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KeyringResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KmsKeyResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.RetryKind;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ServiceException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ThrottlingException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.VerificationFailedException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.mpl.CallerComponents;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms.DynamoDbEncryptionTransforms;
import software.amazon.cryptography.materialproviders.CryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.DecryptMaterialsRequest;
import software.amazon.cryptography.materialproviders.DecryptMaterialsResponse;
import software.amazon.cryptography.materialproviders.GetEncryptionMaterialsRequest;
import software.amazon.cryptography.materialproviders.GetEncryptionMaterialsResponse;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.OnDecryptRequest;
import software.amazon.cryptography.materialproviders.OnDecryptResponse;
import software.amazon.cryptography.materialproviders.OnEncryptRequest;
import software.amazon.cryptography.materialproviders.OnEncryptResponse;
import software.amazon.cryptography.materialproviders.cache.CryptographicMaterialsCache;
import software.amazon.cryptography.materialproviders.cache.DeleteCacheEntryRequest;
import software.amazon.cryptography.materialproviders.cache.DeleteCacheEntryResponse;
import software.amazon.cryptography.materialproviders.cache.GetCacheEntryRequest;
import software.amazon.cryptography.materialproviders.cache.GetCacheEntryResponse;
import software.amazon.cryptography.materialproviders.cache.PutCacheEntryRequest;
import software.amazon.cryptography.materialproviders.cache.PutCacheEntryResponse;
import software.amazon.cryptography.materialproviders.cmm.DefaultCryptographicMaterialsManager;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.MultiKeyring;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;

/**
 * A failure inside a keyring, materials manager or beacon key store that the caller implemented
 * reaches the caller as one DB-ESDK exception: the same kind for a library exception, the AWS kind
 * for an AWS SDK exception, otherwise {@link CustomComponentException}, with the component's
 * exception as the cause. {@code resource()} is the exception's own resource when it has one, and
 * otherwise names the component: a keyring, the beacon key a key store was reading, or another
 * component by its class.
 */
class CustomComponentFailuresTest {

  private static final ItemEncryptionSchema SCHEMA =
      ItemEncryptionSchema.builder().partitionKeyName("pk").encryptAndSign("secret").build();
  private static final Map<String, AttributeValue> ITEM =
      TestMaps.mapOf(
          "pk", AttributeValue.fromS("key"),
          "secret", AttributeValue.fromS("hidden"));
  private static final Keyring RAW_AES = rawAes();
  private static final KeyringResource FAILING_KEYRING =
      KeyringResource.of(FailingKeyring.class.getName());

  private static Keyring rawAes() {
    byte[] key = new byte[32];
    Arrays.fill(key, (byte) 1);
    return RawAesKeyring.builder()
        .keyNamespace("namespace")
        .keyName("key")
        .wrappingKey(key)
        .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
        .build();
  }

  /** The caller's keyring: it wraps a Raw AES keyring and throws on encrypt, decrypt or neither. */
  static class FailingKeyring implements Keyring {

    private final RuntimeException onEncrypt;
    private final RuntimeException onDecrypt;

    FailingKeyring(RuntimeException onEncrypt, RuntimeException onDecrypt) {
      this.onEncrypt = onEncrypt;
      this.onDecrypt = onDecrypt;
    }

    @Override
    public OnEncryptResponse onEncrypt(OnEncryptRequest request) {
      if (onEncrypt != null) {
        throw onEncrypt;
      }
      return RAW_AES.onEncrypt(request);
    }

    @Override
    public OnDecryptResponse onDecrypt(OnDecryptRequest request) {
      if (onDecrypt != null) {
        throw onDecrypt;
      }
      return RAW_AES.onDecrypt(request);
    }
  }

  private static DynamoDbItemEncryptor encryptor(Keyring keyring) {
    return DynamoDbItemEncryptor.builder()
        .logicalTableName("table")
        .schema(SCHEMA)
        .keyring(keyring)
        .build();
  }

  private static Map<String, AttributeValue> encrypted() {
    return encryptor(RAW_AES).encryptItem(ITEM).encryptedItem();
  }

  @Test
  void aKeyringsOwnExceptionOnEncryptIsACustomComponentFailure() {
    IllegalStateException callers = new IllegalStateException("keyring bug");

    CustomComponentException thrown =
        assertThrowsExactly(
            CustomComponentException.class,
            () -> encryptor(new FailingKeyring(callers, null)).encryptItem(ITEM));

    assertSame(callers, thrown.getCause());
    assertEquals(callers.getMessage(), thrown.getMessage());
    assertEquals(Optional.of(FAILING_KEYRING), thrown.resource());
    assertFalse(thrown.retryable());
  }

  @Test
  void aKeyringsOwnExceptionOnDecryptIsACustomComponentFailure() {
    Map<String, AttributeValue> stored = encrypted();
    IllegalStateException callers = new IllegalStateException("keyring bug");

    CustomComponentException thrown =
        assertThrowsExactly(
            CustomComponentException.class,
            () -> encryptor(new FailingKeyring(null, callers)).decryptItem(stored));

    assertSame(callers, thrown.getCause());
    assertEquals(Optional.of(FAILING_KEYRING), thrown.resource());
  }

  // CustomKeyringErrorsExample: a throttled keyring stays retryable, and resource() names it.
  @Test
  void anMplExceptionFromAKeyringKeepsItsKindAndNamesTheKeyring() {
    software.amazon.cryptography.materialproviders.exceptions.ThrottlingException throttled =
        new software.amazon.cryptography.materialproviders.exceptions.ThrottlingException(
            "slow down");

    ThrottlingException thrown =
        assertThrowsExactly(
            ThrottlingException.class,
            () -> encryptor(new FailingKeyring(throttled, null)).encryptItem(ITEM));

    assertSame(throttled, thrown.getCause());
    assertEquals(throttled.getMessage(), thrown.getMessage());
    assertEquals(Optional.of(RetryKind.THROTTLING), thrown.retryKind());
    assertEquals(Optional.of(FAILING_KEYRING), thrown.resource());
  }

  // CustomKeyringErrorsExample: a keyring's own failed check is a verification failure.
  @Test
  void anMplVerificationFailureFromAKeyringIsAVerificationFailure() {
    Map<String, AttributeValue> stored = encrypted();
    software.amazon.cryptography.materialproviders.exceptions.CryptographicException revoked =
        new software.amazon.cryptography.materialproviders.exceptions.CryptographicException(
            "revoked");

    VerificationFailedException thrown =
        assertThrowsExactly(
            VerificationFailedException.class,
            () -> encryptor(new FailingKeyring(null, revoked)).decryptItem(stored));

    assertSame(revoked, thrown.getCause());
    assertFalse(thrown.retryable());
    assertEquals(Optional.of(FAILING_KEYRING), thrown.resource());
  }

  // The MPL's multi keyring and default materials manager pass the caller's keyring's exceptions
  // through unchanged, so that keyring isn't wrapped and can't be named; its MPL
  // CustomComponentException still reaches the caller as that kind, with it as the cause, on both
  // legs. On encrypt it passes through StructuredEncryption's own CustomComponentException; on
  // decrypt the multi keyring reports it as a failed attempt.
  @Test
  void anMplCustomComponentExceptionUnderAnMplComponentKeepsItsKind() {
    software.amazon.cryptography.materialproviders.exceptions.CustomComponentException own =
        new software.amazon.cryptography.materialproviders.exceptions.CustomComponentException(
            "tenant key disabled");
    FailingKeyring failing = new FailingKeyring(own, own);
    Map<String, DynamoDbItemEncryptor> encryptors = new LinkedHashMap<>();
    encryptors.put("multi keyring", encryptor(MultiKeyring.builder().generator(failing).build()));
    encryptors.put(
        "default materials manager",
        encryptor(DefaultCryptographicMaterialsManager.create(failing)));
    Map<String, AttributeValue> stored = encrypted();

    encryptors.forEach(
        (under, encryptor) -> {
          Map<String, CustomComponentException> legs = new LinkedHashMap<>();
          legs.put(
              "encrypt",
              assertThrowsExactly(
                  CustomComponentException.class, () -> encryptor.encryptItem(ITEM), under));
          legs.put(
              "decrypt",
              assertThrowsExactly(
                  CustomComponentException.class, () -> encryptor.decryptItem(stored), under));
          legs.forEach(
              (leg, thrown) -> {
                String label = leg + " under the " + under;
                assertSame(own, thrown.getCause(), label);
                assertFalse(thrown.retryable(), label);
                assertEquals(Optional.empty(), thrown.resource(), label);
              });
          assertEquals("tenant key disabled", legs.get("encrypt").getMessage(), under);
        });
  }

  // The exception's own resource is more specific than the keyring, which stays in the cause chain.
  @Test
  void anExceptionsOwnResourceWinsOverTheKeyring() {
    String keyArn = "arn:aws:kms:us-west-2:111122223333:key/k";
    software.amazon.cryptography.materialproviders.exceptions.ValidationException invalid =
        new software.amazon.cryptography.materialproviders.exceptions.ValidationException(
            "bad key",
            null,
            software.amazon.cryptography.materialproviders.exceptions.Service.KMS,
            software.amazon.cryptography.materialproviders.exceptions.KmsKeyResource.of(keyArn));

    ValidationException thrown =
        assertThrowsExactly(
            ValidationException.class,
            () -> encryptor(new FailingKeyring(invalid, null)).encryptItem(ITEM));

    assertEquals(Optional.of(KmsKeyResource.of(keyArn)), thrown.resource());
    assertSame(invalid, thrown.getCause());
  }

  // A failed conditional write that the component made itself, as in
  // CustomBranchKeyIdSupplierErrorsExample.
  @Test
  void anAwsSdkExceptionFromAKeyringGetsTheAwsKind() {
    AwsServiceException conditionFailed =
        AwsServiceException.builder()
            .message("The conditional request failed")
            .statusCode(400)
            .awsErrorDetails(
                AwsErrorDetails.builder().errorCode("ConditionalCheckFailedException").build())
            .build();

    ServiceException thrown =
        assertThrowsExactly(
            ServiceException.class,
            () -> encryptor(new FailingKeyring(conditionFailed, null)).encryptItem(ITEM));

    assertSame(conditionFailed, thrown.getCause());
    assertEquals(Optional.of("ConditionalCheckFailedException"), thrown.errorCode());
    assertFalse(thrown.retryable());
    assertEquals(Optional.of(FAILING_KEYRING), thrown.resource());
  }

  @Test
  void aDbEsdkExceptionFromAKeyringReachesTheCallerUnchanged() {
    ThrottlingException own =
        ThrottlingException.builder().message("mine").retryKind(RetryKind.THROTTLING).build();

    assertSame(
        own,
        assertThrowsExactly(
            ThrottlingException.class,
            () -> encryptor(new FailingKeyring(own, null)).encryptItem(ITEM)));
  }

  /** The caller's materials manager: it throws {@code failure} on every call. */
  static class FailingMaterialsManager implements CryptographicMaterialsManager {

    private final RuntimeException failure;

    FailingMaterialsManager(RuntimeException failure) {
      this.failure = failure;
    }

    @Override
    public GetEncryptionMaterialsResponse getEncryptionMaterials(
        GetEncryptionMaterialsRequest request) {
      throw failure;
    }

    @Override
    public DecryptMaterialsResponse decryptMaterials(DecryptMaterialsRequest request) {
      throw failure;
    }
  }

  private static final CustomComponentResource FAILING_MATERIALS_MANAGER =
      CustomComponentResource.of(FailingMaterialsManager.class.getName());

  private static DynamoDbItemEncryptor encryptor(CryptographicMaterialsManager materialsManager) {
    return DynamoDbItemEncryptor.builder()
        .logicalTableName("table")
        .schema(SCHEMA)
        .cmm(materialsManager)
        .build();
  }

  @Test
  void aMaterialsManagersOwnExceptionIsACustomComponentFailure() {
    IllegalStateException callers = new IllegalStateException("cmm bug");
    DynamoDbItemEncryptor encryptor = encryptor(new FailingMaterialsManager(callers));

    CustomComponentException thrown =
        assertThrowsExactly(CustomComponentException.class, () -> encryptor.encryptItem(ITEM));

    assertSame(callers, thrown.getCause());
    assertEquals(Optional.of(FAILING_MATERIALS_MANAGER), thrown.resource());
    Map<String, AttributeValue> stored = encrypted();
    CustomComponentException onDecrypt =
        assertThrowsExactly(CustomComponentException.class, () -> encryptor.decryptItem(stored));
    assertSame(callers, onDecrypt.getCause());
    assertEquals(Optional.of(FAILING_MATERIALS_MANAGER), onDecrypt.resource());
  }

  // CustomKeyringErrorsExample's rule for a materials manager: the MPL kind, and resource() names
  // it.
  @Test
  void anMplExceptionFromAMaterialsManagerKeepsItsKindAndNamesTheMaterialsManager() {
    software.amazon.cryptography.materialproviders.exceptions.ThrottlingException throttled =
        new software.amazon.cryptography.materialproviders.exceptions.ThrottlingException(
            "slow down", null, null, null);

    ThrottlingException thrown =
        assertThrowsExactly(
            ThrottlingException.class,
            () -> encryptor(new FailingMaterialsManager(throttled)).encryptItem(ITEM));

    assertSame(throttled, thrown.getCause());
    assertEquals(Optional.of(FAILING_MATERIALS_MANAGER), thrown.resource());
    assertEquals(Optional.of(RetryKind.THROTTLING), thrown.retryKind());
  }

  @Test
  void aMaterialsManagersExceptionKeepsItsOwnResource() {
    String keyArn = "arn:aws:kms:us-west-2:111122223333:key/k";
    software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException denied =
        new software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException(
            "denied",
            null,
            software.amazon.cryptography.materialproviders.exceptions.Service.KMS,
            software.amazon.cryptography.materialproviders.exceptions.KmsKeyResource.of(keyArn));
    Map<String, AttributeValue> stored = encrypted();

    AccessDeniedException thrown =
        assertThrowsExactly(
            AccessDeniedException.class,
            () -> encryptor(new FailingMaterialsManager(denied)).decryptItem(stored));

    assertSame(denied, thrown.getCause());
    assertEquals(Optional.of(KmsKeyResource.of(keyArn)), thrown.resource());
  }

  // A throttled AWS call that the component let through stays retryable.
  @Test
  void aRetryableAwsSdkExceptionFromAKeyringStaysRetryable() {
    AwsServiceException throttled =
        AwsServiceException.builder()
            .message("Rate exceeded")
            .statusCode(400)
            .awsErrorDetails(AwsErrorDetails.builder().errorCode("ThrottlingException").build())
            .build();

    ThrottlingException thrown =
        assertThrowsExactly(
            ThrottlingException.class,
            () -> encryptor(new FailingKeyring(throttled, null)).encryptItem(ITEM));

    assertSame(throttled, thrown.getCause());
    assertEquals(Optional.of(RetryKind.THROTTLING), thrown.retryKind());
    assertEquals(Optional.of(FAILING_KEYRING), thrown.resource());
  }

  // A keyring's attempts are classified as the MPL keyrings' are: listed in failures(), with the
  // StructuredEncryption exception as the cause.
  @Test
  void aKeyringsFailedAttemptsAreClassifiedAsTheMplsAre() {
    Map<String, AttributeValue> stored = encrypted();
    software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException denied =
        new software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException(
            "denied");
    software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException attempts =
        new software.amazon.cryptography.materialproviders.exceptions.NoMatchingDataKeyException(
            "none", Collections.singletonList(denied));

    AccessDeniedException thrown =
        assertThrowsExactly(
            AccessDeniedException.class,
            () -> encryptor(new FailingKeyring(null, attempts)).decryptItem(stored));

    assertSame(denied, thrown.failures().get(0).getCause());
    assertSame(
        software.amazon.cryptography.structuredencryption.exceptions.NoMatchingDataKeyException
            .class,
        thrown.getCause().getClass());
    assertSame(attempts, thrown.getCause().getCause());
  }

  @Test
  void anErrorFromAKeyringIsNotConverted() {
    AssertionError broken = new AssertionError("broken");
    Keyring throwingError =
        new FailingKeyring(null, null) {
          @Override
          public OnEncryptResponse onEncrypt(OnEncryptRequest request) {
            throw broken;
          }
        };

    assertSame(
        broken,
        assertThrowsExactly(
            AssertionError.class, () -> encryptor(throwingError).encryptItem(ITEM)));
  }

  @Test
  void theMplsOwnKeyringIsNotWrapped() {
    assertSame(RAW_AES, CallerComponents.keyring(RAW_AES));
  }

  private static DynamoDbEncryptionTransforms transforms(Keyring keyring, BeaconConfig beacons) {
    DynamoDbTableEncryptionConfig.Builder table =
        DynamoDbTableEncryptionConfig.builder().tableName("t").schema(SCHEMA).keyring(keyring);
    if (beacons != null) {
      table.beaconConfig(beacons);
    }
    return DynamoDbEncryptionTransforms.builder().tableConfigs(table.build()).build();
  }

  private static PutItemRequest put() {
    return PutItemRequest.builder().tableName("t").item(ITEM).build();
  }

  // CustomKeyringErrorsExample writes through the interceptor, which runs these transforms.
  @Test
  void aWriteThroughTheTransformsConvertsTheKeyringsFailure() {
    software.amazon.cryptography.materialproviders.exceptions.ThrottlingException throttled =
        new software.amazon.cryptography.materialproviders.exceptions.ThrottlingException(
            "slow down");

    ThrottlingException thrown =
        assertThrowsExactly(
            ThrottlingException.class,
            () ->
                transforms(new FailingKeyring(throttled, null), null).putItemInputTransform(put()));

    assertSame(throttled, thrown.getCause());
    assertEquals(Optional.of(FAILING_KEYRING), thrown.resource());
  }

  // A beacon key read from a key store the caller implemented names the beacon key it was reading.
  @Test
  void aKeyStoresOwnExceptionOnABeaconKeyReadIsACustomComponentFailure() {
    IllegalStateException callers = new IllegalStateException("key store bug");
    BeaconConfig beacons =
        BeaconConfig.builder()
            .standardBeacons(StandardBeacon.builder().name("secret").bitLength(16).build())
            .keyStore(TestKeyStore.failingBeaconKeyReads(callers))
            .keySource(
                BeaconKeySource.singleBeaconKey("beacon-key")
                    .cacheTtl(Duration.ofSeconds(60))
                    .build())
            .build();

    CustomComponentException thrown =
        assertThrowsExactly(
            CustomComponentException.class,
            () -> transforms(RAW_AES, beacons).putItemInputTransform(put()));

    assertSame(callers, thrown.getCause());
    assertEquals(Optional.of(BranchKeyResource.of("beacon-key")), thrown.resource());
  }

  // Configuring a table reads the key store's name.
  @Test
  void aKeyStoresOwnExceptionOnTheKeyStoreNameIsACustomComponentFailure() {
    IllegalStateException callers = new IllegalStateException("key store bug");
    BeaconConfig.Builder beacons =
        BeaconConfig.builder()
            .standardBeacons(StandardBeacon.builder().name("secret").bitLength(16).build())
            .keyStore(TestKeyStore.failingKeyStoreInfo(callers))
            .keySource(
                BeaconKeySource.singleBeaconKey("beacon-key")
                    .cacheTtl(Duration.ofSeconds(60))
                    .build());

    CustomComponentException thrown =
        assertThrowsExactly(
            CustomComponentException.class, () -> transforms(RAW_AES, beacons.build()));

    assertSame(callers, thrown.getCause());
    assertEquals(
        Optional.of(CustomComponentResource.of(TestKeyStore.class.getName())), thrown.resource());
  }

  // A beacon key cache the caller implemented is named by its class.
  @Test
  void aCachesOwnExceptionIsACustomComponentFailure() {
    IllegalStateException callers = new IllegalStateException("cache bug");
    CryptographicMaterialsCache failing = new FailingCache(callers, callers);
    BeaconConfig beacons =
        BeaconConfig.builder()
            .standardBeacons(StandardBeacon.builder().name("secret").bitLength(16).build())
            .keyStore(TestKeyStore.returning(new byte[32]))
            .keySource(
                BeaconKeySource.singleBeaconKey("beacon-key")
                    .cacheTtl(Duration.ofSeconds(60))
                    .cache(failing)
                    .build())
            .build();

    CustomComponentException thrown =
        assertThrowsExactly(
            CustomComponentException.class,
            () -> transforms(RAW_AES, beacons).putItemInputTransform(put()));

    assertSame(callers, thrown.getCause());
    assertEquals(
        Optional.of(CustomComponentResource.of(FailingCache.class.getName())), thrown.resource());
  }

  // A cache whose get finds nothing reaches putCacheEntry, which is named the same way.
  @Test
  void aCachesOwnExceptionOnAPutIsACustomComponentFailure() {
    IllegalStateException callers = new IllegalStateException("cache bug");
    BeaconConfig beacons =
        BeaconConfig.builder()
            .standardBeacons(StandardBeacon.builder().name("secret").bitLength(16).build())
            .keyStore(TestKeyStore.returning(new byte[32]))
            .keySource(
                BeaconKeySource.singleBeaconKey("beacon-key")
                    .cacheTtl(Duration.ofSeconds(60))
                    .cache(new FailingCache(null, callers))
                    .build())
            .build();

    CustomComponentException thrown =
        assertThrowsExactly(
            CustomComponentException.class,
            () -> transforms(RAW_AES, beacons).putItemInputTransform(put()));

    assertSame(callers, thrown.getCause());
    assertEquals(
        Optional.of(CustomComponentResource.of(FailingCache.class.getName())), thrown.resource());
  }

  // As for a keyring, a resource the key store's exception names wins over the beacon key.
  @Test
  void aKeyStoresExceptionKeepsItsOwnResourceOnABeaconKeyRead() {
    software.amazon.cryptography.materialproviders.exceptions.ThrottlingException throttled =
        new software.amazon.cryptography.materialproviders.exceptions.ThrottlingException(
            "slow down",
            null,
            software.amazon.cryptography.materialproviders.exceptions.Service.DYNAMODB,
            software.amazon.cryptography.materialproviders.exceptions.KeyStoreTableResource.of(
                "key-store-table"));
    BeaconConfig beacons =
        BeaconConfig.builder()
            .standardBeacons(StandardBeacon.builder().name("secret").bitLength(16).build())
            .keyStore(TestKeyStore.failingBeaconKeyReads(throttled))
            .keySource(
                BeaconKeySource.singleBeaconKey("beacon-key")
                    .cacheTtl(Duration.ofSeconds(60))
                    .build())
            .build();

    ThrottlingException thrown =
        assertThrowsExactly(
            ThrottlingException.class,
            () -> transforms(RAW_AES, beacons).putItemInputTransform(put()));

    assertSame(throttled, thrown.getCause());
    assertEquals(Optional.of(KeyStoreTableResource.of("key-store-table")), thrown.resource());
  }

  /** The caller's cache: get throws {@code onGet} or finds nothing, put throws {@code onPut}. */
  static class FailingCache implements CryptographicMaterialsCache {

    private final RuntimeException onGet;
    private final RuntimeException onPut;

    FailingCache(RuntimeException onGet, RuntimeException onPut) {
      this.onGet = onGet;
      this.onPut = onPut;
    }

    @Override
    public GetCacheEntryResponse getCacheEntry(GetCacheEntryRequest request) {
      if (onGet != null) {
        throw onGet;
      }
      return GetCacheEntryResponse.builder().build();
    }

    @Override
    public PutCacheEntryResponse putCacheEntry(PutCacheEntryRequest request) {
      throw onPut;
    }

    @Override
    public DeleteCacheEntryResponse deleteCacheEntry(DeleteCacheEntryRequest request) {
      throw new UnsupportedOperationException();
    }
  }
}
