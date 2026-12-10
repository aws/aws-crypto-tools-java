// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.Arrays;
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
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.BranchKeyResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.CustomComponentException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KeyringResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.KmsKeyResource;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.RetryKind;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ServiceException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ThrottlingException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.VerificationFailedException;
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
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;

/**
 * A failure inside a keyring or materials manager that the caller implemented reaches the caller as
 * one DB-ESDK exception: the same kind for a library exception, the AWS kind for an AWS SDK
 * exception, otherwise {@link CustomComponentException}, with the component's exception as the
 * cause and the keyring named in {@code resource()}.
 */
class CustomComponentFailuresTest {

  private static final ItemEncryptionSchema SCHEMA = ItemEncryptionSchema
    .builder()
    .partitionKeyName("pk")
    .encryptAndSign("secret")
    .build();
  private static final Map<String, AttributeValue> ITEM = Map.of(
    "pk", AttributeValue.fromS("key"),
    "secret", AttributeValue.fromS("hidden")
  );
  private static final Keyring RAW_AES = rawAes();
  private static final KeyringResource FAILING_KEYRING = KeyringResource.of(FailingKeyring.class.getName());

  private static Keyring rawAes() {
    byte[] key = new byte[32];
    Arrays.fill(key, (byte) 1);
    return RawAesKeyring
      .builder()
      .keyNamespace("namespace")
      .keyName("key")
      .wrappingKey(key)
      .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
      .build();
  }

  /** The caller's keyring: it wraps a Raw AES keyring and throws on encrypt, decrypt or neither. */
  static final class FailingKeyring implements Keyring {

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
    return DynamoDbItemEncryptor.builder().logicalTableName("table").schema(SCHEMA).keyring(keyring).build();
  }

  private static Map<String, AttributeValue> encrypted() {
    return encryptor(RAW_AES).encryptItem(ITEM).encryptedItem();
  }

  @Test
  void aKeyringsOwnExceptionOnEncryptIsACustomComponentFailure() {
    IllegalStateException callers = new IllegalStateException("keyring bug");

    CustomComponentException thrown = assertThrowsExactly(
      CustomComponentException.class,
      () -> encryptor(new FailingKeyring(callers, null)).encryptItem(ITEM)
    );

    assertSame(callers, thrown.getCause());
    assertEquals(callers.getMessage(), thrown.getMessage());
    assertEquals(Optional.of(FAILING_KEYRING), thrown.resource());
    assertFalse(thrown.retryable());
  }

  @Test
  void aKeyringsOwnExceptionOnDecryptIsACustomComponentFailure() {
    Map<String, AttributeValue> stored = encrypted();
    IllegalStateException callers = new IllegalStateException("keyring bug");

    CustomComponentException thrown = assertThrowsExactly(
      CustomComponentException.class,
      () -> encryptor(new FailingKeyring(null, callers)).decryptItem(stored)
    );

    assertSame(callers, thrown.getCause());
    assertEquals(Optional.of(FAILING_KEYRING), thrown.resource());
  }

  // CustomKeyringErrorsExample: a throttled keyring stays retryable, and resource() names it.
  @Test
  void anMplExceptionFromAKeyringKeepsItsKindAndNamesTheKeyring() {
    software.amazon.cryptography.materialproviders.exceptions.ThrottlingException throttled =
      new software.amazon.cryptography.materialproviders.exceptions.ThrottlingException("slow down");

    ThrottlingException thrown = assertThrowsExactly(
      ThrottlingException.class,
      () -> encryptor(new FailingKeyring(throttled, null)).encryptItem(ITEM)
    );

    assertSame(throttled, thrown.getCause());
    assertEquals(throttled.getMessage(), thrown.getMessage());
    assertEquals(Optional.of(RetryKind.THROTTLING), thrown.retryKind());
    assertEquals(Optional.of(FAILING_KEYRING), thrown.resource());
  }

  // CustomKeyringErrorsExample: a keyring's own failed check is a verification failure.
  @Test
  void anMplVerificationFailureFromAKeyringIsAVerificationFailure() {
    Map<String, AttributeValue> stored = encrypted();
    software.amazon.cryptography.materialproviders.exceptions.VerificationFailedException revoked =
      new software.amazon.cryptography.materialproviders.exceptions.VerificationFailedException("revoked");

    VerificationFailedException thrown = assertThrowsExactly(
      VerificationFailedException.class,
      () -> encryptor(new FailingKeyring(null, revoked)).decryptItem(stored)
    );

    assertSame(revoked, thrown.getCause());
    assertFalse(thrown.retryable());
  }

  // A resource the component set itself is kept.
  @Test
  void anMplExceptionsOwnResourceIsKept() {
    String keyArn = "arn:aws:kms:us-west-2:111122223333:key/k";
    software.amazon.cryptography.materialproviders.exceptions.ValidationException invalid =
      new software.amazon.cryptography.materialproviders.exceptions.ValidationException(
        "bad key",
        null,
        software.amazon.cryptography.materialproviders.exceptions.Service.KMS,
        software.amazon.cryptography.materialproviders.exceptions.KmsKeyResource.of(keyArn)
      );

    ValidationException thrown = assertThrowsExactly(
      ValidationException.class,
      () -> encryptor(new FailingKeyring(invalid, null)).encryptItem(ITEM)
    );

    assertEquals(Optional.of(KmsKeyResource.of(keyArn)), thrown.resource());
  }

  // CustomBranchKeyIdSupplierErrorsExample: the component's own failed conditional write.
  @Test
  void anAwsSdkExceptionFromAKeyringGetsTheAwsKind() {
    AwsServiceException conditionFailed = AwsServiceException
      .builder()
      .message("The conditional request failed")
      .statusCode(400)
      .awsErrorDetails(AwsErrorDetails.builder().errorCode("ConditionalCheckFailedException").build())
      .build();

    ServiceException thrown = assertThrowsExactly(
      ServiceException.class,
      () -> encryptor(new FailingKeyring(conditionFailed, null)).encryptItem(ITEM)
    );

    assertSame(conditionFailed, thrown.getCause());
    assertEquals(Optional.of("ConditionalCheckFailedException"), thrown.errorCode());
    assertFalse(thrown.retryable());
    assertEquals(Optional.of(FAILING_KEYRING), thrown.resource());
  }

  @Test
  void aDbEsdkExceptionFromAKeyringReachesTheCallerUnchanged() {
    ThrottlingException own = ThrottlingException.builder().message("mine").retryKind(RetryKind.THROTTLING).build();

    assertSame(own, assertThrowsExactly(ThrottlingException.class, () -> encryptor(new FailingKeyring(own, null)).encryptItem(ITEM)));
  }

  @Test
  void aMaterialsManagersOwnExceptionIsACustomComponentFailure() {
    IllegalStateException callers = new IllegalStateException("cmm bug");
    CryptographicMaterialsManager failing = new CryptographicMaterialsManager() {
      @Override
      public GetEncryptionMaterialsResponse getEncryptionMaterials(GetEncryptionMaterialsRequest request) {
        throw callers;
      }

      @Override
      public DecryptMaterialsResponse decryptMaterials(DecryptMaterialsRequest request) {
        throw callers;
      }
    };
    DynamoDbItemEncryptor encryptor = DynamoDbItemEncryptor.builder().logicalTableName("table").schema(SCHEMA).cmm(failing).build();

    CustomComponentException thrown = assertThrowsExactly(CustomComponentException.class, () -> encryptor.encryptItem(ITEM));

    assertSame(callers, thrown.getCause());
    assertEquals(Optional.empty(), thrown.resource());
    assertTrue(thrown.findCause(IllegalStateException.class).isPresent());
  }

  private static DynamoDbEncryptionTransforms transforms(Keyring keyring, BeaconConfig beacons) {
    DynamoDbTableEncryptionConfig.Builder table = DynamoDbTableEncryptionConfig
      .builder()
      .tableName("t")
      .schema(SCHEMA)
      .keyring(keyring);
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
      new software.amazon.cryptography.materialproviders.exceptions.ThrottlingException("slow down");

    ThrottlingException thrown = assertThrowsExactly(
      ThrottlingException.class,
      () -> transforms(new FailingKeyring(throttled, null), null).putItemInputTransform(put())
    );

    assertSame(throttled, thrown.getCause());
    assertEquals(Optional.of(FAILING_KEYRING), thrown.resource());
  }

  // A beacon key read from a key store the caller implemented names the beacon key it was reading.
  @Test
  void aKeyStoresOwnExceptionOnABeaconKeyReadIsACustomComponentFailure() {
    IllegalStateException callers = new IllegalStateException("key store bug");
    BeaconConfig beacons = BeaconConfig
      .builder()
      .standardBeacons(StandardBeacon.builder().name("secret").bitLength(16).build())
      .keyStore(TestKeyStore.failingBeaconKeyReads(callers))
      .keySource(BeaconKeySource.singleBeaconKey("beacon-key").cacheTtl(Duration.ofSeconds(60)).build())
      .build();

    CustomComponentException thrown = assertThrowsExactly(
      CustomComponentException.class,
      () -> transforms(RAW_AES, beacons).putItemInputTransform(put())
    );

    assertSame(callers, thrown.getCause());
    assertEquals(Optional.of(BranchKeyResource.of("beacon-key")), thrown.resource());
  }
}
