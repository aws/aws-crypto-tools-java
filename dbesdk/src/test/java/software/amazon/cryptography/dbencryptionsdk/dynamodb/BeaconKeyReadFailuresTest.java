// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Duration;
import java.util.Collections;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.awssdk.services.dynamodb.model.ScanRequest;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.AccessDeniedException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidMaterialsException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoMatchingDataKeyException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoResponseException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ResourceNotFoundException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.SecurityProviderException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ServiceException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ThrottlingException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.ValidationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.VerificationFailedException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms.DynamoDbEncryptionTransforms;
import software.amazon.cryptography.materialproviders.exceptions.ConflictException;
import software.amazon.cryptography.materialproviders.exceptions.EncryptionContextMismatchException;
import software.amazon.cryptography.materialproviders.exceptions.MaterialProvidersException;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;

/**
 * A beacon key read converts each MPL failure into the DB-ESDK exception of its kind, with the MPL
 * exception as the cause, on writes, queries, and when the table is configured.
 */
class BeaconKeyReadFailuresTest {

  private static final String TABLE = "t";
  private static final ItemEncryptionSchema SCHEMA =
      ItemEncryptionSchema.builder().partitionKeyName("pk").encryptAndSign("secret").build();

  @TestFactory
  Stream<DynamicTest> aWriteGetsTheDbEsdkKindOfTheKeyStoresFailure() {
    return Stream.of(
        write(
            () ->
                new software.amazon.cryptography.materialproviders.exceptions.ThrottlingException(
                    "m"),
            ThrottlingException.class),
        write(
            () ->
                new software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException(
                    "m"),
            AccessDeniedException.class),
        write(
            () ->
                new software.amazon.cryptography.materialproviders.exceptions
                    .ResourceNotFoundException("m"),
            ResourceNotFoundException.class),
        write(
            () ->
                new software.amazon.cryptography.materialproviders.exceptions.ServiceException("m"),
            ServiceException.class),
        write(() -> new ConflictException("m"), ServiceException.class),
        write(
            () ->
                new software.amazon.cryptography.materialproviders.exceptions.DispatchException(
                    "m"),
            NoResponseException.class),
        write(
            () ->
                new software.amazon.cryptography.materialproviders.exceptions.ValidationException(
                    "m"),
            ValidationException.class),
        write(
            () ->
                new software.amazon.cryptography.materialproviders.exceptions
                    .InvalidMaterialsException("m"),
            InvalidMaterialsException.class),
        write(() -> new EncryptionContextMismatchException("m"), VerificationFailedException.class),
        write(
            () ->
                new software.amazon.cryptography.materialproviders.exceptions
                    .CryptographicException("m"),
            VerificationFailedException.class),
        write(
            () ->
                new software.amazon.cryptography.materialproviders.exceptions
                    .CryptographicException("m", new java.security.NoSuchAlgorithmException("m")),
            SecurityProviderException.class),
        write(
            () ->
                new software.amazon.cryptography.materialproviders.exceptions
                    .NoMatchingDataKeyException("m", Collections.emptyList()),
            NoMatchingDataKeyException.class),
        write(
            () ->
                new software.amazon.cryptography.materialproviders.exceptions.InternalException(
                    "m"),
            InternalException.class));
  }

  private static DynamicTest write(
      Supplier<MaterialProvidersException> mpl,
      Class<? extends DynamoDbEncryptionException> expected) {
    MaterialProvidersException thrown = mpl.get();
    return DynamicTest.dynamicTest(
        thrown.kind() + " -> " + expected.getSimpleName(),
        () -> {
          DynamoDbEncryptionTransforms transforms =
              transforms(TestKeyStore.failingBeaconKeyReads(thrown));
          PutItemRequest put =
              PutItemRequest.builder()
                  .tableName(TABLE)
                  .item(
                      TestMaps.mapOf(
                          "pk", AttributeValue.fromS("k"), "secret", AttributeValue.fromS("v")))
                  .build();

          DynamoDbEncryptionException e =
              assertThrows(
                  DynamoDbEncryptionException.class, () -> transforms.putItemInputTransform(put));

          assertEquals(expected, e.getClass());
          assertSame(thrown, e.getCause());
          assertEquals(0, e.getSuppressed().length);
        });
  }

  @Test
  void aQueryGetsTheDbEsdkKindOfTheKeyStoresFailure() {
    MaterialProvidersException thrown =
        new software.amazon.cryptography.materialproviders.exceptions.ThrottlingException("m");
    DynamoDbEncryptionTransforms transforms =
        transforms(TestKeyStore.failingBeaconKeyReads(thrown));
    ScanRequest scan =
        ScanRequest.builder()
            .tableName(TABLE)
            .filterExpression("secret = :v")
            .expressionAttributeValues(Collections.singletonMap(":v", AttributeValue.fromS("v")))
            .build();

    DynamoDbEncryptionException e =
        assertThrows(DynamoDbEncryptionException.class, () -> transforms.scanInputTransform(scan));

    assertEquals(ThrottlingException.class, e.getClass());
    assertSame(thrown, e.getCause());
    assertEquals(0, e.getSuppressed().length);
  }

  @Test
  void configuringATableGetsTheDbEsdkKindOfTheKeyStoresFailure() {
    MaterialProvidersException thrown =
        new software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException("m");

    DynamoDbEncryptionException e =
        assertThrows(
            DynamoDbEncryptionException.class,
            () -> transforms(TestKeyStore.failingKeyStoreInfo(thrown)));

    assertEquals(AccessDeniedException.class, e.getClass());
    assertSame(thrown, e.getCause());
    assertEquals(0, e.getSuppressed().length);
  }

  private static DynamoDbEncryptionTransforms transforms(TestKeyStore keyStore) {
    BeaconConfig beacons =
        BeaconConfig.builder()
            .standardBeacons(StandardBeacon.builder().name("secret").bitLength(16).build())
            .keyStore(keyStore)
            .keySource(
                BeaconKeySource.singleBeaconKey("beacon-key")
                    .cacheTtl(Duration.ofSeconds(60))
                    .build())
            .build();
    return DynamoDbEncryptionTransforms.builder()
        .tableConfigs(
            DynamoDbTableEncryptionConfig.builder()
                .tableName(TABLE)
                .schema(SCHEMA)
                .keyring(
                    RawAesKeyring.builder()
                        .keyNamespace("ns")
                        .keyName("name")
                        .wrappingKey(new byte[32])
                        .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
                        .build())
                .beaconConfig(beacons)
                .build())
        .build();
  }
}
