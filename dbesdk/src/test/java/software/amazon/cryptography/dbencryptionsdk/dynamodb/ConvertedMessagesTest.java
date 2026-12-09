// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.AccessDeniedException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.DynamoDbEncryptionException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.VerificationFailedException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.SelectorContext;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.DynamoDbItemEncryptor;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms.DynamoDbEncryptionTransforms;
import software.amazon.cryptography.dbencryptionsdk.structuredencryption.exceptions.StructuredEncryptionException;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;

/**
 * An exception the DB-ESDK converts from a dependency's exception has that exception's own message,
 * one layer down, and keeps it as the cause; an exception from a check the DB-ESDK makes itself has
 * a message of its own and no cause.
 */
class ConvertedMessagesTest {

  private static final ItemEncryptionSchema SCHEMA = ItemEncryptionSchema
    .builder()
    .partitionKeyName("pk")
    .encryptAndSign("secret")
    .build();

  private static Keyring rawAes(byte fill) {
    byte[] key = new byte[32];
    Arrays.fill(key, fill);
    return RawAesKeyring
      .builder()
      .keyNamespace("namespace")
      .keyName("name")
      .wrappingKey(key)
      .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
      .build();
  }

  private static DynamoDbItemEncryptor encryptor(Keyring keyring) {
    return DynamoDbItemEncryptor.builder().logicalTableName("table").schema(SCHEMA).keyring(keyring).build();
  }

  private static Map<String, AttributeValue> encrypted() {
    return encryptor(rawAes((byte) 1))
      .encryptItem(Map.of("pk", AttributeValue.fromS("k"), "secret", AttributeValue.fromS("v")))
      .encryptedItem();
  }

  @Test
  void aStructuredEncryptionFailureGivesItsOwnMessage() {
    Map<String, AttributeValue> tampered = new HashMap<>(encrypted());
    byte[] ciphertext = tampered.get("secret").b().asByteArray();
    ciphertext[ciphertext.length - 1] ^= 1;
    tampered.put("secret", AttributeValue.fromB(SdkBytes.fromByteArray(ciphertext)));

    VerificationFailedException thrown = assertThrows(
      VerificationFailedException.class,
      () -> encryptor(rawAes((byte) 1)).decryptItem(tampered)
    );

    assertTrue(thrown.getCause() instanceof StructuredEncryptionException, String.valueOf(thrown.getCause()));
    assertEquals(thrown.getCause().getMessage(), thrown.getMessage());
  }

  // The StructuredEncryption exception's message, not the MPL exception's below it; each attempt
  // gives its own.
  @Test
  void aFailedDecryptOfTheDataKeyGivesTheNextLayersMessage() {
    Map<String, AttributeValue> stored = encrypted();

    VerificationFailedException thrown = assertThrows(
      VerificationFailedException.class,
      () -> encryptor(rawAes((byte) 2)).decryptItem(stored)
    );

    Throwable structuredEncryption = thrown.getCause();
    assertTrue(structuredEncryption instanceof StructuredEncryptionException, String.valueOf(structuredEncryption));
    assertEquals(structuredEncryption.getMessage(), thrown.getMessage());
    assertFalse(thrown.failures().isEmpty());
    for (DynamoDbEncryptionException attempt : thrown.failures()) {
      assertEquals(attempt.getCause().getMessage(), attempt.getMessage());
    }
  }

  @Test
  void aBeaconKeyReadFailureGivesTheMplMessage() {
    software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException denied =
      new software.amazon.cryptography.materialproviders.exceptions.AccessDeniedException("the key store said no");
    BeaconConfig beacons = BeaconConfig
      .builder()
      .standardBeacons(StandardBeacon.builder().name("secret").bitLength(16).build())
      .keyStore(TestKeyStore.failingBeaconKeyReads(denied))
      .keySource(BeaconKeySource.singleBeaconKey("beacon-key").cacheTtl(Duration.ofSeconds(60)).build())
      .build();
    DynamoDbEncryptionTransforms transforms = DynamoDbEncryptionTransforms
      .builder()
      .tableConfigs(
        DynamoDbTableEncryptionConfig
          .builder()
          .tableName("t")
          .schema(SCHEMA)
          .keyring(rawAes((byte) 1))
          .beaconConfig(beacons)
          .build()
      )
      .build();
    PutItemRequest put = PutItemRequest
      .builder()
      .tableName("t")
      .item(Map.of("pk", AttributeValue.fromS("k"), "secret", AttributeValue.fromS("v")))
      .build();

    AccessDeniedException thrown = assertThrows(AccessDeniedException.class, () -> transforms.putItemInputTransform(put));

    assertSame(denied, thrown.getCause());
    assertEquals("the key store said no", thrown.getMessage());
  }

  // The context names no partition key attribute.
  @Test
  void theDbEsdksOwnCheckHasItsOwnMessage() {
    Map<String, byte[]> context = Map.of("aws-crypto-table-name", "t".getBytes(StandardCharsets.UTF_8));

    InvalidItemException thrown = assertThrows(InvalidItemException.class, () -> SelectorContext.of(context));

    assertNull(thrown.getCause());
    assertEquals("Invalid encryption context: Missing partition name", thrown.getMessage());
  }
}
