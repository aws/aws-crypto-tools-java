// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.error;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;
import static org.junit.jupiter.api.Assertions.assertTrue;

import aws.cryptography.dbesdk.testserver.server.model.DBESDKClientError;
import java.util.Arrays;
import java.util.Map;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.ItemEncryptionSchema;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.NoMatchingDataKeyException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.DynamoDbItemEncryptor;
import software.amazon.cryptography.materialproviders.Keyring;
import software.amazon.cryptography.materialproviders.keyrings.AesWrappingAlg;
import software.amazon.cryptography.materialproviders.keyrings.RawAesKeyring;

/**
 * A keyring that tried encrypted data keys reports each attempt; the classifier lists
 * their messages after the DB-ESDK message, from the MPL exception that holds them, two library
 * layers down the cause chain.
 */
class ErrorClassifierAttemptsTest {

  private static final ItemEncryptionSchema SCHEMA = ItemEncryptionSchema
    .builder()
    .partitionKeyName("pk")
    .encryptAndSign("secret")
    .build();

  @Test
  void eachAttemptsMessageFollowsTheDbEsdkMessage() {
    Map<String, AttributeValue> encrypted = encryptor(rawAes("writer"))
      .encryptItem(Map.of("pk", AttributeValue.fromS("k"), "secret", AttributeValue.fromS("v")))
      .encryptedItem();
    NoMatchingDataKeyException failure = assertThrowsExactly(
      NoMatchingDataKeyException.class,
      () -> encryptor(rawAes("reader")).decryptItem(encrypted)
    );
    DBESDKClientError classified = (DBESDKClientError) new ErrorClassifier()
      .classify("DecryptItem", new DbesdkClientException(failure));
    String message = classified.getMessage();
    assertTrue(message.startsWith(failure.getMessage() + " [encountered: "), message);
    assertTrue(message.endsWith("]"), message);
    // The one attempt, for the writer's data key, whose message is not the DB-ESDK message.
    String encountered = message.substring((failure.getMessage() + " [encountered: ").length(), message.length() - 1);
    assertFalse(encountered.isEmpty(), message);
    assertNotEquals(failure.getMessage(), encountered);
  }

  private static Keyring rawAes(String namespace) {
    byte[] key = new byte[32];
    Arrays.fill(key, (byte) 1);
    return RawAesKeyring
      .builder()
      .keyNamespace(namespace)
      .keyName("key")
      .wrappingKey(key)
      .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
      .build();
  }

  private static DynamoDbItemEncryptor encryptor(Keyring keyring) {
    return DynamoDbItemEncryptor.builder().logicalTableName("table").schema(SCHEMA).keyring(keyring).build();
  }
}
