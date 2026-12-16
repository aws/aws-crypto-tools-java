// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.registry;

import aws.cryptography.dbesdk.testserver.server.error.DbesdkClientException;
import java.util.Map;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.itemencryptor.DynamoDbItemEncryptor;

/**
 * A {@link DbesdkClient} backed by the public {@link DynamoDbItemEncryptor}, so the conformance
 * tests exercise the API customers use. Legacy overrides are not supported (the factory rejects
 * them).
 *
 * <p>Every failure is wrapped in {@link DbesdkClientException} so the operation
 * wrapper surfaces it as {@code DBESDKClientError} with the message unmodified.
 */
public final class NativeItemEncryptorClient implements DbesdkClient {

  private final DynamoDbItemEncryptor encryptor;

  public NativeItemEncryptorClient(DynamoDbItemEncryptor encryptor) {
    this.encryptor = encryptor;
  }

  @Override
  public Map<String, AttributeValue> encryptItem(
    Map<String, AttributeValue> plaintextItem
  ) throws DbesdkClientException {
    try {
      return encryptor.encryptItem(plaintextItem).encryptedItem();
    } catch (Exception failure) {
      throw new DbesdkClientException(failure);
    }
  }

  @Override
  public Map<String, AttributeValue> decryptItem(
    Map<String, AttributeValue> encryptedItem
  ) throws DbesdkClientException {
    try {
      return encryptor.decryptItem(encryptedItem).plaintextItem();
    } catch (Exception failure) {
      throw new DbesdkClientException(failure);
    }
  }
}
