// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.handler;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import aws.cryptography.dbesdk.testserver.server.config.ItemEncryptorFactory;
import aws.cryptography.dbesdk.testserver.server.config.TransformsClientFactory;
import aws.cryptography.dbesdk.testserver.server.error.OperationWrapper;
import aws.cryptography.dbesdk.testserver.server.model.AesWrappingAlg;
import aws.cryptography.dbesdk.testserver.server.model.AttributeValue;
import aws.cryptography.dbesdk.testserver.server.model.BeaconKeySource;
import aws.cryptography.dbesdk.testserver.server.model.BeaconKeyStore;
import aws.cryptography.dbesdk.testserver.server.model.BeaconVersion;
import aws.cryptography.dbesdk.testserver.server.model.CryptoAction;
import aws.cryptography.dbesdk.testserver.server.model.DBEClientConfig;
import aws.cryptography.dbesdk.testserver.server.model.DBESDKClientError;
import aws.cryptography.dbesdk.testserver.server.model.GetNumberOfQueriesInput;
import aws.cryptography.dbesdk.testserver.server.model.Keyring;
import aws.cryptography.dbesdk.testserver.server.model.QueryInput;
import aws.cryptography.dbesdk.testserver.server.model.RawAesKeyringConfig;
import aws.cryptography.dbesdk.testserver.server.model.SearchConfig;
import aws.cryptography.dbesdk.testserver.server.model.SingleKeyStore;
import aws.cryptography.dbesdk.testserver.server.model.StandardBeacon;
import aws.cryptography.dbesdk.testserver.server.registry.TransformsClientRegistry;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

// The library's own tests cover the count; these check the request reaches it as QueryInputTransform
// would send it, and that a library failure comes back as DBESDKClientError.
class GetNumberOfQueriesHandlerTest {

  private static final String TABLE = "table";

  private final TransformsClientRegistry registry = new TransformsClientRegistry();
  private final GetNumberOfQueriesHandler handler = new GetNumberOfQueriesHandler(
    new TransformsClientGuard(registry),
    new OperationWrapper(),
    new DynamoDbItemCodec()
  );

  private String client(int partitions, int maximum) {
    BeaconVersion version = BeaconVersion
      .builder()
      .version(1)
      .keyStore(
        BeaconKeyStore
          .builder()
          .ddbTableName("keys")
          .logicalKeyStoreName("keys")
          .kmsKeyArn("arn:aws:kms:us-west-2:111122223333:key/k")
          .build()
      )
      .keySource(
        BeaconKeySource.builder().single(SingleKeyStore.builder().keyId("id").cacheTtlSeconds(60).build()).build()
      )
      .standardBeacons(List.of(StandardBeacon.builder().name("std2").length(24).numberOfPartitions(partitions).build()))
      .maximumNumberOfPartitions(maximum)
      .build();
    DBEClientConfig config = DBEClientConfig
      .builder()
      .logicalTableName(TABLE)
      .partitionKeyName("pk")
      .attributeActionsOnEncrypt(Map.of("pk", CryptoAction.SIGN_ONLY, "std2", CryptoAction.ENCRYPT_AND_SIGN))
      .keyring(
        Keyring
          .builder()
          .rawAes(
            RawAesKeyringConfig
              .builder()
              .keyNamespace("namespace")
              .keyName("name")
              .wrappingKey(ByteBuffer.wrap(new byte[32]))
              .wrappingAlg(AesWrappingAlg.ALG_AES256_GCM_IV12_TAG16)
              .build()
          )
          .build()
      )
      .search(SearchConfig.builder().writeVersion(1).versions(List.of(version)).build())
      .build();
    return registry.register(new TransformsClientFactory(new ItemEncryptorFactory()).create(Map.of(TABLE, config)));
  }

  private int numberOfQueries(String clientId, String keyCondition, Map<String, AttributeValue> values) {
    return handler
      .getNumberOfQueries(
        GetNumberOfQueriesInput
          .builder()
          .clientId(clientId)
          .sdkInput(
            QueryInput
              .builder()
              .tableName(TABLE)
              .keyConditionExpression(keyCondition)
              .expressionAttributeValues(values)
              .build()
          )
          .build(),
        null
      )
      .getNumberOfQueries();
  }

  @Test
  void theCountIsTheBeaconsNumberOfPartitions() {
    String clientId = client(5, 10);

    assertEquals(5, numberOfQueries(clientId, "std2 = :std2", Map.of(":std2", AttributeValue.builder().s("v").build())));
  }

  @Test
  void aValueMissingFromTheValuesIsAClientError() {
    String clientId = client(5, 10);

    DBESDKClientError thrown = assertThrowsExactly(
      DBESDKClientError.class,
      () -> numberOfQueries(clientId, "std2 = :std2", Map.of(":other", AttributeValue.builder().s("v").build()))
    );

    assertEquals(":std2 not found in ExpressionAttributeValueMap", thrown.getMessage());
  }
}
