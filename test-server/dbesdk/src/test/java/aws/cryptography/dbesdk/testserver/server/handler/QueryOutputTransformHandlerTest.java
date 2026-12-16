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
import aws.cryptography.dbesdk.testserver.server.model.CryptoAction;
import aws.cryptography.dbesdk.testserver.server.model.DBEClientConfig;
import aws.cryptography.dbesdk.testserver.server.model.DBESDKClientError;
import aws.cryptography.dbesdk.testserver.server.model.Keyring;
import aws.cryptography.dbesdk.testserver.server.model.QueryInput;
import aws.cryptography.dbesdk.testserver.server.model.QueryOutput;
import aws.cryptography.dbesdk.testserver.server.model.QueryOutputTransformInput;
import aws.cryptography.dbesdk.testserver.server.model.RawAesKeyringConfig;
import aws.cryptography.dbesdk.testserver.server.registry.TransformsClient;
import aws.cryptography.dbesdk.testserver.server.registry.TransformsClientRegistry;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.dynamodb.model.PutItemRequest;

// The library's own tests cover the output transform; these check that the original request
// reaches it with its expressions, not only its table name.
class QueryOutputTransformHandlerTest {

  private static final String TABLE = "table";
  private static final Map<String, software.amazon.awssdk.services.dynamodb.model.AttributeValue> ITEM = Map.of(
    "pk",
    software.amazon.awssdk.services.dynamodb.model.AttributeValue.fromS("key"),
    "secret",
    software.amazon.awssdk.services.dynamodb.model.AttributeValue.fromS("value")
  );

  private final DynamoDbItemCodec itemCodec = new DynamoDbItemCodec();
  private final TransformsClientRegistry registry = new TransformsClientRegistry();
  private final QueryOutputTransformHandler handler = new QueryOutputTransformHandler(
    new TransformsClientGuard(registry),
    new OperationWrapper(),
    itemCodec
  );

  private TransformsClient client() {
    DBEClientConfig config = DBEClientConfig
      .builder()
      .logicalTableName(TABLE)
      .partitionKeyName("pk")
      .attributeActionsOnEncrypt(Map.of("pk", CryptoAction.SIGN_ONLY, "secret", CryptoAction.ENCRYPT_AND_SIGN))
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
      .build();
    return new TransformsClientFactory(new ItemEncryptorFactory()).create(Map.of(TABLE, config));
  }

  private QueryOutput transform(String keyCondition) throws Exception {
    TransformsClient client = client();
    String clientId = registry.register(client);
    Map<String, software.amazon.awssdk.services.dynamodb.model.AttributeValue> encrypted = client
      .putItemInputTransform(PutItemRequest.builder().tableName(TABLE).item(ITEM).build())
      .item();
    return handler
      .queryOutputTransform(
        QueryOutputTransformInput
          .builder()
          .clientId(clientId)
          .originalInput(
            QueryInput
              .builder()
              .tableName(TABLE)
              .keyConditionExpression(keyCondition)
              .expressionAttributeValues(Map.of(":pk", AttributeValue.builder().s("key").build()))
              .build()
          )
          .sdkOutput(QueryOutput.builder().items(List.of(itemCodec.toModel(encrypted))).build())
          .build(),
        null
      )
      .getTransformedOutput();
  }

  @Test
  void theItemsComeBackDecrypted() throws Exception {
    QueryOutput output = transform("pk = :pk");

    assertEquals(List.of(itemCodec.toModel(ITEM)), output.getItems());
  }

  // The library refuses an expression over 4096 characters after decrypting, so this fails only
  // when the key condition expression reaches it.
  @Test
  void theOriginalKeyConditionExpressionReachesTheLibrary() {
    String tooLong = "pk = :pk" + " ".repeat(4096);

    assertThrowsExactly(DBESDKClientError.class, () -> transform(tooLong));
  }
}
