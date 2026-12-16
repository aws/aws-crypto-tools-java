// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.handler;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import aws.cryptography.dbesdk.testserver.server.model.AttributeValue;
import aws.cryptography.dbesdk.testserver.server.model.ConditionCheck;
import aws.cryptography.dbesdk.testserver.server.model.Delete;
import aws.cryptography.dbesdk.testserver.server.model.Put;
import aws.cryptography.dbesdk.testserver.server.model.TransactWriteItem;
import aws.cryptography.dbesdk.testserver.server.model.Update;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

// The input and output TransactWriteItems handlers map every wire action through this codec, so
// the library sees each action the test sent and a pass-through action comes back unchanged.
class TransactWriteItemCodecTest {

  private static final Map<String, AttributeValue> KEY = Map.of(
    "pk",
    AttributeValue.builder().s("key").build()
  );
  private static final Map<String, AttributeValue> VALUES = Map.of(
    ":v",
    AttributeValue.builder().n("1").build()
  );
  private static final Map<String, String> NAMES = Map.of("#a", "attr");

  private final TransactWriteItemCodec codec = new TransactWriteItemCodec(new DynamoDbItemCodec());

  @Test
  void everyActionRoundTripsWithItsFields() {
    List<TransactWriteItem> items = List.of(
      TransactWriteItem
        .builder()
        .put(Put.builder().tableName("t").item(KEY).build())
        .build(),
      TransactWriteItem
        .builder()
        .delete(
          Delete
            .builder()
            .tableName("t")
            .key(KEY)
            .conditionExpression("#a = :v")
            .expressionAttributeNames(NAMES)
            .expressionAttributeValues(VALUES)
            .build()
        )
        .build(),
      TransactWriteItem
        .builder()
        .update(
          Update
            .builder()
            .tableName("t")
            .key(KEY)
            .updateExpression("SET #a = :v")
            .conditionExpression("attribute_exists(pk)")
            .expressionAttributeNames(NAMES)
            .expressionAttributeValues(VALUES)
            .build()
        )
        .build(),
      TransactWriteItem
        .builder()
        .conditionCheck(
          ConditionCheck
            .builder()
            .tableName("t")
            .key(KEY)
            .conditionExpression("#a = :v")
            .expressionAttributeNames(NAMES)
            .expressionAttributeValues(VALUES)
            .build()
        )
        .build()
    );
    for (TransactWriteItem item : items) {
      assertEquals(item, codec.toWire(codec.toSdk(item)), item.toString());
    }
  }

  // A Delete with only its table and key must not gain empty name or value maps on the way back,
  // or the commons pass-through row sees a different request.
  @Test
  void absentOptionalFieldsStayAbsent() {
    TransactWriteItem delete = TransactWriteItem
      .builder()
      .delete(Delete.builder().tableName("t").key(KEY).build())
      .build();

    software.amazon.awssdk.services.dynamodb.model.TransactWriteItem sdk = codec.toSdk(delete);
    TransactWriteItem back = codec.toWire(sdk);

    assertFalse(sdk.delete().hasExpressionAttributeNames());
    assertFalse(sdk.delete().hasExpressionAttributeValues());
    assertFalse(back.getDelete().hasExpressionAttributeNames());
    assertFalse(back.getDelete().hasExpressionAttributeValues());
    assertEquals(delete, back);
  }
}
