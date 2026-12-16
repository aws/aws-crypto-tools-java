// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.handler;

import aws.cryptography.dbesdk.testserver.server.model.ConditionCheck;
import aws.cryptography.dbesdk.testserver.server.model.Delete;
import aws.cryptography.dbesdk.testserver.server.model.Put;
import aws.cryptography.dbesdk.testserver.server.model.TransactWriteItem;
import aws.cryptography.dbesdk.testserver.server.model.Update;

/**
 * Maps a wire {@link TransactWriteItem} to the AWS SDK v2 one and back, with every action the
 * model carries (Put, Delete, Update, ConditionCheck), so the library sees the request the test
 * sent. A member or optional field absent on one side stays absent on the other, which keeps a
 * pass-through action equal to its input.
 */
final class TransactWriteItemCodec {

  private final DynamoDbItemCodec itemCodec;

  TransactWriteItemCodec(DynamoDbItemCodec itemCodec) {
    this.itemCodec = itemCodec;
  }

  software.amazon.awssdk.services.dynamodb.model.TransactWriteItem toSdk(TransactWriteItem item) {
    software.amazon.awssdk.services.dynamodb.model.TransactWriteItem.Builder sdk =
      software.amazon.awssdk.services.dynamodb.model.TransactWriteItem.builder();
    if (item.getPut() != null) {
      sdk.put(toSdk(item.getPut()));
    }
    if (item.getDelete() != null) {
      sdk.delete(toSdk(item.getDelete()));
    }
    if (item.getUpdate() != null) {
      sdk.update(toSdk(item.getUpdate()));
    }
    if (item.getConditionCheck() != null) {
      sdk.conditionCheck(toSdk(item.getConditionCheck()));
    }
    return sdk.build();
  }

  TransactWriteItem toWire(software.amazon.awssdk.services.dynamodb.model.TransactWriteItem item) {
    TransactWriteItem.Builder wire = TransactWriteItem.builder();
    if (item.put() != null) {
      wire.put(toWire(item.put()));
    }
    if (item.delete() != null) {
      wire.delete(toWire(item.delete()));
    }
    if (item.update() != null) {
      wire.update(toWire(item.update()));
    }
    if (item.conditionCheck() != null) {
      wire.conditionCheck(toWire(item.conditionCheck()));
    }
    return wire.build();
  }

  private software.amazon.awssdk.services.dynamodb.model.Put toSdk(Put put) {
    return software.amazon.awssdk.services.dynamodb.model.Put
      .builder()
      .tableName(put.getTableName())
      .item(itemCodec.toDynamoDb(put.getItem()))
      .build();
  }

  private Put toWire(software.amazon.awssdk.services.dynamodb.model.Put put) {
    return Put.builder().tableName(put.tableName()).item(itemCodec.toModel(put.item())).build();
  }

  private software.amazon.awssdk.services.dynamodb.model.Delete toSdk(Delete delete) {
    software.amazon.awssdk.services.dynamodb.model.Delete.Builder sdk =
      software.amazon.awssdk.services.dynamodb.model.Delete
        .builder()
        .tableName(delete.getTableName())
        .key(itemCodec.toDynamoDb(delete.getKey()))
        .conditionExpression(delete.getConditionExpression());
    if (delete.hasExpressionAttributeNames()) {
      sdk.expressionAttributeNames(delete.getExpressionAttributeNames());
    }
    if (delete.hasExpressionAttributeValues()) {
      sdk.expressionAttributeValues(itemCodec.toDynamoDb(delete.getExpressionAttributeValues()));
    }
    return sdk.build();
  }

  private Delete toWire(software.amazon.awssdk.services.dynamodb.model.Delete delete) {
    Delete.Builder wire = Delete
      .builder()
      .tableName(delete.tableName())
      .key(itemCodec.toModel(delete.key()))
      .conditionExpression(delete.conditionExpression());
    if (delete.hasExpressionAttributeNames()) {
      wire.expressionAttributeNames(delete.expressionAttributeNames());
    }
    if (delete.hasExpressionAttributeValues()) {
      wire.expressionAttributeValues(itemCodec.toModel(delete.expressionAttributeValues()));
    }
    return wire.build();
  }

  private software.amazon.awssdk.services.dynamodb.model.Update toSdk(Update update) {
    software.amazon.awssdk.services.dynamodb.model.Update.Builder sdk =
      software.amazon.awssdk.services.dynamodb.model.Update
        .builder()
        .tableName(update.getTableName())
        .key(itemCodec.toDynamoDb(update.getKey()))
        .updateExpression(update.getUpdateExpression())
        .conditionExpression(update.getConditionExpression());
    if (update.hasExpressionAttributeNames()) {
      sdk.expressionAttributeNames(update.getExpressionAttributeNames());
    }
    if (update.hasExpressionAttributeValues()) {
      sdk.expressionAttributeValues(itemCodec.toDynamoDb(update.getExpressionAttributeValues()));
    }
    return sdk.build();
  }

  private Update toWire(software.amazon.awssdk.services.dynamodb.model.Update update) {
    Update.Builder wire = Update
      .builder()
      .tableName(update.tableName())
      .key(itemCodec.toModel(update.key()))
      .updateExpression(update.updateExpression())
      .conditionExpression(update.conditionExpression());
    if (update.hasExpressionAttributeNames()) {
      wire.expressionAttributeNames(update.expressionAttributeNames());
    }
    if (update.hasExpressionAttributeValues()) {
      wire.expressionAttributeValues(itemCodec.toModel(update.expressionAttributeValues()));
    }
    return wire.build();
  }

  private software.amazon.awssdk.services.dynamodb.model.ConditionCheck toSdk(ConditionCheck check) {
    software.amazon.awssdk.services.dynamodb.model.ConditionCheck.Builder sdk =
      software.amazon.awssdk.services.dynamodb.model.ConditionCheck
        .builder()
        .tableName(check.getTableName())
        .key(itemCodec.toDynamoDb(check.getKey()))
        .conditionExpression(check.getConditionExpression());
    if (check.hasExpressionAttributeNames()) {
      sdk.expressionAttributeNames(check.getExpressionAttributeNames());
    }
    if (check.hasExpressionAttributeValues()) {
      sdk.expressionAttributeValues(itemCodec.toDynamoDb(check.getExpressionAttributeValues()));
    }
    return sdk.build();
  }

  private ConditionCheck toWire(software.amazon.awssdk.services.dynamodb.model.ConditionCheck check) {
    ConditionCheck.Builder wire = ConditionCheck
      .builder()
      .tableName(check.tableName())
      .key(itemCodec.toModel(check.key()))
      .conditionExpression(check.conditionExpression());
    if (check.hasExpressionAttributeNames()) {
      wire.expressionAttributeNames(check.expressionAttributeNames());
    }
    if (check.hasExpressionAttributeValues()) {
      wire.expressionAttributeValues(itemCodec.toModel(check.expressionAttributeValues()));
    }
    return wire.build();
  }
}
