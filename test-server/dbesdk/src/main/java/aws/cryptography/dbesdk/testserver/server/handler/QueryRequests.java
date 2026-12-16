// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package aws.cryptography.dbesdk.testserver.server.handler;

import aws.cryptography.dbesdk.testserver.server.model.QueryInput;
import software.amazon.awssdk.services.dynamodb.model.QueryRequest;

/** Maps the wire {@code QueryInput} onto the AWS SDK {@link QueryRequest} the library takes. */
final class QueryRequests {

  private QueryRequests() {}

  /**
   * The table, key condition and filter expressions, and the name and value maps when they are
   * not empty.
   */
  static QueryRequest toSdk(QueryInput wire, DynamoDbItemCodec itemCodec) {
    QueryRequest.Builder sdk = QueryRequest.builder().tableName(wire.getTableName());
    if (wire.getKeyConditionExpression() != null) {
      sdk.keyConditionExpression(wire.getKeyConditionExpression());
    }
    if (wire.getFilterExpression() != null) {
      sdk.filterExpression(wire.getFilterExpression());
    }
    if (wire.getExpressionAttributeNames() != null && !wire.getExpressionAttributeNames().isEmpty()) {
      sdk.expressionAttributeNames(wire.getExpressionAttributeNames());
    }
    if (wire.getExpressionAttributeValues() != null && !wire.getExpressionAttributeValues().isEmpty()) {
      sdk.expressionAttributeValues(itemCodec.toDynamoDb(wire.getExpressionAttributeValues()));
    }
    return sdk.build();
  }
}
