// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import java.util.List;
import java.util.Map;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.ExpressionTokenizer.Token;

/**
 * How many queries a key condition needs to read every partition of the beacons it compares values
 * against (DDBSupport.dfy {@code GetNumberOfQueries}, FilterExpr.dfy {@code GetNumQueries}). A
 * beacon value written to partition {@code p} of a beacon with {@code n} partitions is hashed with
 * {@code p % n}, so the queries for partitions 0 to the count - 1 together cover them all.
 */
public final class QueryCount {

  // DDBSupport.dfy MAX_EXPRESSION_LENGTH, after DynamoDB's 4 KB expression limit.
  private static final int MAX_EXPRESSION_LENGTH = 4096;

  private QueryCount() {}

  /**
   * The number of queries {@code keyCondition} needs, from 1 to {@code maximum}; 1 without a key
   * condition or values. An attribute is matched to a beacon by its name as written, so one written
   * as {@code #name} counts as one query.
   *
   * @param maximum the table's maximum number of partitions
   * @throws UnsupportedRequestException if the key condition is over 4096 characters or uses a
   *     value that {@code values} doesn't hold
   */
  public static int numberOfQueries(
      BeaconVersion beacons, int maximum, String keyCondition, Map<String, AttributeValue> values) {
    requireExpressionLength(keyCondition, "KeyConditionExpression");
    if (keyCondition == null || values == null) {
      return 1;
    }
    List<Token> expression = ExpressionTokenizer.parse(keyCondition);
    int queries = 1;
    for (int position = 0; position < expression.size(); position++) {
      if (!(expression.get(position) instanceof Token.Value)) {
        continue;
      }
      Token.Value value = (Token.Value) expression.get(position);
      AttributeValue compared = values.get(value.text());
      if (compared == null) {
        throw UnsupportedRequestException.builder()
            .message(value.text() + " not found in ExpressionAttributeValueMap")
            .build();
      }
      Token.Attribute attribute = attributeForValue(expression, position);
      if (attribute != null && beacons.isBeacon(attribute.text())) {
        String text = compared.type() == AttributeValue.Type.S ? compared.s() : "";
        int count = beacons.getBeacon(attribute.text()).numberOfQueries(maximum, text);
        queries = PartitionCounts.combine(queries, count, maximum);
      }
    }
    return queries;
  }

  /**
   * Query and Scan refuse a key condition or filter over 4096 characters (UTF-16 code units) before
   * the expression parser sees it (DDBSupport.dfy {@code ValidateExpressionLength}).
   *
   * @param name the request member, for the message
   * @throws UnsupportedRequestException if {@code expression} is longer
   */
  public static void requireExpressionLength(String expression, String name) {
    if (expression != null && expression.length() > MAX_EXPRESSION_LENGTH) {
      throw UnsupportedRequestException.builder()
          .message(name + " exceeds maximum length of " + MAX_EXPRESSION_LENGTH + " characters.")
          .build();
    }
  }

  /**
   * The attribute the value at {@code expression[position]} is compared against, or null
   * (FilterExpr.dfy {@code AttrForValue}): {@code value <comparison> A}, {@code A <comparison>
   * value}, {@code contains(A, value)}, {@code begins_with(A, value)}, {@code A BETWEEN value},
   * {@code A BETWEEN x AND value} and {@code A IN (..., value, ...)}.
   */
  public static Token.Attribute attributeForValue(List<Token> expression, int position) {
    if (position + 2 < expression.size()
        && isComparison(expression.get(position + 1))
        && expression.get(position + 2) instanceof Token.Attribute) {
      return (Token.Attribute) expression.get(position + 2);
    }
    if (position >= 2
        && isComparison(expression.get(position - 1))
        && expression.get(position - 2) instanceof Token.Attribute) {
      return (Token.Attribute) expression.get(position - 2);
    }
    if (position >= 4
        && (expression.get(position - 4) == Token.Symbol.CONTAINS
            || expression.get(position - 4) == Token.Symbol.BEGINS_WITH)
        && expression.get(position - 3) == Token.Symbol.OPEN
        && expression.get(position - 2) instanceof Token.Attribute
        && expression.get(position - 1) == Token.Symbol.COMMA) {
      return (Token.Attribute) expression.get(position - 2);
    }
    if (position >= 2
        && expression.get(position - 1) == Token.Symbol.BETWEEN
        && expression.get(position - 2) instanceof Token.Attribute) {
      return (Token.Attribute) expression.get(position - 2);
    }
    if (position >= 4
        && expression.get(position - 1) == Token.Symbol.AND
        && expression.get(position - 3) == Token.Symbol.BETWEEN
        && expression.get(position - 4) instanceof Token.Attribute) {
      return (Token.Attribute) expression.get(position - 4);
    }
    int in = inPosition(expression, position);
    if (in >= 1 && expression.get(in - 1) instanceof Token.Attribute) {
      return (Token.Attribute) expression.get(in - 1);
    }
    return null;
  }

  /**
   * The index of {@code IN} when {@code expression} is {@code A IN (value, value, ...)} and {@code
   * expression[position]} is one of the values; else -1 (FilterExpr.dfy {@code GetInPos}).
   */
  public static int inPosition(List<Token> expression, int position) {
    while (position >= 3) {
      if (is(expression, position - 1, Token.Symbol.OPEN)
          && is(expression, position - 2, Token.Symbol.IN)) {
        return position - 2;
      }
      if (is(expression, position - 1, Token.Symbol.COMMA)
          && expression.get(position - 2) instanceof Token.Value) {
        position -= 2;
        continue;
      }
      return -1;
    }
    return -1;
  }

  private static boolean is(List<Token> expression, int position, Token.Symbol symbol) {
    return position >= 0 && position < expression.size() && expression.get(position) == symbol;
  }

  private static boolean isComparison(Token token) {
    return (token == Token.Symbol.EQ
        || token == Token.Symbol.NE
        || token == Token.Symbol.LT
        || token == Token.Symbol.GT
        || token == Token.Symbol.LE
        || token == Token.Symbol.GE);
  }
}
