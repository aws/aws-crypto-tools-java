// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import java.util.List;
import java.util.Map;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.ExpressionTokenizer.Token;

/**
 * How many queries a key condition needs to read every partition of the beacons it compares
 * values against (DDBSupport.dfy {@code GetNumberOfQueries}, FilterExpr.dfy {@code GetNumQueries}).
 * A beacon value written to partition {@code p} of a beacon with {@code n} partitions is hashed
 * with {@code p % n}, so the queries for partitions 0 to the count - 1 together cover them all.
 */
public final class QueryCount {

  // DDBSupport.dfy MAX_EXPRESSION_LENGTH, after DynamoDB's 4 KB expression limit.
  private static final int MAX_EXPRESSION_LENGTH = 4096;

  private QueryCount() {}

  /**
   * The number of queries {@code keyCondition} needs, from 1 to {@code maximum}; 1 without a key
   * condition or values. An attribute is matched to a beacon by its name as written, so one
   * written as {@code #name} counts as one query.
   *
   * @param maximum the table's maximum number of partitions
   * @throws UnsupportedRequestException if the key condition is over 4096 characters or uses a
   *     value that {@code values} doesn't hold
   */
  public static int numberOfQueries(
    BeaconVersion beacons,
    int maximum,
    String keyCondition,
    Map<String, AttributeValue> values
  ) {
    requireExpressionLength(keyCondition, "KeyConditionExpression");
    if (keyCondition == null || values == null) {
      return 1;
    }
    List<Token> expr = ExpressionTokenizer.parse(keyCondition);
    int queries = 1;
    for (int pos = 0; pos < expr.size(); pos++) {
      if (!(expr.get(pos) instanceof Token.Value value)) {
        continue;
      }
      AttributeValue compared = values.get(value.s());
      if (compared == null) {
        throw UnsupportedRequestException
          .builder()
          .message(value.s() + " not found in ExpressionAttributeValueMap")
          .build();
      }
      Token.Attr attribute = attributeForValue(expr, pos);
      if (attribute != null && beacons.isBeacon(attribute.s())) {
        String text = compared.type() == AttributeValue.Type.S ? compared.s() : "";
        int count = beacons.getBeacon(attribute.s()).numberOfQueries(maximum, text);
        queries = PartitionCounts.combine(queries, count, maximum);
      }
    }
    return queries;
  }

  /**
   * Query and Scan refuse a key condition or filter over 4096 characters (UTF-16 code units)
   * before the expression parser sees it (DDBSupport.dfy {@code ValidateExpressionLength}).
   *
   * @param name the request member, for the message
   * @throws UnsupportedRequestException if {@code expression} is longer
   */
  public static void requireExpressionLength(String expression, String name) {
    if (expression != null && expression.length() > MAX_EXPRESSION_LENGTH) {
      throw UnsupportedRequestException
        .builder()
        .message(name + " exceeds maximum length of " + MAX_EXPRESSION_LENGTH + " characters.")
        .build();
    }
  }

  /**
   * The attribute the value at {@code expr[pos]} is compared against, or null (FilterExpr.dfy
   * {@code AttrForValue}): {@code value <cmp> A}, {@code A <cmp> value}, {@code contains(A, value)},
   * {@code begins_with(A, value)}, {@code A BETWEEN value}, {@code A BETWEEN x AND value} and
   * {@code A IN (..., value, ...)}.
   */
  public static Token.Attr attributeForValue(List<Token> expr, int pos) {
    if (pos + 2 < expr.size() && isComparison(expr.get(pos + 1)) && expr.get(pos + 2) instanceof Token.Attr a) {
      return a;
    }
    if (pos >= 2 && isComparison(expr.get(pos - 1)) && expr.get(pos - 2) instanceof Token.Attr a) {
      return a;
    }
    if (
      pos >= 4 &&
      (expr.get(pos - 4) == Token.Symbol.CONTAINS || expr.get(pos - 4) == Token.Symbol.BEGINS_WITH) &&
      expr.get(pos - 3) == Token.Symbol.OPEN &&
      expr.get(pos - 2) instanceof Token.Attr a &&
      expr.get(pos - 1) == Token.Symbol.COMMA
    ) {
      return a;
    }
    if (pos >= 2 && expr.get(pos - 1) == Token.Symbol.BETWEEN && expr.get(pos - 2) instanceof Token.Attr a) {
      return a;
    }
    if (
      pos >= 4 &&
      expr.get(pos - 1) == Token.Symbol.AND &&
      expr.get(pos - 3) == Token.Symbol.BETWEEN &&
      expr.get(pos - 4) instanceof Token.Attr a
    ) {
      return a;
    }
    int in = inPosition(expr, pos);
    if (in >= 1 && expr.get(in - 1) instanceof Token.Attr a) {
      return a;
    }
    return null;
  }

  /**
   * The index of {@code IN} when {@code expr} is {@code A IN (value, value, ...)} and {@code
   * expr[pos]} is one of the values; else -1 (FilterExpr.dfy {@code GetInPos}).
   */
  public static int inPosition(List<Token> expr, int pos) {
    while (pos >= 3) {
      if (is(expr, pos - 1, Token.Symbol.OPEN) && is(expr, pos - 2, Token.Symbol.IN)) {
        return pos - 2;
      }
      if (is(expr, pos - 1, Token.Symbol.COMMA) && expr.get(pos - 2) instanceof Token.Value) {
        pos -= 2;
        continue;
      }
      return -1;
    }
    return -1;
  }

  private static boolean is(List<Token> expr, int pos, Token.Symbol symbol) {
    return pos >= 0 && pos < expr.size() && expr.get(pos) == symbol;
  }

  private static boolean isComparison(Token token) {
    return (
      token == Token.Symbol.EQ ||
      token == Token.Symbol.NE ||
      token == Token.Symbol.LT ||
      token == Token.Symbol.GT ||
      token == Token.Symbol.LE ||
      token == Token.Symbol.GE
    );
  }
}
