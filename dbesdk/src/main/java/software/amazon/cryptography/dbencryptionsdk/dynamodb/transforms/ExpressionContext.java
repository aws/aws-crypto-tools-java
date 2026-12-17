// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import java.util.Map;
import java.util.Objects;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;

/**
 * The rewritable pieces of a Query/Scan request (FilterExpr.dfy {@code ExprContext}): the
 * key-condition and filter expressions plus the expression attribute names and values they
 * reference. Any field may be {@code null} (the Dafny {@code Option} absence). The beacon rewrite
 * ({@link QueryBeaconizer#beaconize}) consumes one and returns a new one with the expressions and
 * values rewritten to beacon form.
 *
 * @param keyExpression the key-condition expression, or {@code null}
 * @param filterExpression the filter expression, or {@code null}
 * @param values {@code ExpressionAttributeValues}, or {@code null}
 * @param names {@code ExpressionAttributeNames} ({@code #name} aliases), or {@code null}
 */
final class ExpressionContext {
  private final String keyExpression;
  private final String filterExpression;
  private final Map<String, AttributeValue> values;
  private final Map<String, String> names;

  ExpressionContext(
      String keyExpression,
      String filterExpression,
      Map<String, AttributeValue> values,
      Map<String, String> names) {
    this.keyExpression = keyExpression;
    this.filterExpression = filterExpression;
    this.values = values;
    this.names = names;
  }

  public String keyExpression() {
    return keyExpression;
  }

  public String filterExpression() {
    return filterExpression;
  }

  public Map<String, AttributeValue> values() {
    return values;
  }

  public Map<String, String> names() {
    return names;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof ExpressionContext)) {
      return false;
    }
    ExpressionContext that = (ExpressionContext) other;
    return Objects.equals(keyExpression, that.keyExpression)
        && Objects.equals(filterExpression, that.filterExpression)
        && Objects.equals(values, that.values)
        && Objects.equals(names, that.names);
  }

  @Override
  public int hashCode() {
    return Objects.hash(keyExpression, filterExpression, values, names);
  }

  @Override
  public String toString() {
    return "ExpressionContext[keyExpression="
        + keyExpression
        + ", filterExpression="
        + filterExpression
        + ", values="
        + values
        + ", names="
        + names
        + "]";
  }
}
