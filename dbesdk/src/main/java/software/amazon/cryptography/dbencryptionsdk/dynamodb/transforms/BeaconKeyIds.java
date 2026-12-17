// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.Beacon;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.BeaconVersion;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.ExpressionTokenizer;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.ExpressionTokenizer.Token;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.MaybeKeyId;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.QueryCount;

/**
 * The tenant a Query or Scan on a multi-tenant table names in its beacon key field (FilterExpr.dfy
 * {@code GetBeaconKeyId}); its beacons use that tenant's beacon key.
 */
final class BeaconKeyIds {

  private BeaconKeyIds() {}

  /**
   * The tenant a Query or Scan names: each {@code S} value compared with {@code beaconKeyField}, or
   * found in a compound beacon's signed part over it, in the key condition and then the filter.
   * None gives {@link MaybeKeyId.ShouldHave}: only a beacon that needs a key then fails.
   *
   * @throws UnsupportedRequestException if an expression uses a value the values don't hold, or the
   *     request names more than one tenant
   */
  static MaybeKeyId forQuery(
      BeaconVersion beacons,
      String beaconKeyField,
      String keyExpression,
      String filterExpression,
      Map<String, AttributeValue> values,
      Map<String, String> names) {
    if (values == null) {
      return new MaybeKeyId.ShouldHave();
    }
    List<String> found = new ArrayList<>(1);
    collect(beacons, beaconKeyField, keyExpression, values, names, found);
    collect(beacons, beaconKeyField, filterExpression, values, names, found);
    if (found.isEmpty()) {
      return new MaybeKeyId.ShouldHave();
    }
    if (found.size() > 1) {
      // The values are tenant IDs, which can be the table's partition key values, so the message
      // leaves them out.
      throw UnsupportedRequestException.builder()
          .message("Multiple values found for " + beaconKeyField + " in query.")
          .build();
    }
    return new MaybeKeyId.Explicit(found.get(0));
  }

  private static void collect(
      BeaconVersion beacons,
      String beaconKeyField,
      String expression,
      Map<String, AttributeValue> values,
      Map<String, String> names,
      List<String> found) {
    if (expression == null) {
      return;
    }
    List<Token> tokens = ExpressionTokenizer.parse(expression);
    for (int position = 0; position < tokens.size(); position++) {
      if (!(tokens.get(position) instanceof Token.Value)) {
        continue;
      }
      Token.Value value = (Token.Value) tokens.get(position);
      AttributeValue compared = values.get(value.text());
      if (compared == null) {
        throw UnsupportedRequestException.builder()
            .message(value.text() + " not found in ExpressionAttributeValueMap")
            .build();
      }
      if (compared.type() != AttributeValue.Type.S) {
        continue;
      }
      Token.Attribute attribute = QueryCount.attributeForValue(tokens, position);
      if (attribute == null) {
        continue;
      }
      Optional<String> keyId =
          keyIdFrom(beacons, beaconKeyField, attribute.text(), compared.s(), names);
      if (keyId.isPresent() && !found.contains(keyId.get())) {
        found.add(keyId.get());
      }
    }
  }

  // FilterExpr.dfy KeyIdFromAttr: the field compared directly (its name resolved through the
  // names map), or a compound beacon looked up by the token as written.
  private static Optional<String> keyIdFrom(
      BeaconVersion beacons,
      String beaconKeyField,
      String attribute,
      String value,
      Map<String, String> names) {
    String name = names != null ? names.getOrDefault(attribute, attribute) : attribute;
    if (beaconKeyField.equals(name)) {
      return Optional.of(value);
    }
    Beacon beacon = beacons.isBeacon(attribute) ? beacons.getBeacon(attribute) : null;
    if (beacon instanceof Beacon.Compound) {
      return ((Beacon.Compound) beacon).beacon().keyIdFromValue(beaconKeyField, value);
    }
    return Optional.empty();
  }
}
