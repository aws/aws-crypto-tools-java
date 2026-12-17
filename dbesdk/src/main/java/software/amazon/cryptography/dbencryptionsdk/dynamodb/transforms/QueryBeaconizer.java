// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.Beacon;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.BeaconVersion;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.CompoundBeaconAssembler;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.ExpressionTokenizer;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.ExpressionTokenizer.Token;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.MaybeKeyMap;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.QueryCount;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.TerminalLocation;

/**
 * Rewrites a Query/Scan's condition expressions into beacon form (DynamoDBFilterExpr {@code
 * Beaconize}): each queried beacon attribute becomes {@code aws_dbe_b_<name>} and each value
 * compared against it becomes that beacon's value, so DynamoDB can match on the stored beacons. The
 * rewrite walks the parsed tokens ({@link ExpressionTokenizer}); which beacon a value refers to is
 * decided by the surrounding comparison tokens ({@link #beaconForValue}).
 *
 * <p>Because beacons are truncated hashes, a beacon query returns a superset of the true matches;
 * the output filter (a separate step) re-filters the decrypted items. This class is only the input
 * rewrite — the two must both run for an exact result.
 *
 * <p>This is the single-partition base case: the key id is resolved by the caller and the partition
 * is fixed. The multi-partition OR fan-out ({@code DoBeaconize}) and the multi-tenant key-id
 * extraction from the query are separate features.
 */
final class QueryBeaconizer {

  private QueryBeaconizer() {}

  /** A value's beacon context: which beacon (if any) it compares against, and how. */
  private static final class EqualityBeacon {
    private final Optional<Beacon> beacon;
    private final boolean forEquality;
    private final boolean forContains;

    private EqualityBeacon(Optional<Beacon> beacon, boolean forEquality, boolean forContains) {
      this.beacon = beacon;
      this.forEquality = forEquality;
      this.forContains = forContains;
    }

    public Optional<Beacon> beacon() {
      return beacon;
    }

    public boolean forEquality() {
      return forEquality;
    }

    public boolean forContains() {
      return forContains;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof EqualityBeacon)) {
        return false;
      }
      EqualityBeacon that = (EqualityBeacon) other;
      return Objects.equals(beacon, that.beacon)
          && forEquality == that.forEquality
          && forContains == that.forContains;
    }

    @Override
    public int hashCode() {
      return Objects.hash(beacon, forEquality, forContains);
    }

    @Override
    public String toString() {
      return "EqualityBeacon[beacon="
          + beacon
          + ", forEquality="
          + forEquality
          + ", forContains="
          + forContains
          + "]";
    }

    static EqualityBeacon none() {
      return new EqualityBeacon(Optional.empty(), true, false);
    }
  }

  /** The rewritten tokens plus the updated value and name maps (Dafny {@code ParsedContext}). */
  static final class ParsedContext {
    private final List<Token> expression;
    private final Map<String, AttributeValue> values;
    private final Map<String, String> names;

    ParsedContext(
        List<Token> expression, Map<String, AttributeValue> values, Map<String, String> names) {
      this.expression = expression;
      this.values = values;
      this.names = names;
    }

    public List<Token> expression() {
      return expression;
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
      if (!(other instanceof ParsedContext)) {
        return false;
      }
      ParsedContext that = (ParsedContext) other;
      return Objects.equals(expression, that.expression)
          && Objects.equals(values, that.values)
          && Objects.equals(names, that.names);
    }

    @Override
    public int hashCode() {
      return Objects.hash(expression, values, names);
    }

    @Override
    public String toString() {
      return "ParsedContext[expression="
          + expression
          + ", values="
          + values
          + ", names="
          + names
          + "]";
    }
  }

  /**
   * Rewrite the key and filter expressions of {@code context} into beacon form, under the resolved
   * beacon keys ({@code keys}) and write/query {@code partition}. Returns a new context with the
   * rewritten expressions, the updated value map, and the (possibly remapped) names map. An empty
   * context (no key or filter expression) is returned unchanged.
   */
  static ExpressionContext beaconize(
      BeaconVersion b, ExpressionContext context, MaybeKeyMap keys, int partition) {
    if (context.keyExpression() == null && context.filterExpression() == null) {
      return context;
    }
    Map<String, AttributeValue> oldValues =
        context.values() != null ? context.values() : Collections.emptyMap();
    Map<String, AttributeValue> newValues = Collections.emptyMap();
    Map<String, String> names = context.names();
    String newKeyExpression = context.keyExpression();
    String newFilterExpression = context.filterExpression();

    if (context.keyExpression() != null) {
      ParsedContext parsed =
          beaconizeParsedExpression(
              b,
              ExpressionTokenizer.parse(context.keyExpression()),
              oldValues,
              names,
              keys,
              newValues,
              partition);
      newKeyExpression = ExpressionTokenizer.toExpression(parsed.expression());
      newValues = parsed.values();
      names = parsed.names();
    }
    if (context.filterExpression() != null) {
      ParsedContext parsed =
          beaconizeParsedExpression(
              b,
              ExpressionTokenizer.parse(context.filterExpression()),
              oldValues,
              names,
              keys,
              newValues,
              partition);
      newFilterExpression = ExpressionTokenizer.toExpression(parsed.expression());
      newValues = parsed.values();
      names = parsed.names();
    }
    return new ExpressionContext(
        newKeyExpression, newFilterExpression, newValues.isEmpty() ? null : newValues, names);
  }

  // Walk the tokens: rewrite each beacon attribute to its beacon name, each compared value to
  // its beacon value, accumulating the rewritten tokens, the new values, and any #name
  // remappings (BeaconizeParsedExpr). Shared by the input rewrite (keyed) and the output
  // filter (DontUseKeys, where values are left plaintext and size()/attribute_type() over
  // a beacon is kept rather than rejected).
  static ParsedContext beaconizeParsedExpression(
      BeaconVersion b,
      List<Token> expression,
      Map<String, AttributeValue> oldValues,
      Map<String, String> names,
      MaybeKeyMap keys,
      Map<String, AttributeValue> newValues,
      int partition) {
    List<Token> rewritten = new ArrayList<>(expression.size());
    Map<String, String> currentNames = names;
    Map<String, AttributeValue> currentValues = new LinkedHashMap<>(newValues);

    for (int position = 0; position < expression.size(); position++) {
      Token token = expression.get(position);
      if (token instanceof Token.Attribute) {
        Token.Attribute attribute = (Token.Attribute) token;
        boolean indirect = attribute.text().startsWith("#");
        if (indirect && (currentNames == null || !currentNames.containsKey(attribute.text()))) {
          throw UnsupportedRequestException.builder()
              .message("Name " + attribute.text() + " not in ExpressionAttributeNameMap.")
              .build();
        }
        String oldName = indirect ? currentNames.get(attribute.text()) : attribute.text();
        boolean exclude =
            keys instanceof MaybeKeyMap.DontUseKeys
                && !isAllowedOnBeaconPredicate(expression, position);
        if (b.isBeacon(oldName) && !exclude) {
          isAllowedOnBeacon(expression, position, oldName);
          if (operationNeedsBeacon(expression, position)) {
            String newName = b.getBeacon(oldName).beaconName();
            if (indirect) {
              currentNames = new LinkedHashMap<>(currentNames);
              currentNames.put(attribute.text(), newName);
              rewritten.add(token);
            } else {
              rewritten.add(new Token.Attribute(newName, TerminalLocation.ofKey(newName)));
            }
          } else {
            rewritten.add(token);
          }
        } else {
          rewritten.add(token);
        }
      } else if (token instanceof Token.Value) {
        Token.Value value = (Token.Value) token;
        String name = value.text();
        if (!oldValues.containsKey(name)) {
          throw UnsupportedRequestException.builder()
              .message(name + " not found in ExpressionAttributeValueMap")
              .build();
        }
        AttributeValue oldValue = oldValues.get(name);
        EqualityBeacon equalityBeacon =
            beaconForValue(b, expression, position, currentNames, oldValues);
        AttributeValue newValue =
            !equalityBeacon.beacon().isPresent()
                ? oldValue
                : equalityBeacon
                    .beacon()
                    .get()
                    .getBeaconValue(
                        oldValue,
                        keys,
                        equalityBeacon.forEquality(),
                        equalityBeacon.forContains(),
                        partition);
        if (currentValues.containsKey(name) && !currentValues.get(name).equals(newValue)) {
          throw UnsupportedRequestException.builder()
              .message(name + " used in two different contexts, which is not allowed.")
              .build();
        }
        currentValues.put(name, newValue);
        rewritten.add(token);
      } else {
        rewritten.add(token);
      }
    }
    return new ParsedContext(rewritten, currentValues, currentNames);
  }

  // The value at expression[position] compares against some beacon, decided by the surrounding
  // tokens
  // (BeaconForValue). The recognized shapes are the comparison, contains/begins_with,
  // BETWEEN, and IN forms; anything else leaves the value unbeaconized.
  private static EqualityBeacon beaconForValue(
      BeaconVersion b,
      List<Token> expression,
      int position,
      Map<String, String> names,
      Map<String, AttributeValue> values) {
    int n = expression.size();
    // value <comparison> ATTR
    if (position + 2 < n
        && isComparison(expression.get(position + 1))
        && hasBeacon(b, expression.get(position + 2), names)) {
      return getBeacon(
          b,
          expression.get(position + 2),
          expression.get(position + 1),
          expression.get(position),
          names,
          values);
    }
    // ATTR <comparison> value
    if (position >= 2
        && isComparison(expression.get(position - 1))
        && hasBeacon(b, expression.get(position - 2), names)) {
      return getBeacon(
          b,
          expression.get(position - 2),
          expression.get(position - 1),
          expression.get(position),
          names,
          values);
    }
    // contains(ATTR, value / begins_with(ATTR, value
    if (position >= 4
        && (is(expression, position - 4, Token.Symbol.CONTAINS)
            || is(expression, position - 4, Token.Symbol.BEGINS_WITH))
        && is(expression, position - 3, Token.Symbol.OPEN)
        && hasBeacon(b, expression.get(position - 2), names)
        && is(expression, position - 1, Token.Symbol.COMMA)) {
      return getBeacon(
          b,
          expression.get(position - 2),
          expression.get(position - 4),
          expression.get(position),
          names,
          values);
    }
    // contains(value, ATTR / begins_with(value, ATTR
    if (position >= 2
        && position < n - 2
        && (is(expression, position - 2, Token.Symbol.CONTAINS)
            || is(expression, position - 2, Token.Symbol.BEGINS_WITH))
        && is(expression, position - 1, Token.Symbol.OPEN)
        && hasBeacon(b, expression.get(position + 2), names)
        && is(expression, position + 1, Token.Symbol.COMMA)) {
      return getBeacon(
          b,
          expression.get(position + 2),
          expression.get(position - 2),
          expression.get(position),
          names,
          values);
    }
    // ATTR BETWEEN value AND *
    if (position >= 2
        && position < n - 2
        && is(expression, position - 1, Token.Symbol.BETWEEN)
        && hasBeacon(b, expression.get(position - 2), names)
        && isValue(expression.get(position + 2))) {
      return getBetweenBeacon(
          b,
          expression.get(position - 2),
          expression.get(position - 1),
          expression.get(position),
          expression.get(position + 2),
          names,
          values);
    }
    // ATTR BETWEEN * AND value
    if (position >= 4
        && is(expression, position - 1, Token.Symbol.AND)
        && is(expression, position - 3, Token.Symbol.BETWEEN)
        && hasBeacon(b, expression.get(position - 4), names)
        && isValue(expression.get(position - 2))) {
      return getBetweenBeacon(
          b,
          expression.get(position - 4),
          expression.get(position - 3),
          expression.get(position - 2),
          expression.get(position),
          names,
          values);
    }
    // ATTR IN value, value, ...
    int inPosition = QueryCount.inPosition(expression, position);
    if (inPosition >= 0 && hasBeacon(b, expression.get(inPosition - 1), names)) {
      return getBeacon(
          b,
          expression.get(inPosition - 1),
          expression.get(inPosition),
          expression.get(position),
          names,
          values);
    }
    return EqualityBeacon.none();
  }

  // The beacon that attribute token t refers to, with the equality/contains flags for operation.
  private static EqualityBeacon getBeacon(
      BeaconVersion b,
      Token t,
      Token operation,
      Token value,
      Map<String, String> names,
      Map<String, AttributeValue> values) {
    Beacon beacon = getBeacon2(b, t, names);
    canBeacon(beacon, operation, ((Token.Value) value).text(), values);
    return new EqualityBeacon(
        Optional.of(beacon), isEquality(operation), operation == Token.Symbol.CONTAINS);
  }

  // The beacon that a BETWEEN's attribute refers to, after validating the two limits are
  // BETWEEN-comparable.
  private static EqualityBeacon getBetweenBeacon(
      BeaconVersion b,
      Token t,
      Token operation,
      Token leftValue,
      Token rightValue,
      Map<String, String> names,
      Map<String, AttributeValue> values) {
    Beacon beacon = getBeacon2(b, t, names);
    canBetween(beacon, ((Token.Value) leftValue).text(), ((Token.Value) rightValue).text(), values);
    return new EqualityBeacon(Optional.of(beacon), false, false);
  }

  // The beacon for attribute token t, or an error if t is an encrypted field with no (usable)
  // beacon or a PartOnly beacon used on its own (GetBeacon2). Caller guarantees hasBeacon.
  private static Beacon getBeacon2(BeaconVersion b, Token t, Map<String, String> names) {
    String name = realName(((Token.Attribute) t).text());
    if (b.isBeacon(name)) {
      Beacon beacon = b.getBeacon(name);
      if (beacon.isPartOnly()) {
        throw UnsupportedRequestException.builder()
            .message(
                "Field "
                    + name
                    + " is encrypted, and has a PartOnly beacon, and so can only be used as part of a compound beacon.")
            .build();
      }
      return beacon;
    }
    if (names != null && names.containsKey(name) && b.isBeacon(realName(names.get(name)))) {
      return b.getBeacon(realName(names.get(name)));
    }
    if (b.encryptedFields().contains(name)) {
      throw UnsupportedRequestException.builder()
          .message("Field " + name + " is encrypted, and cannot be searched without a beacon.")
          .build();
    }
    throw UnsupportedRequestException.builder()
        .message(
            "Field "
                + realName(names.get(name))
                + " is encrypted, and cannot be searched without a beacon.")
        .build();
  }

  // Does attribute token t name (or alias) a beacon or an encrypted field? (HasBeacon)
  private static boolean hasBeacon(BeaconVersion b, Token t, Map<String, String> names) {
    if (!(t instanceof Token.Attribute)) {
      return false;
    }
    Token.Attribute attribute = (Token.Attribute) t;
    String name = realName(attribute.text());
    boolean aliased = names != null && names.containsKey(name);
    return (b.isBeacon(name)
        || (aliased && b.isBeacon(realName(names.get(name))))
        || b.encryptedFields().contains(name)
        || (aliased && b.encryptedFields().contains(realName(names.get(name)))));
  }

  // Validate that operation may be used with this beacon, failing for operations a beacon can't
  // support (CanBeacon). A standard beacon supports only equality and contains; a compound
  // beacon's inequality requires a LessThanComparable value.
  private static void canBeacon(
      Beacon beacon, Token operation, String valueName, Map<String, AttributeValue> values) {
    if (beacon instanceof Beacon.Standard) {
      canStandardBeacon(operation);
    } else {
      String value = getStringFromValue(valueName, values, beacon);
      if (operation == Token.Symbol.LT
          || operation == Token.Symbol.GT
          || operation == Token.Symbol.LE
          || operation == Token.Symbol.GE) {
        CompoundBeaconAssembler compound = ((Beacon.Compound) beacon).beacon();
        if (!compound.isLessThanComparable(value)) {
          throw UnsupportedRequestException.builder()
              .message(
                  "The operation '"
                      + operation.text()
                      + "' cannot be used with compound beacon "
                      + compound.name()
                      + ", unless the value is LessThanComparable.")
              .build();
        }
      }
    }
  }

  private static void canStandardBeacon(Token operation) {
    if (operation == Token.Symbol.NE
        || operation == Token.Symbol.LT
        || operation == Token.Symbol.GT
        || operation == Token.Symbol.LE
        || operation == Token.Symbol.GE
        || operation == Token.Symbol.BETWEEN
        || operation == Token.Symbol.BEGINS_WITH) {
      throw UnsupportedRequestException.builder()
          .message(
              "The operation '" + operation.text() + "' cannot be used with a standard beacon.")
          .build();
    }
  }

  private static void canBetween(
      Beacon beacon, String leftName, String rightName, Map<String, AttributeValue> values) {
    if (beacon instanceof Beacon.Standard) {
      throw UnsupportedRequestException.builder()
          .message("The operation BETWEEN cannot be used with a standard beacon.")
          .build();
    }
    String leftValue = getStringFromValue(leftName, values, beacon);
    String rightValue = getStringFromValue(rightName, values, beacon);
    CompoundBeaconAssembler compound = ((Beacon.Compound) beacon).beacon();
    if (!compound.isBetweenComparable(leftValue, rightValue)) {
      throw UnsupportedRequestException.builder()
          .message(
              "To use BETWEEN with compound beacon "
                  + compound.name()
                  + ", the part after any common prefix must be LessThanComparable.")
          .build();
    }
  }

  // The string a value name resolves to, required for a compound beacon query (GetStringFromValue).
  private static String getStringFromValue(
      String valueName, Map<String, AttributeValue> values, Beacon beacon) {
    if (!values.containsKey(valueName)) {
      throw UnsupportedRequestException.builder()
          .message("Value " + valueName + " used in query string, but not supplied in value map.")
          .build();
    }
    AttributeValue value = values.get(valueName);
    if (value.type() != AttributeValue.Type.S) {
      throw UnsupportedRequestException.builder()
          .message(
              "Value "
                  + valueName
                  + " supplied for compound beacon "
                  + beacon.name()
                  + " is of type "
                  + value.type()
                  + " but must be of type S (string).")
          .build();
    }
    return value.s();
  }

  // False if the beacon attribute is the operand of attribute_exists/attribute_not_exists —
  // those operate on the encrypted field itself, not its beacon (OpNeedsBeacon).
  private static boolean operationNeedsBeacon(List<Token> expression, int position) {
    if (position < 2 || !is(expression, position - 1, Token.Symbol.OPEN)) {
      return true;
    }
    Token function = expression.get(position - 2);
    return (function != Token.Symbol.ATTRIBUTE_EXISTS
        && function != Token.Symbol.ATTRIBUTE_NOT_EXISTS);
  }

  // True unless the beacon attribute is the operand of size()/attribute_type(), which can
  // operate on neither the encrypted value nor its beacon (IsAllowedOnBeaconPred).
  private static boolean isAllowedOnBeaconPredicate(List<Token> expression, int position) {
    if (position < 2 || !is(expression, position - 1, Token.Symbol.OPEN)) {
      return true;
    }
    Token function = expression.get(position - 2);
    return function != Token.Symbol.ATTRIBUTE_TYPE && function != Token.Symbol.SIZE;
  }

  private static void isAllowedOnBeacon(List<Token> expression, int position, String name) {
    if (!isAllowedOnBeaconPredicate(expression, position)) {
      throw UnsupportedRequestException.builder()
          .message(
              "Function "
                  + expression.get(position - 2).text()
                  + " cannot be used on encrypted fields, but it is being used with "
                  + name)
          .build();
    }
  }

  private static boolean isComparison(Token t) {
    return (t == Token.Symbol.EQ
        || t == Token.Symbol.NE
        || t == Token.Symbol.LT
        || t == Token.Symbol.GT
        || t == Token.Symbol.LE
        || t == Token.Symbol.GE);
  }

  private static boolean isEquality(Token t) {
    return t == Token.Symbol.EQ || t == Token.Symbol.NE || t == Token.Symbol.IN;
  }

  private static boolean isValue(Token t) {
    return t instanceof Token.Value;
  }

  private static boolean is(List<Token> expression, int position, Token.Symbol symbol) {
    return position >= 0 && position < expression.size() && expression.get(position) == symbol;
  }

  // Strip the aws_dbe_b_ prefix if the name carries it, so a query that already names a
  // beacon attribute resolves to the same beacon (RealName).
  private static String realName(String s) {
    return (s.length() > BeaconVersion.BEACON_PREFIX.length()
            && s.startsWith(BeaconVersion.BEACON_PREFIX))
        ? s.substring(BeaconVersion.BEACON_PREFIX.length())
        : s;
  }
}
