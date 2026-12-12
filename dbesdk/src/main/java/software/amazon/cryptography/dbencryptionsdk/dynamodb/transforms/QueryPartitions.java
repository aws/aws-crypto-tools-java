// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.BeaconVersion;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.MaybeKeyMap;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.PartitionCounts;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms.ExpressionTokenizer.Token;

/**
 * The partition handling of a Query or Scan on a table whose beacons are spread over several
 * partitions (DDBSupport.dfy {@code ExtractPartition}, {@code TestPartitionForScan}; FilterExpr.dfy
 * {@code GetNumQueries}, {@code DoBeaconize}). A beacon value written to partition {@code p} of a
 * beacon with {@code n} partitions is hashed with {@code p % n}. A customer sends one query for each
 * number below the number of queries the key condition's beacons need, naming it in the value
 * {@code :aws_dbe_partition}; the query for {@code p} also reads partitions {@code p + queries},
 * {@code p + 2 * queries}, ... of the beacons in the filter.
 */
final class QueryPartitions {

  static final String PARTITION_VALUE = ":aws_dbe_partition";

  // StandardLibrary INT32_MAX_LIMIT: a partition number is below 2^31.
  private static final BigInteger PARTITION_LIMIT = BigInteger.ONE.shiftLeft(31);
  // String.dfy AlphaNumericUnder: a value name only matches where it isn't next to one of these.
  private static final String NAME_CHARACTERS =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";

  private QueryPartitions() {}

  /** The partition a query names, and the attribute values without {@code :aws_dbe_partition}. */
  record Extracted(Map<String, AttributeValue> values, int partition) {}

  /**
   * The partition a query names in {@code :aws_dbe_partition}, removed from the values (null when
   * it was the only one). Without it the partition is 0, which is allowed only when neither
   * expression names an encrypted attribute.
   *
   * @throws UnsupportedRequestException if the value is given with one partition, is not a number
   *     below the maximum, or is missing when an encrypted attribute is queried
   */
  static Extracted extractPartition(
    int maximum,
    String keyExpr,
    String filterExpr,
    Map<String, String> names,
    Map<String, AttributeValue> values,
    BeaconVersion beacons
  ) {
    if (maximum <= 1) {
      if (values != null && values.containsKey(PARTITION_VALUE)) {
        throw unsupported("If no partitions are configured, do not specify " + PARTITION_VALUE);
      }
      return new Extracted(values, 0);
    }
    AttributeValue named = values == null ? null : values.get(PARTITION_VALUE);
    if (named != null) {
      int partition = partitionNumber(named);
      if (partition >= maximum) {
        throw unsupported(
          PARTITION_VALUE + " specified in FilterExpression was " + partition +
          " must be less than the number of partitions: " + maximum
        );
      }
      Map<String, AttributeValue> rest = null;
      if (values.size() > 1) {
        rest = new LinkedHashMap<>(values);
        rest.remove(PARTITION_VALUE);
      }
      return new Extracted(rest, partition);
    }
    if (namesEncryptedField(filterExpr, names, beacons) || namesEncryptedField(keyExpr, names, beacons)) {
      throw unsupported("When numberOfPartitions is greater than one, Values must contain " + PARTITION_VALUE);
    }
    return new Extracted(values, 0);
  }

  /** @throws UnsupportedRequestException if a Scan's values hold {@code :aws_dbe_partition} */
  static void rejectPartitionForScan(Map<String, AttributeValue> values) {
    if (values != null && values.containsKey(PARTITION_VALUE)) {
      throw unsupported("A value for " + PARTITION_VALUE + " must not be specified for Scan operations.");
    }
  }

  /**
   * How many queries cover every partition of the beacons the key condition compares values
   * against, at most {@code maximum}; 1 without a key condition or values. An attribute is matched
   * to a beacon by its name as written, so one written as {@code #name} counts as one partition.
   *
   * @throws UnsupportedRequestException if the key condition uses a value the values don't hold
   */
  static int numberOfQueries(
    BeaconVersion beacons,
    int maximum,
    String keyExpr,
    Map<String, AttributeValue> values
  ) {
    if (keyExpr == null || values == null) {
      return 1;
    }
    List<Token> expr = ExpressionTokenizer.parse(keyExpr);
    int queries = 1;
    for (int pos = 0; pos < expr.size(); pos++) {
      if (!(expr.get(pos) instanceof Token.Value value)) {
        continue;
      }
      AttributeValue compared = values.get(value.s());
      if (compared == null) {
        throw unsupported(value.s() + " not found in ExpressionAttributeValueMap");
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
   * The query rewritten into beacon form for {@code partition}. When fewer queries than
   * partitions cover the key condition's beacons, the one query for {@code partition} also reads
   * partitions {@code partition + queries}, {@code partition + 2 * queries}, ...: the filter is
   * rewritten for each and the rewrites are joined with {@code OR}.
   */
  static ExprContext beaconize(
    BeaconVersion beacons,
    ExprContext context,
    MaybeKeyMap keys,
    int partition,
    int queries,
    int maximum
  ) {
    if (
      queries == maximum ||
      maximum - partition <= queries ||
      context.filterExpr() == null ||
      context.values() == null
    ) {
      return QueryBeaconizer.beaconize(beacons, context, keys, partition);
    }
    ExprContext first = QueryBeaconizer.beaconize(beacons, context, keys, partition);
    List<String> filters = new ArrayList<>();
    filters.add(orEmpty(first.filterExpr()));
    Map<String, AttributeValue> values = first.values() != null ? first.values() : Map.of();
    for (int current = partition + queries; current < maximum; current += queries) {
      ExprContext next = QueryBeaconizer.beaconize(beacons, context, keys, current);
      Merged merged = addContext(
        values,
        orEmpty(next.filterExpr()),
        next.values() != null ? next.values() : Map.of()
      );
      if (!filters.contains(merged.filter())) {
        filters.add(merged.filter());
      }
      values = merged.values();
    }
    String filter = filters.size() == 1 ? filters.get(0) : "(" + String.join(") OR (", filters) + ")";
    return new ExprContext(first.keyExpr(), filter, values, first.names());
  }

  private record Merged(String filter, Map<String, AttributeValue> values) {}

  // FilterExpr.dfy AddContext: a later partition's filter and values merged into the values so far.
  // Each value whose name already holds a different value is renamed in that filter. A name only
  // the later values have is not carried over: every partition rewrites the same expression, so
  // the names are the same.
  private static Merged addContext(
    Map<String, AttributeValue> soFar,
    String filter,
    Map<String, AttributeValue> later
  ) {
    TreeSet<String> sortedNames = new TreeSet<>(later.keySet());
    boolean allUnchanged = true;
    for (String name : sortedNames) {
      if (!later.get(name).equals(soFar.get(name))) {
        allUnchanged = false;
        break;
      }
    }
    if (allUnchanged) {
      return new Merged(filter, soFar);
    }
    Map<String, AttributeValue> values = new LinkedHashMap<>(soFar);
    String renamed = filter;
    for (String name : sortedNames) {
      AttributeValue value = later.get(name);
      if (soFar.containsKey(name) && !value.equals(soFar.get(name))) {
        if (name.isEmpty()) {
          throw InternalException.builder().message("Unexpected zero length key in ExpressionAttributeValueMap").build();
        }
        String newName = newName(name, values, value);
        values.put(newName, value);
        renamed = replaceWholeName(renamed, name, newName);
      }
    }
    return new Merged(renamed, values);
  }

  // FilterExpr.dfy MakeNewName: the name plus two letters, AA to ZZ, the first that is unused or
  // already holds this value.
  private static String newName(String name, Map<String, AttributeValue> values, AttributeValue value) {
    for (char first = 'A'; first <= 'Z'; first++) {
      for (char second = 'A'; second <= 'Z'; second++) {
        String candidate = name + first + second;
        AttributeValue existing = values.get(candidate);
        if (existing == null || existing.equals(value)) {
          return candidate;
        }
      }
    }
    throw InternalException.builder().message("Could not find new name").build();
  }

  // String.dfy SearchAndReplaceAllWhole: every occurrence of name that has no name character just
  // before or just after it, left to right, continuing after each replacement.
  private static String replaceWholeName(String source, String name, String replacement) {
    StringBuilder out = null;
    int copied = 0;
    int from = 0;
    while (from < source.length()) {
      int at = source.indexOf(name, from);
      if (at < 0) {
        break;
      }
      int end = at + name.length();
      boolean badStart = at > 0 && isNameCharacter(source.charAt(at - 1));
      boolean badEnd = end < source.length() && isNameCharacter(source.charAt(end));
      if (badStart || badEnd) {
        from = at + 1;
        continue;
      }
      if (out == null) {
        out = new StringBuilder(source.length() + replacement.length());
      }
      out.append(source, copied, at).append(replacement);
      copied = end;
      from = end;
    }
    if (out == null) {
      return source;
    }
    return out.append(source, copied, source.length()).toString();
  }

  private static boolean isNameCharacter(char c) {
    return NAME_CHARACTERS.indexOf(c) >= 0;
  }

  // DDBSupport.dfy GetNumber, with NormalizeNumber.dfy StrToInt's rules for the digits.
  private static int partitionNumber(AttributeValue value) {
    if (value.type() != AttributeValue.Type.N) {
      throw unsupported("Value of " + PARTITION_VALUE + " is not numeric (i.e. 'N')");
    }
    BigInteger number = decimalInteger(value.n());
    if (number.signum() < 0 || number.compareTo(PARTITION_LIMIT) >= 0) {
      throw unsupported("Value of " + PARTITION_VALUE + " out of range.");
    }
    return number.intValue();
  }

  private static BigInteger decimalInteger(String text) {
    String digits = text;
    boolean negative = false;
    if (!text.isEmpty() && (text.charAt(0) == '-' || text.charAt(0) == '+')) {
      negative = text.charAt(0) == '-';
      digits = text.substring(1);
    }
    if (digits.isEmpty()) {
      throw unsupported("An empty string is not a valid number.");
    }
    for (int i = 0; i < digits.length(); i++) {
      char c = digits.charAt(i);
      if (c < '0' || c > '9') {
        throw unsupported("The character '" + c + "' is not a valid decimal digit.");
      }
    }
    BigInteger magnitude = new BigInteger(digits);
    return negative ? magnitude.negate() : magnitude;
  }

  // FilterExpr.dfy UsesEncryptedField, with the name resolved through the names map.
  private static boolean namesEncryptedField(String expr, Map<String, String> names, BeaconVersion beacons) {
    if (expr == null) {
      return false;
    }
    for (Token token : ExpressionTokenizer.parse(expr)) {
      if (token instanceof Token.Attr attribute) {
        String name = names != null ? names.getOrDefault(attribute.s(), attribute.s()) : attribute.s();
        if (beacons.encryptedFields().contains(name)) {
          return true;
        }
      }
    }
    return false;
  }

  // FilterExpr.dfy AttrForValue: the attribute a value at expr[pos] is compared against, or null.
  private static Token.Attr attributeForValue(List<Token> expr, int pos) {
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
    int in = QueryBeaconizer.inPosition(expr, pos);
    if (in >= 1 && expr.get(in - 1) instanceof Token.Attr a) {
      return a;
    }
    return null;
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

  private static String orEmpty(String filter) {
    return filter != null ? filter : "";
  }

  private static UnsupportedRequestException unsupported(String message) {
    return UnsupportedRequestException.builder().message(message).build();
  }
}
