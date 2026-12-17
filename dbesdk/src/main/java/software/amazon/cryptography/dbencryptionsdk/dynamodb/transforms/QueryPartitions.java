// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.transforms;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeSet;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.UnsupportedRequestException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.BeaconVersion;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.ExpressionTokenizer;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.ExpressionTokenizer.Token;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search.MaybeKeyMap;

/**
 * The partition handling of a Query or Scan on a table whose beacons are spread over several
 * partitions (DDBSupport.dfy {@code ExtractPartition}, {@code TestPartitionForScan}; FilterExpr.dfy
 * {@code DoBeaconize}). A beacon value written to partition {@code p} of a beacon with {@code n}
 * partitions is hashed with {@code p % n}. A customer sends one query for each number below the
 * number of queries the key condition's beacons need ({@link QueryCount}), naming it in the value
 * {@code :aws_dbe_partition}; the query for {@code p} also reads partitions {@code p + queries},
 * {@code p + 2 * queries}, ... of the beacons in the filter.
 */
final class QueryPartitions {

  static final String PARTITION_VALUE = ":aws_dbe_partition";

  // StandardLibrary INT32_MAX_LIMIT: a partition number is below 2^31.
  private static final BigInteger PARTITION_LIMIT = BigInteger.ONE.shiftLeft(31);

  private QueryPartitions() {}

  /** The partition a query names, and the attribute values without {@code :aws_dbe_partition}. */
  static final class Extracted {
    private final Map<String, AttributeValue> values;
    private final int partition;

    Extracted(Map<String, AttributeValue> values, int partition) {
      this.values = values;
      this.partition = partition;
    }

    public Map<String, AttributeValue> values() {
      return values;
    }

    public int partition() {
      return partition;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Extracted)) {
        return false;
      }
      Extracted that = (Extracted) other;
      return Objects.equals(values, that.values) && partition == that.partition;
    }

    @Override
    public int hashCode() {
      return Objects.hash(values, partition);
    }

    @Override
    public String toString() {
      return "Extracted[values=" + values + ", partition=" + partition + "]";
    }
  }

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
      String keyExpression,
      String filterExpression,
      Map<String, String> names,
      Map<String, AttributeValue> values,
      BeaconVersion beacons) {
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
            PARTITION_VALUE
                + " specified in FilterExpression was "
                + partition
                + " must be less than the number of partitions: "
                + maximum);
      }
      Map<String, AttributeValue> rest = null;
      if (values.size() > 1) {
        rest = new LinkedHashMap<>(values);
        rest.remove(PARTITION_VALUE);
      }
      return new Extracted(rest, partition);
    }
    if (namesEncryptedField(filterExpression, names, beacons)
        || namesEncryptedField(keyExpression, names, beacons)) {
      throw unsupported(
          "When numberOfPartitions is greater than one, Values must contain " + PARTITION_VALUE);
    }
    return new Extracted(values, 0);
  }

  /**
   * @throws UnsupportedRequestException if a Scan's values hold {@code :aws_dbe_partition}
   */
  static void rejectPartitionForScan(Map<String, AttributeValue> values) {
    if (values != null && values.containsKey(PARTITION_VALUE)) {
      throw unsupported(
          "A value for " + PARTITION_VALUE + " must not be specified for Scan operations.");
    }
  }

  /**
   * The query rewritten into beacon form for {@code partition}. When fewer queries than partitions
   * cover the key condition's beacons, the one query for {@code partition} also reads partitions
   * {@code partition + queries}, {@code partition + 2 * queries}, ...: the filter is rewritten for
   * each and the rewrites are joined with {@code OR}.
   */
  static ExpressionContext beaconize(
      BeaconVersion beacons,
      ExpressionContext context,
      MaybeKeyMap keys,
      int partition,
      int queries,
      int maximum) {
    if (queries == maximum
        || maximum - partition <= queries
        || context.filterExpression() == null
        || context.values() == null) {
      return QueryBeaconizer.beaconize(beacons, context, keys, partition);
    }
    ExpressionContext first = QueryBeaconizer.beaconize(beacons, context, keys, partition);
    List<String> filters = new ArrayList<>();
    filters.add(orEmpty(first.filterExpression()));
    Map<String, AttributeValue> values =
        first.values() != null ? first.values() : Collections.emptyMap();
    for (int current = partition + queries; current < maximum; current += queries) {
      ExpressionContext next = QueryBeaconizer.beaconize(beacons, context, keys, current);
      Merged merged =
          addContext(
              values,
              orEmpty(next.filterExpression()),
              next.values() != null ? next.values() : Collections.emptyMap());
      if (!filters.contains(merged.filter())) {
        filters.add(merged.filter());
      }
      values = merged.values();
    }
    String filter =
        filters.size() == 1 ? filters.get(0) : "(" + String.join(") OR (", filters) + ")";
    return new ExpressionContext(first.keyExpression(), filter, values, first.names());
  }

  private static final class Merged {
    private final String filter;
    private final Map<String, AttributeValue> values;

    private Merged(String filter, Map<String, AttributeValue> values) {
      this.filter = filter;
      this.values = values;
    }

    public String filter() {
      return filter;
    }

    public Map<String, AttributeValue> values() {
      return values;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Merged)) {
        return false;
      }
      Merged that = (Merged) other;
      return Objects.equals(filter, that.filter) && Objects.equals(values, that.values);
    }

    @Override
    public int hashCode() {
      return Objects.hash(filter, values);
    }

    @Override
    public String toString() {
      return "Merged[filter=" + filter + ", values=" + values + "]";
    }
  }

  // FilterExpr.dfy AddContext: a later partition's filter and values merged into the values so far.
  // Each value whose name already holds a different value is renamed in that filter. A name only
  // the later values have is not carried over: every partition rewrites the same expression, so
  // the names are the same.
  private static Merged addContext(
      Map<String, AttributeValue> soFar, String filter, Map<String, AttributeValue> later) {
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
          throw InternalException.builder()
              .message("Unexpected zero length key in ExpressionAttributeValueMap")
              .build();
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
  private static String newName(
      String name, Map<String, AttributeValue> values, AttributeValue value) {
    for (char first = 'A'; first <= 'Z'; first++) {
      for (char second = 'A'; second <= 'Z'; second++) {
        String candidate = name + first + second;
        AttributeValue existing = values.get(candidate);
        if (existing == null || existing.equals(value)) {
          return candidate;
        }
      }
    }
    throw unsupported("Could not find new name");
  }

  // String.dfy SearchAndReplaceAllWhole: every occurrence of name with no letter, digit or _ just
  // before or just after it, left to right, each checked against the text as already replaced.
  private static String replaceWholeName(String source, String name, String replacement) {
    if (source.indexOf(name) < 0) {
      return source;
    }
    StringBuilder text = new StringBuilder(source);
    int from = 0;
    while (from < text.length()) {
      int at = text.indexOf(name, from);
      if (at < 0) {
        break;
      }
      int end = at + name.length();
      boolean badStart = at > 0 && ExpressionTokenizer.valueChar(text.charAt(at - 1));
      boolean badEnd = end < text.length() && ExpressionTokenizer.valueChar(text.charAt(end));
      if (badStart || badEnd) {
        from = at + 1;
        continue;
      }
      text.replace(at, end, replacement);
      from = at + replacement.length();
    }
    return text.toString();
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
  private static boolean namesEncryptedField(
      String expression, Map<String, String> names, BeaconVersion beacons) {
    if (expression == null) {
      return false;
    }
    for (Token token : ExpressionTokenizer.parse(expression)) {
      if (token instanceof Token.Attribute) {
        Token.Attribute attribute = (Token.Attribute) token;
        String name =
            names != null
                ? names.getOrDefault(attribute.text(), attribute.text())
                : attribute.text();
        if (beacons.encryptedFields().contains(name)) {
          return true;
        }
      }
    }
    return false;
  }

  private static String orEmpty(String filter) {
    return filter != null ? filter : "";
  }

  private static UnsupportedRequestException unsupported(String message) {
    return UnsupportedRequestException.builder().message(message).build();
  }
}
