// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.DynamoDbStructuredConverter;

/**
 * A terminal location: the parsed form of a beacon's source-value path into a DynamoDB item
 * (TermLoc.dfy {@code MakeTermLoc}, {@code TermToAttr}). A location string like {@code "a.b[3].c"}
 * parses to a list of {@link Selector}s whose first element is always a map key; locating a value
 * walks the item along those selectors.
 *
 * <p>Behavioral parity target: {@code TermLoc} in
 * DynamoDbEncryption/dafny/DynamoDbEncryption/src/TermLoc.dfy.
 */
public final class TerminalLocation {

  /** One navigation step: into a map by key, or into a list by index. */
  abstract static class Selector {
    // Package-private: MapKey and ListIndex are the only subtypes.
    Selector() {}
  }

  static final class MapKey extends Selector {
    private final String key;

    MapKey(String key) {
      this.key = key;
    }

    public String key() {
      return key;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof MapKey)) {
        return false;
      }
      MapKey that = (MapKey) other;
      return Objects.equals(key, that.key);
    }

    @Override
    public int hashCode() {
      return Objects.hashCode(key);
    }

    @Override
    public String toString() {
      return "MapKey[key=" + key + "]";
    }
  }

  static final class ListIndex extends Selector {
    private final long position;

    ListIndex(long position) {
      this.position = position;
    }

    public long position() {
      return position;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof ListIndex)) {
        return false;
      }
      ListIndex that = (ListIndex) other;
      return position == that.position;
    }

    @Override
    public int hashCode() {
      return Long.hashCode(position);
    }

    @Override
    public String toString() {
      return "ListIndex[position=" + position + "]";
    }
  }

  // The bound on a list index before each further digit is read, as in Dafny's TermLoc.dfy
  // GetNumber: an index that reaches it before its last digit fails to parse instead of
  // overflowing 64 bits.
  private static final long MAX_LIST_INDEX = 0xfff_ffff_ffff_ffffL;

  private final List<Selector> selectors;

  private TerminalLocation(List<Selector> selectors) {
    this.selectors = selectors;
  }

  /**
   * Parse a terminal-location string. The first segment is a bare field name (up to the first
   * {@code .} or {@code [}); {@code .name} is a map lookup; {@code [n]} is a list index. The result
   * always begins with a map key, so a bare {@code "foo"} parses to a single map selector.
   *
   * @throws InvalidConfigurationException if the string is empty, a {@code [} segment is
   *     unterminated, or a list index is non-numeric or exceeds the maximum
   */
  public static TerminalLocation make(String location) {
    if (location.isEmpty()) {
      throw InvalidConfigurationException.builder()
          .message("Path specification must not be empty.")
          .build();
    }
    int position = findStartOfNext(location);
    if (position < 0) {
      return new TerminalLocation(Collections.singletonList(new MapKey(location)));
    }
    List<Selector> selectors = new ArrayList<>();
    selectors.add(new MapKey(location.substring(0, position)));
    selectors.addAll(parseSelectors(location.substring(position)));
    return new TerminalLocation(selectors);
  }

  /**
   * A location of a single map key (Dafny {@code TermLocMap}): the beacon query rewrite uses it for
   * a rewritten {@code aws_dbe_b_<name>} attribute, and the tokenizer uses it as the fallback for
   * an attribute token that is not a parseable path.
   */
  public static TerminalLocation ofKey(String key) {
    return new TerminalLocation(Collections.singletonList(new MapKey(key)));
  }

  /**
   * The located attribute value, or empty if it is absent. Every navigation miss (a missing key, an
   * out-of-range index, or a selector that does not match the value's shape) is reported as absent,
   * not an error (TermLoc.dfy {@code GetTerminal}): no beacon is written for an item that lacks the
   * field.
   */
  public Optional<AttributeValue> terminalToAttribute(Map<String, AttributeValue> item) {
    return terminalToAttribute(item, null);
  }

  /**
   * Like {@link #terminalToAttribute(Map)}, but a nested map key that the map lacks is looked up
   * again under the attribute name it stands for in {@code expressionAttributeNames} (for example
   * {@code #b} in {@code a.#b}), as a query filter does. The first key is never resolved this way.
   *
   * @param expressionAttributeNames the request's expression attribute names, or null for none
   */
  public Optional<AttributeValue> terminalToAttribute(
      Map<String, AttributeValue> item, Map<String, String> expressionAttributeNames) {
    AttributeValue current = item.get(firstKey());
    for (int i = 1; current != null && i < selectors.size(); i++) {
      current = step(current, selectors.get(i), expressionAttributeNames);
    }
    return Optional.ofNullable(current);
  }

  /**
   * The located attribute serialized to its top-level value bytes (via {@link
   * DynamoDbStructuredConverter}), or empty if the attribute is absent. A value that can't be
   * serialized throws {@link InvalidItemException} instead of returning empty.
   */
  public Optional<byte[]> terminalToBytes(Map<String, AttributeValue> item) {
    return terminalToAttribute(item)
        .map(attribute -> DynamoDbStructuredConverter.attributeToStructured(attribute).value());
  }

  private String firstKey() {
    return ((MapKey) selectors.get(0)).key();
  }

  // The root map key of this location (location[0].key): the stored attribute a beacon or
  // virtual-field part reads from.
  String rootKey() {
    return firstKey();
  }

  /**
   * The located value as a string, or empty if absent (TermLoc.dfy {@code TermToString}): a string
   * as is, a number as its stored text, a boolean as {@code "true"} or {@code "false"}, and null as
   * {@code "null"}.
   *
   * @throws InvalidItemException if the located value is a binary, a set, a list, a map or has no
   *     member set
   */
  Optional<String> terminalToString(Map<String, AttributeValue> item) {
    return terminalToAttribute(item).map(TerminalLocation::attributeToString);
  }

  // TermLoc.dfy AttrValueToString.
  private static String attributeToString(AttributeValue value) {
    switch (value.type()) {
      case S:
        return value.s();
      case N:
        return value.n();
      case BOOL:
        return value.bool() ? "true" : "false";
      case NUL:
        return "null";
      case B:
        throw notAString("Can't convert Binary to string");
      case SS:
        throw notAString("Can't convert String Set to string.");
      case NS:
        throw notAString("Can't convert Number Set to string.");
      case BS:
        throw notAString("Can't convert Binary Set to string.");
      case L:
        throw notAString("Can't convert List to string.");
      case M:
        throw notAString("Can't convert Map to string.");
      case UNKNOWN_TO_SDK_VERSION:
        throw notAString("Can't convert an attribute of unknown type to string.");
      default:
        throw InternalException.builder().message("Unknown attribute type " + value.type()).build();
    }
  }

  private static InvalidItemException notAString(String message) {
    return InvalidItemException.builder().message(message).build();
  }

  // The single map key when this location is one bare segment, else empty, used to
  // detect a location that names a virtual field rather than a stored attribute.
  Optional<String> singleSegmentKey() {
    return selectors.size() == 1 && selectors.get(0) instanceof MapKey
        ? Optional.of(((MapKey) selectors.get(0)).key())
        : Optional.empty();
  }

  // Two locations are equal when they select the same path; configuration checks compare them.
  @Override
  public boolean equals(Object other) {
    return other instanceof TerminalLocation
        && selectors.equals(((TerminalLocation) other).selectors);
  }

  @Override
  public int hashCode() {
    return selectors.hashCode();
  }

  List<Selector> selectors() {
    return selectors;
  }

  // One navigation step, or null when the selector cannot be followed (wrong shape,
  // missing key, or out-of-range index), all of which mean "absent" to the caller.
  private static AttributeValue step(
      AttributeValue value, Selector selector, Map<String, String> expressionAttributeNames) {
    switch (value.type()) {
      case L:
        if (!(selector instanceof ListIndex)) {
          return null;
        }
        // The position is an unsigned 64-bit value, as in Dafny; one at or past 2^63 is negative
        // as a long and must still count as past the end.
        long position = ((ListIndex) selector).position();
        return Long.compareUnsigned(position, value.l().size()) < 0
            ? value.l().get((int) position)
            : null;
      case M:
        if (!(selector instanceof MapKey)) {
          return null;
        }
        String key = ((MapKey) selector).key();
        AttributeValue found = value.m().get(key);
        if (found == null && expressionAttributeNames != null) {
          String aliased = expressionAttributeNames.get(key);
          if (aliased != null) {
            found = value.m().get(aliased);
          }
        }
        return found;
      default:
        return null;
    }
  }

  // Index of the first '.' or '[', or -1 if the string contains neither.
  private static int findStartOfNext(String s) {
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c == '.' || c == '[') {
        return i;
      }
    }
    return -1;
  }

  // Parse the selectors following the field name. The input starts with '.' or '['; each
  // segment runs up to the next '.' or '['.
  private static List<Selector> parseSelectors(String s) {
    List<Selector> parsedSelectors = new ArrayList<>();
    while (true) {
      int next = findStartOfNext(s.substring(1));
      int end = next < 0 ? s.length() : next + 1;
      parsedSelectors.add(parseSelector(s.substring(0, end)));
      if (next < 0) {
        return parsedSelectors;
      }
      s = s.substring(end);
    }
  }

  // Parse one segment: '.name' -> map key, '[n]' -> list index.
  private static Selector parseSelector(String s) {
    if (s.charAt(0) == '.') {
      return new MapKey(s.substring(1));
    }
    if (s.charAt(s.length() - 1) != ']') {
      throw InvalidConfigurationException.builder().message("List index must end with ]").build();
    }
    return new ListIndex(parseIndex(s.substring(1, s.length() - 1)));
  }

  private static long parseIndex(String s) {
    long value = 0;
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c < '0' || c > '9') {
        throw InvalidConfigurationException.builder()
            .message("Unexpected character in number : " + c)
            .build();
      }
      // Dafny accumulates in uint64 and checks the bound before each digit, so the value can
      // already be 2^63 or more (negative as a long); compare unsigned here and in step().
      if (Long.compareUnsigned(value, MAX_LIST_INDEX) >= 0) {
        throw InvalidConfigurationException.builder()
            .message("Number is too big for list index : " + s)
            .build();
      }
      value = value * 10 + (c - '0');
    }
    return value;
  }
}
