// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidConfigurationException;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.DynamoDbStructuredConverter;

class TerminalLocationTest {

  @Test
  void parsesBareFieldNameAsSingleMapSelector() {
    assertEquals(
        Collections.singletonList(new TerminalLocation.MapKey("foo")),
        TerminalLocation.make("foo").selectors());
  }

  @Test
  void parsesMapAndListSegments() {
    assertEquals(
        Arrays.asList(
            new TerminalLocation.MapKey("a"),
            new TerminalLocation.MapKey("b"),
            new TerminalLocation.ListIndex(3),
            new TerminalLocation.MapKey("c")),
        TerminalLocation.make("a.b[3].c").selectors());
  }

  @Test
  void rejectsEmptyLocation() {
    assertThrows(InvalidConfigurationException.class, () -> TerminalLocation.make(""));
  }

  @Test
  void rejectsNonNumericListIndex() {
    assertThrows(InvalidConfigurationException.class, () -> TerminalLocation.make("a[x]"));
  }

  @Test
  void rejectsUnterminatedListIndex() {
    assertThrows(InvalidConfigurationException.class, () -> TerminalLocation.make("a[3"));
  }

  @Test
  void rejectsListIndexTooLarge() {
    assertThrows(
        InvalidConfigurationException.class,
        () -> TerminalLocation.make("a[99999999999999999999]"));
  }

  @Test
  void locatesTopLevelAttribute() {
    Map<String, AttributeValue> item = Collections.singletonMap("foo", AttributeValue.fromS("bar"));
    assertEquals(
        Optional.of(AttributeValue.fromS("bar")),
        TerminalLocation.make("foo").terminalToAttribute(item));
  }

  @Test
  void absentTopLevelAttributeIsEmpty() {
    assertEquals(
        Optional.empty(), TerminalLocation.make("foo").terminalToAttribute(Collections.emptyMap()));
  }

  @Test
  void locatesNestedMapValue() {
    Map<String, AttributeValue> item =
        Collections.singletonMap(
            "a", AttributeValue.fromM(Collections.singletonMap("b", AttributeValue.fromS("x"))));
    assertEquals(
        Optional.of(AttributeValue.fromS("x")),
        TerminalLocation.make("a.b").terminalToAttribute(item));
  }

  @Test
  void locatesListElementByIndex() {
    Map<String, AttributeValue> item =
        Collections.singletonMap(
            "a",
            AttributeValue.fromL(
                Arrays.asList(AttributeValue.fromS("x"), AttributeValue.fromS("y"))));
    assertEquals(
        Optional.of(AttributeValue.fromS("y")),
        TerminalLocation.make("a[1]").terminalToAttribute(item));
  }

  @Test
  void missingNestedKeyIsEmpty() {
    Map<String, AttributeValue> item =
        Collections.singletonMap(
            "a", AttributeValue.fromM(Collections.singletonMap("b", AttributeValue.fromS("x"))));
    assertEquals(Optional.empty(), TerminalLocation.make("a.c").terminalToAttribute(item));
  }

  @Test
  void outOfRangeListIndexIsEmpty() {
    Map<String, AttributeValue> item =
        Collections.singletonMap(
            "a", AttributeValue.fromL(Collections.singletonList(AttributeValue.fromS("x"))));
    assertEquals(Optional.empty(), TerminalLocation.make("a[5]").terminalToAttribute(item));
  }

  // An index of 2^63 or more is past the end of any list. Dafny compares the index as uint64
  // (TermLoc.dfy GetTerminal), so it is absent, not a negative position read as element 0.
  @Test
  void listIndexAtOrAbove2To63IsEmpty() {
    Map<String, AttributeValue> item =
        Collections.singletonMap(
            "a", AttributeValue.fromL(Collections.singletonList(AttributeValue.fromS("x"))));
    assertEquals(
        Optional.empty(),
        TerminalLocation.make("a[9223372036854775808]").terminalToAttribute(item));
    assertEquals(
        Optional.empty(),
        TerminalLocation.make("a[9999999999999999999]").terminalToAttribute(item));
  }

  // A nested map key that is missing from the map is looked up again under the expression
  // attribute name it aliases (TermLoc.dfy GetTerminal, the names argument); the root key is not.
  @Test
  void nestedMapKeyResolvesThroughExpressionAttributeNames() {
    Map<String, AttributeValue> item =
        Collections.singletonMap(
            "a", AttributeValue.fromM(Collections.singletonMap("b", AttributeValue.fromS("x"))));
    Map<String, String> names = new HashMap<>();
    names.put("#b", "b");
    names.put("#a", "a");
    assertEquals(
        Optional.of(AttributeValue.fromS("x")),
        TerminalLocation.make("a.#b").terminalToAttribute(item, names));
    assertEquals(Optional.empty(), TerminalLocation.make("a.#b").terminalToAttribute(item));
    assertEquals(Optional.empty(), TerminalLocation.make("#a.b").terminalToAttribute(item, names));
  }

  @Test
  void mapSelectorOnListIsEmpty() {
    Map<String, AttributeValue> item =
        Collections.singletonMap(
            "a", AttributeValue.fromL(Collections.singletonList(AttributeValue.fromS("x"))));
    assertEquals(Optional.empty(), TerminalLocation.make("a.b").terminalToAttribute(item));
  }

  @Test
  void listSelectorOnMapIsEmpty() {
    Map<String, AttributeValue> item =
        Collections.singletonMap(
            "a", AttributeValue.fromM(Collections.singletonMap("b", AttributeValue.fromS("x"))));
    assertEquals(Optional.empty(), TerminalLocation.make("a[0]").terminalToAttribute(item));
  }

  @Test
  void selectorPastScalarIsEmpty() {
    Map<String, AttributeValue> item = Collections.singletonMap("a", AttributeValue.fromS("x"));
    assertEquals(Optional.empty(), TerminalLocation.make("a.b").terminalToAttribute(item));
  }

  @Test
  void terminalToBytesSerializesLocatedValue() {
    Map<String, AttributeValue> item = Collections.singletonMap("a", AttributeValue.fromN("1.23"));
    assertEquals(Optional.empty(), TerminalLocation.make("missing").terminalToBytes(item));
    Optional<byte[]> located = TerminalLocation.make("a").terminalToBytes(item);
    assertTrue(located.isPresent());
    assertArrayEquals(
        DynamoDbStructuredConverter.attributeToStructured(AttributeValue.fromN("1.23")).value(),
        located.get());
  }
}
