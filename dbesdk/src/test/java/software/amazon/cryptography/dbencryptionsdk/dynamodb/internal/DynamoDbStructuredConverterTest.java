// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.TestMaps;
import software.amazon.cryptography.structuredencryption.internal.Terminal;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;

class DynamoDbStructuredConverterTest {

  private static SdkBytes bytes(int... values) {
    byte[] out = new byte[values.length];
    for (int i = 0; i < values.length; i++) {
      out[i] = (byte) values[i];
    }
    return SdkBytes.fromByteArray(out);
  }

  private static byte[] b(int... values) {
    byte[] out = new byte[values.length];
    for (int i = 0; i < values.length; i++) {
      out[i] = (byte) values[i];
    }
    return out;
  }

  // Each case: an attribute and its exact top-level encoding (value + typeId), from
  // test/DynamoToStruct.dfy. Asserts encode matches and decode round-trips.
  private static void assertGolden(
    AttributeValue attribute,
    byte[] expectedValue,
    byte[] expectedTypeId
  ) {
    Terminal terminal = DynamoDbStructuredConverter.attributeToStructured(attribute);
    assertArrayEquals(expectedValue, terminal.value());
    assertArrayEquals(expectedTypeId, terminal.typeId());
    assertEquals(attribute, DynamoDbStructuredConverter.structuredToAttribute(terminal));
  }

  @Test
  void scalarsMatchGoldenVectors() {
    assertGolden(AttributeValue.fromS("abc"), b(97, 98, 99), b(0, 1));
    assertGolden(AttributeValue.fromN("123"), b(49, 50, 51), b(0, 2));
    assertGolden(
      AttributeValue.fromB(bytes(1, 2, 3, 4, 5)),
      b(1, 2, 3, 4, 5),
      b(0xFF, 0xFF)
    );
    assertGolden(AttributeValue.fromNul(true), b(), b(0, 0));
    assertGolden(AttributeValue.fromBool(false), b(0), b(0, 4));
    assertGolden(AttributeValue.fromBool(true), b(1), b(0, 4));
  }

  @Test
  void numberIsNormalizedOnEncode() {
    // 000123.000 normalizes to 123; decode yields the normalized N("123").
    Terminal terminal = DynamoDbStructuredConverter.attributeToStructured(
      AttributeValue.fromN("000123.000")
    );
    assertArrayEquals(b(49, 50, 51), terminal.value());
    assertEquals(
      AttributeValue.fromN("123"),
      DynamoDbStructuredConverter.structuredToAttribute(terminal)
    );
  }

  @Test
  void setsMatchGoldenVectors() {
    assertGolden(
      AttributeValue.fromSs(Arrays.asList("abc", "de")),
      b(0, 0, 0, 2, 0, 0, 0, 3, 97, 98, 99, 0, 0, 0, 2, 100, 101),
      b(1, 1)
    );
    assertGolden(
      AttributeValue.fromNs(Arrays.asList("123", "45")),
      b(0, 0, 0, 2, 0, 0, 0, 3, 49, 50, 51, 0, 0, 0, 2, 52, 53),
      b(1, 2)
    );
    assertGolden(
      AttributeValue.fromBs(Arrays.asList(bytes(1, 2, 3), bytes(4, 5))),
      b(0, 0, 0, 2, 0, 0, 0, 3, 1, 2, 3, 0, 0, 0, 2, 4, 5),
      b(1, 0xFF)
    );
  }

  @Test
  void listMatchesGoldenVector() {
    AttributeValue list = AttributeValue.fromL(
      Arrays.asList(
        AttributeValue.fromB(bytes(1, 2, 3, 4, 5)),
        AttributeValue.fromNul(true),
        AttributeValue.fromBool(false)
      )
    );
    assertGolden(
      list,
      b(
        0,
        0,
        0,
        3,
        0xFF,
        0xFF,
        0,
        0,
        0,
        5,
        1,
        2,
        3,
        4,
        5,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        4,
        0,
        0,
        0,
        1,
        0
      ),
      b(3, 0)
    );
  }

  @Test
  void mapMatchesGoldenVector() {
    AttributeValue list = AttributeValue.fromL(
      Arrays.asList(
        AttributeValue.fromB(bytes(1, 2, 3, 4, 5)),
        AttributeValue.fromNul(true),
        AttributeValue.fromBool(false)
      )
    );
    // Written out of order: the encoding sorts the keys.
    AttributeValue map = AttributeValue.fromM(
      TestMaps.mapOf(
        "keyC",
        AttributeValue.fromBool(false),
        "keyA",
        AttributeValue.fromB(bytes(1, 2, 3, 4, 5)),
        "keyD",
        list,
        "keyB",
        AttributeValue.fromNul(true)
      )
    );
    byte[] expected = b(
      0,
      0,
      0,
      4,
      0,
      1,
      0,
      0,
      0,
      4,
      'k',
      'e',
      'y',
      'A',
      0xFF,
      0xFF,
      0,
      0,
      0,
      5,
      1,
      2,
      3,
      4,
      5,
      0,
      1,
      0,
      0,
      0,
      4,
      'k',
      'e',
      'y',
      'B',
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      1,
      0,
      0,
      0,
      4,
      'k',
      'e',
      'y',
      'C',
      0,
      4,
      0,
      0,
      0,
      1,
      0,
      0,
      1,
      0,
      0,
      0,
      4,
      'k',
      'e',
      'y',
      'D',
      3,
      0,
      0,
      0,
      0,
      28,
      0,
      0,
      0,
      3,
      0xFF,
      0xFF,
      0,
      0,
      0,
      5,
      1,
      2,
      3,
      4,
      5,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      4,
      0,
      0,
      0,
      1,
      0
    );
    assertGolden(map, expected, b(2, 0));
  }

  @Test
  void rejectsDuplicateStringSetEntry() {
    InvalidItemException thrown = assertThrows(
      InvalidItemException.class,
      () ->
        DynamoDbStructuredConverter.attributeToStructured(
          AttributeValue.fromSs(Arrays.asList("a", "a"))
        )
    );
    assertEquals("String Set had duplicate values", thrown.getMessage());
  }

  // An AttributeValue built with no member set has no DynamoDB type to serialize.
  @Test
  void rejectsAnAttributeValueWithNoMemberSet() {
    InvalidItemException thrown = assertThrowsExactly(
      InvalidItemException.class,
      () -> DynamoDbStructuredConverter.attributeToStructured(AttributeValue.builder().build())
    );
    assertEquals("Unsupported attribute type: UNKNOWN_TO_SDK_VERSION", thrown.getMessage());
  }

  @Test
  void rejectsNullTerminalWithNonZeroLength() {
    InvalidItemException thrown = assertThrows(
      InvalidItemException.class,
      () -> DynamoDbStructuredConverter.structuredToAttribute(new Terminal(b(0), b(0, 0)))
    );
    assertEquals("NULL type did not have length zero", thrown.getMessage());
  }

  private static AttributeValue alternatingNesting(int containers) {
    AttributeValue value = AttributeValue.fromS("hello");
    for (int i = 0; i < containers; i++) {
      value = i % 2 == 0 ? AttributeValue.fromM(Collections.singletonMap("key", value)) : AttributeValue.fromL(Collections.singletonList(value));
    }
    return value;
  }

  // test/DynamoToStruct.dfy TestMaxDepth and TestTooDeep: the top-level value is depth 1 and each
  // map or list adds one, so a leaf under 31 alternating containers is at the limit of 32.
  @Test
  void valueNestedToTheDepthLimitRoundTripsAndOneDeeperIsRejected() {
    AttributeValue atLimit = alternatingNesting(31);
    AttributeValue overLimit = alternatingNesting(32);
    Terminal encoded = DynamoDbStructuredConverter.attributeToStructured(atLimit);
    assertEquals(atLimit, DynamoDbStructuredConverter.structuredToAttribute(encoded));
    InvalidItemException thrown = assertThrowsExactly(
      InvalidItemException.class,
      () -> DynamoDbStructuredConverter.attributeToStructured(overLimit)
    );
    assertEquals("Depth of attribute structure to serialize exceeds limit of 32", thrown.getMessage());
  }

  // Decoding has the same bound. The 32-container encoding is built by hand, by wrapping the
  // 31-container one in a one-entry map: entry count, key type and length, "key", value type,
  // value length, value.
  @Test
  void decodingAValueNestedPastTheDepthLimitIsRejected() {
    Terminal inner = DynamoDbStructuredConverter.attributeToStructured(alternatingNesting(31));
    byte[] value = inner.value();
    byte[] wrapped = new byte[4 + 2 + 4 + 3 + 2 + 4 + value.length];
    ByteBuffer.wrap(wrapped)
      .putInt(1)
      .put(b(0, 1))
      .putInt(3)
      .put("key".getBytes(StandardCharsets.UTF_8))
      .put(inner.typeId())
      .putInt(value.length)
      .put(value);
    InvalidItemException thrown = assertThrowsExactly(
      InvalidItemException.class,
      () -> DynamoDbStructuredConverter.structuredToAttribute(new Terminal(wrapped, b(2, 0)))
    );
    assertEquals("Depth of attribute structure to deserialize exceeds limit of 32", thrown.getMessage());
  }
}
