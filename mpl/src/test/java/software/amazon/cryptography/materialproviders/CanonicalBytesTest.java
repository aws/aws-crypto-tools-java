// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.materialproviders.exceptions.ValidationException;

class CanonicalBytesTest {

  //= spec/framework/structures.md#serialization
  //= type=test
  //# If the encryption context is empty, its serialization MUST be
  //# an empty byte sequence.
  @Test
  void anEmptyContextSerializesToNoBytes() {
    assertArrayEquals(new byte[0], EncryptionContext.empty().serialize());
  }

  //= spec/framework/structures.md#serialization
  //= type=test
  //# If the encryption context is not empty, its serialization MUST
  //# take the following form:
  //
  //= spec/framework/structures.md#key-value-pair-entries
  //= type=test
  //# These entries MUST be sorted, by key,
  //# in ascending order according to the UTF-8 encoded binary value.
  @Test
  void knownAnswer() {
    // Two pairs in UTF-8 byte order: "a" -> "", then U+00E9 (C3 A9) -> "b".
    assertArrayEquals(
        new byte[] {0, 2, 0, 1, 'a', 0, 0, 0, 2, (byte) 0xC3, (byte) 0xA9, 0, 1, 'b'},
        Contexts.of("\u00e9", "b", "a", "").serialize());
    EncryptionContext context = Contexts.of("k", "v");
    assertNotSame(context.serialize(), context.serialize());
  }

  @Test
  void aKeyOrValueOf65535BytesFitsAndOneMoreDoesNot() {
    char[] longest = new char[65535];
    Arrays.fill(longest, 'x');
    String max = new String(longest);
    assertEquals(2 + 2 + 1 + 2 + 65535, Contexts.of("k", max).serialize().length);
    assertEquals(2 + 2 + 65535 + 2 + 1, Contexts.of(max, "v").serialize().length);
    String message = "An encryption context key or value is longer than 65535 bytes";
    assertEquals(
        message,
        assertThrows(ValidationException.class, () -> Contexts.of("k", max + "x").serialize())
            .getMessage());
    assertEquals(
        message,
        assertThrows(ValidationException.class, () -> Contexts.of(max + "x", "v").serialize())
            .getMessage());
  }

  @Test
  void contextsOf65535PairsFitAndOneMoreDoesNot() {
    Map<String, String> pairs = new HashMap<>();
    for (int i = 0; i < 65535; i++) {
      pairs.put(Integer.toString(i), "");
    }
    byte[] bytes = EncryptionContext.fromMap(pairs).serialize();
    assertEquals((byte) 0xFF, bytes[0]);
    assertEquals((byte) 0xFF, bytes[1]);
    pairs.put("65535", "");
    assertEquals(
        "Encryption context has more than 65535 pairs",
        assertThrows(ValidationException.class, () -> EncryptionContext.fromMap(pairs).serialize())
            .getMessage());
  }
}
