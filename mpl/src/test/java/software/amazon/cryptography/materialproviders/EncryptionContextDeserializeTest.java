// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import org.junit.jupiter.api.Test;
import software.amazon.cryptography.materialproviders.exceptions.ValidationException;

class EncryptionContextDeserializeTest {

  // "a" -> "", then U+00E9 (C3 A9) -> "b".
  private static final byte[] TWO_PAIRS = {
    0, 2, 0, 1, 'a', 0, 0, 0, 2, (byte) 0xC3, (byte) 0xA9, 0, 1, 'b'
  };

  @Test
  void readsWhatSerializeWrites() {
    EncryptionContext context = Contexts.of("\u00e9", "b", "a", "", "\ud83d\ude00", "\uffff");
    assertEquals(context, EncryptionContext.deserialize(context.serialize()));
    assertEquals(Contexts.of("a", "", "\u00e9", "b"), EncryptionContext.deserialize(TWO_PAIRS));
  }

  @Test
  void noBytesIsTheEmptyContext() {
    assertSame(EncryptionContext.empty(), EncryptionContext.deserialize(new byte[0]));
  }

  @Test
  void acceptsKeysOutOfUtf8ByteOrderAndSortsThem() {
    byte[] reversed = {0, 2, 0, 1, 'b', 0, 0, 0, 1, 'a', 0, 0};
    EncryptionContext context = EncryptionContext.deserialize(reversed);
    assertEquals(Contexts.of("a", "", "b", ""), context);
    assertEquals("a", context.keySet().iterator().next());
  }

  //= spec/framework/structures.md#key-value-pair-count
  //= type=test
  //# The value of this field MUST be greater than 0.
  @Test
  void rejectsAZeroPairCount() {
    assertMessage("Serialized encryption context has a pair count of zero", new byte[] {0, 0});
  }

  //= spec/framework/structures.md#key-value-pair-entries
  //= type=test
  //# This sequence MUST NOT contain duplicate entries.
  @Test
  void rejectsARepeatedKey() {
    assertMessage(
        "Serialized encryption context repeats a key",
        new byte[] {0, 2, 0, 1, 'a', 0, 0, 0, 1, 'a', 0, 0});
  }

  @Test
  void rejectsTruncationAnywhere() {
    for (int length = 1; length < TWO_PAIRS.length; length++) {
      byte[] truncated = new byte[length];
      System.arraycopy(TWO_PAIRS, 0, truncated, 0, length);
      ValidationException e =
          assertThrows(ValidationException.class, () -> EncryptionContext.deserialize(truncated));
      assertTrue(
          e.getMessage().startsWith("Serialized encryption context is truncated: "),
          e.getMessage());
    }
  }

  @Test
  void rejectsBytesAfterTheLastPair() {
    byte[] extra = new byte[TWO_PAIRS.length + 1];
    System.arraycopy(TWO_PAIRS, 0, extra, 0, TWO_PAIRS.length);
    assertMessage("Serialized encryption context has bytes after its last pair", extra);
  }

  @Test
  void rejectsKeysAndValuesThatAreNotUtf8() {
    assertMessage(
        "Serialized encryption context has a key that is not UTF-8",
        new byte[] {0, 1, 0, 1, (byte) 0xC3, 0, 0});
    assertMessage(
        "Serialized encryption context has a value that is not UTF-8",
        new byte[] {0, 1, 0, 1, 'k', 0, 2, (byte) 0xC0, (byte) 0x80});
  }

  @Test
  void readsLengthsAsUnsigned() {
    // 0x80 and 0x8000 each have a byte with the high bit set, which a signed read would turn
    // negative.
    for (int length : new int[] {0x80, 0x8000}) {
      char[] chars = new char[length];
      Arrays.fill(chars, 'x');
      EncryptionContext context = Contexts.of("k", new String(chars));
      assertEquals(
          context, EncryptionContext.deserialize(context.serialize()), Integer.toHexString(length));
    }
  }

  @Test
  void rejectsNull() {
    assertThrows(NullPointerException.class, () -> EncryptionContext.deserialize(null));
  }

  private static void assertMessage(String message, byte[] serialized) {
    assertEquals(
        message,
        assertThrows(ValidationException.class, () -> EncryptionContext.deserialize(serialized))
            .getMessage());
  }
}
