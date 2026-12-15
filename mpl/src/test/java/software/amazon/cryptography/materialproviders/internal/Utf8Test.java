// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.internal;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class Utf8Test {

  @Test
  void encodesWellFormedStringsAndRejectsLoneSurrogates() {
    assertArrayEquals("a\u00e9\ud83d\ude00".getBytes(StandardCharsets.UTF_8), Utf8.encode("a\u00e9\ud83d\ude00"));
    assertTrue(Utf8.isEncodable(""));
    assertTrue(Utf8.isEncodable("\ud83d\ude00"));
    for (String bad : new String[] { "\ud800", "a\udc00", "\ud83d" }) {
      assertFalse(Utf8.isEncodable(bad), bad);
      assertThrows(IllegalArgumentException.class, () -> Utf8.encode(bad));
    }
  }

  @Test
  void decodesOnlyWellFormedUtf8() {
    assertEquals("\u00e9", Utf8.decode(new byte[] { (byte) 0xC3, (byte) 0xA9 }));
    assertEquals("", Utf8.decode(new byte[0]));
    // Truncated, overlong, an encoded surrogate, and a byte that never appears in UTF-8.
    assertNull(Utf8.decode(new byte[] { (byte) 0xC3 }));
    assertNull(Utf8.decode(new byte[] { (byte) 0xC0, (byte) 0x80 }));
    assertNull(Utf8.decode(new byte[] { (byte) 0xED, (byte) 0xA0, (byte) 0x80 }));
    assertNull(Utf8.decode(new byte[] { (byte) 0xFF }));
  }

  @Test
  void comparesBytesUnsignedWithAPrefixFirst() {
    assertTrue(Utf8.compare(new byte[] { 1 }, new byte[] { (byte) 0x80 }) < 0);
    assertTrue(Utf8.compare(new byte[] { (byte) 0x80 }, new byte[] { 1 }) > 0);
    assertTrue(Utf8.compare(new byte[] { 1 }, new byte[] { 1, 0 }) < 0);
    assertTrue(Utf8.compare(new byte[] { 1, 0 }, new byte[] { 1 }) > 0);
    assertEquals(0, Utf8.compare(new byte[] { 1, 2 }, new byte[] { 1, 2 }));
    assertTrue(Utf8.BYTE_ORDER.compare("\uffff", "\ud83d\ude00") < 0);
  }
}
