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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

class Utf8Test {

  @Test
  void aStringWithAnUnpairedSurrogateHasNoUtf8Form() {
    for (String good : new String[] {"", "a", "\u00e9", "\ud83d\ude00", "a\ud83d\ude00b"}) {
      assertTrue(Utf8.isEncodable(good), good);
      assertArrayEquals(good.getBytes(StandardCharsets.UTF_8), Utf8.encode(good), good);
    }
    // A high surrogate at the end or before a non-surrogate, a low surrogate alone, a reversed
    // pair.
    for (String bad : new String[] {"\ud800", "\ud800a", "a\udc00", "\udc00\ud800"}) {
      assertFalse(Utf8.isEncodable(bad), bad);
      assertThrows(IllegalArgumentException.class, () -> Utf8.encode(bad), bad);
    }
  }

  @Test
  void decodesOnlyWellFormedUtf8() {
    assertEquals("\u00e9", decodeAll(new byte[] {(byte) 0xC3, (byte) 0xA9}));
    assertEquals("", decodeAll(new byte[0]));
    // Truncated, overlong, an encoded surrogate, and a byte that never appears in UTF-8.
    assertNull(decodeAll(new byte[] {(byte) 0xC3}));
    assertNull(decodeAll(new byte[] {(byte) 0xC0, (byte) 0x80}));
    assertNull(decodeAll(new byte[] {(byte) 0xED, (byte) 0xA0, (byte) 0x80}));
    assertNull(decodeAll(new byte[] {(byte) 0xFF}));
  }

  @Test
  void decodesOnlyTheRangeAsked() {
    byte[] bytes = {'x', (byte) 0xC3, (byte) 0xA9, 'y'};
    assertEquals("\u00e9", Utf8.decode(bytes, 1, 2));
    assertNull(Utf8.decode(bytes, 1, 1));
  }

  @Test
  void byteOrderMatchesSortingTheUtf8Bytes() {
    List<String> strings =
        Arrays.asList(
            "",
            "a",
            "ab",
            "b",
            "\u007f",
            "\u0080",
            "\u00e9",
            "\u07ff",
            "\u0800",
            "\ud7ff",
            "\ue000",
            "\uffff",
            "\ud800\udc00",
            "\ud83d\ude00",
            "\udbff\udfff",
            "a\ud83d\ude00",
            "a\uffff");
    for (String a : strings) {
      for (String b : strings) {
        assertEquals(
            Integer.signum(compareBytes(a, b)),
            Integer.signum(Utf8.BYTE_ORDER.compare(a, b)),
            a + " vs " + b);
      }
    }
  }

  @Test
  void aPrefixSortsFirst() {
    List<String> sorted = new ArrayList<>(Arrays.asList("abc", "ab", "a", ""));
    sorted.sort(Utf8.BYTE_ORDER);
    assertEquals(Arrays.asList("", "a", "ab", "abc"), sorted);
  }

  private static String decodeAll(byte[] bytes) {
    return Utf8.decode(bytes, 0, bytes.length);
  }

  // Unsigned byte-by-byte comparison of the UTF-8 encodings, the order the spec defines.
  private static int compareBytes(String a, String b) {
    byte[] x = a.getBytes(StandardCharsets.UTF_8);
    byte[] y = b.getBytes(StandardCharsets.UTF_8);
    for (int i = 0; i < Math.min(x.length, y.length); i++) {
      int difference = (x[i] & 0xFF) - (y[i] & 0xFF);
      if (difference != 0) {
        return difference;
      }
    }
    return x.length - y.length;
  }
}
