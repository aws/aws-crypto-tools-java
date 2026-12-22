// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.materialproviders.internal;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Comparator;

/** Strict UTF-8 for strings that the message format stores as bytes. */
public final class Utf8 {

  /**
   * Orders strings by their UTF-8 bytes, unsigned; a string sorts before any longer string that
   * starts with it. This is the order that the message format serializes in.
   */
  // UTF-8 bytes sort in the same order as the code points they encode, so this compares code
  // points and encodes nothing.
  public static final Comparator<String> BYTE_ORDER = Utf8::compareCodePoints;

  private Utf8() {}

  /**
   * Whether {@code value} has a UTF-8 encoding: it contains no unpaired surrogate character, so it
   * is well-formed UTF-16.
   */
  public static boolean isEncodable(String value) {
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if (Character.isHighSurrogate(c)) {
        if (i + 1 == value.length() || !Character.isLowSurrogate(value.charAt(i + 1))) {
          return false;
        }
        i++;
      } else if (Character.isLowSurrogate(c)) {
        return false;
      }
    }
    return true;
  }

  /**
   * The UTF-8 bytes of {@code value}.
   *
   * @throws IllegalArgumentException if {@code value} contains an unpaired surrogate character
   */
  public static byte[] encode(String value) {
    // getBytes would replace an unpaired surrogate with '?' instead of failing.
    if (!isEncodable(value)) {
      throw new IllegalArgumentException("contains an unpaired surrogate character");
    }
    return value.getBytes(StandardCharsets.UTF_8);
  }

  /**
   * The string that {@code bytes} encode, or null if they are not well-formed UTF-8 (for example a
   * truncated sequence, an overlong form, or an encoded surrogate).
   */
  public static String decode(byte[] bytes) {
    return decode(bytes, 0, bytes.length);
  }

  /** As {@link #decode(byte[])}, for {@code length} bytes from {@code offset}. */
  public static String decode(byte[] bytes, int offset, int length) {
    try {
      return StandardCharsets.UTF_8
          .newDecoder()
          .onMalformedInput(CodingErrorAction.REPORT)
          .onUnmappableCharacter(CodingErrorAction.REPORT)
          .decode(ByteBuffer.wrap(bytes, offset, length))
          .toString();
    } catch (CharacterCodingException e) {
      return null;
    }
  }

  private static int compareCodePoints(String a, String b) {
    int i = 0;
    int j = 0;
    while (i < a.length() && j < b.length()) {
      int ca = a.codePointAt(i);
      int cb = b.codePointAt(j);
      if (ca != cb) {
        return Integer.compare(ca, cb);
      }
      i += Character.charCount(ca);
      j += Character.charCount(cb);
    }
    return Integer.compare(a.length() - i, b.length() - j);
  }
}
