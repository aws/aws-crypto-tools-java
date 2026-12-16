// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

/** String helpers for tests that Java 8 lacks: {@code String.repeat} and {@code HexFormat}. */
public final class TestStrings {

  private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();

  private TestStrings() {}

  /** {@code text} written {@code count} times, as Java 11's {@code text.repeat(count)}. */
  public static String repeat(String text, int count) {
    StringBuilder repeated = new StringBuilder(text.length() * count);
    for (int i = 0; i < count; i++) {
      repeated.append(text);
    }
    return repeated.toString();
  }

  /** Two lower-case hex digits per byte, as Java 17's {@code HexFormat.of().formatHex(bytes)}. */
  public static String hex(byte[] bytes) {
    char[] digits = new char[bytes.length * 2];
    for (int i = 0; i < bytes.length; i++) {
      digits[2 * i] = HEX_DIGITS[(bytes[i] >> 4) & 0x0F];
      digits[2 * i + 1] = HEX_DIGITS[bytes[i] & 0x0F];
    }
    return new String(digits);
  }
}
