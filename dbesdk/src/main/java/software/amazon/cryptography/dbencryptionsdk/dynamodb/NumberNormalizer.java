// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.Objects;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InvalidItemException;

/**
 * DynamoDB number normalization, ported from {@code NormalizeNumber.dfy}. A DynamoDB
 * Number is stored as its normalized decimal string: the exponent is folded into the decimal point,
 * insignificant leading/trailing zeros are dropped, and the result is bounded to
 * 38 significant digits and DynamoDB's supported magnitude range. Zero
 * normalizes to {@code "0"} (its sign dropped); other values keep their sign.
 */
public final class NumberNormalizer {

  private static final int MAX_SIGNIFICANT_DIGITS = 38;
  private static final BigInteger MIN_EXPONENT_MAGNITUDE = BigInteger.valueOf(
    -129
  );
  private static final BigInteger MAX_EXPONENT_MAGNITUDE = BigInteger.valueOf(
    126
  );

  private NumberNormalizer() {}

  /**
   * Returns the normalized form of {@code input}.
   *
   * @throws InvalidItemException if {@code input} is not a valid DynamoDB number. The message says
   *     what is wrong, never the number, because the number can be an item's plaintext value.
   */
  public static String normalizeNumber(String input) {
    if (input.isEmpty()) {
      throw InvalidItemException
        .builder()
        .message("An empty string is not a valid number.")
        .build();
    }
    boolean negative = false;
    String n = input;
    char first = n.charAt(0);
    if (first == '-') {
      negative = true;
      n = n.substring(1);
    } else if (first == '+') {
      n = n.substring(1);
    }
    if (n.isEmpty()) {
      throw InvalidItemException
        .builder()
        .message("An empty string is not a valid number.")
        .build();
    }
    String normalized = trimZerosFromValidNumber(normalizePositive(n));
    return (negative && !normalized.equals("0"))
      ? "-" + normalized
      : normalized;
  }

  // Parsed form of AAA.BBBeCCC: digits = "AAABBB", pointPosition = index of the decimal
  // point within digits, exponent = CCC.
  private static final class Parsed {
    private final String digits;
    private final int pointPosition;
    private final BigInteger exponent;

    private Parsed(String digits, int pointPosition, BigInteger exponent) {
      this.digits = digits;
      this.pointPosition = pointPosition;
      this.exponent = exponent;
    }

    public String digits() {
      return digits;
    }

    public int pointPosition() {
      return pointPosition;
    }

    public BigInteger exponent() {
      return exponent;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Parsed)) {
        return false;
      }
      Parsed that = (Parsed) other;
      return Objects.equals(digits, that.digits) && pointPosition == that.pointPosition && Objects.equals(exponent, that.exponent);
    }

    @Override
    public int hashCode() {
      return Objects.hash(digits, pointPosition, exponent);
    }

    @Override
    public String toString() {
      return "Parsed[digits=" + digits + ", pointPosition=" + pointPosition + ", exponent=" + exponent + "]";
    }
  }

  private static String normalizePositive(String n) {
    Parsed parsed = parseNumber(n);
    String value = parsed.digits();
    int position = parsed.pointPosition();
    // Strip leading zeros before the point and trailing zeros after it.
    while (!value.isEmpty()) {
      if (value.charAt(0) == '0' && position > 0) {
        value = value.substring(1);
        position--;
      } else if (
        value.charAt(value.length() - 1) == '0' && position < value.length()
      ) {
        value = value.substring(0, value.length() - 1);
      } else {
        break;
      }
    }

    String digitsOfPrecision = skipAllTrailingZeros(skipLeadingZeros(value));
    if (digitsOfPrecision.length() > MAX_SIGNIFICANT_DIGITS) {
      throw InvalidItemException
        .builder()
        .message("Attempting to store more than 38 significant digits in a Number.")
        .build();
    }
    if (digitsOfPrecision.isEmpty()) {
      return "0";
    }

    BigInteger newPosition = BigInteger.valueOf(position).add(parsed.exponent());
    BigInteger leadingZeros = BigInteger.valueOf(countZeros(value));
    if (newPosition.signum() <= 0) {
      if (newPosition.subtract(leadingZeros).compareTo(MIN_EXPONENT_MAGNITUDE) < 0) {
        throw InvalidItemException
          .builder()
          .message("Attempting to store a number with magnitude smaller than supported range.")
          .build();
      }
      return "0." + zeros(newPosition.negate().intValueExact()) + value;
    } else if (newPosition.compareTo(BigInteger.valueOf(value.length())) >= 0) {
      if (newPosition.subtract(leadingZeros).compareTo(MAX_EXPONENT_MAGNITUDE) > 0) {
        throw InvalidItemException
          .builder()
          .message("Attempting to store a number with magnitude larger than supported range.")
          .build();
      }
      return value + zeros(newPosition.intValueExact() - value.length());
    } else {
      int p = newPosition.intValueExact();
      return value.substring(0, p) + "." + value.substring(p);
    }
  }

  private static Parsed parseNumber(String n) {
    int preDot = countDigits(n, 0);
    if (n.length() == preDot) {
      return new Parsed(n, n.length(), BigInteger.ZERO);
    }
    if (n.charAt(preDot) == '.') {
      int postDot = countDigits(n, preDot + 1);
      if (preDot + postDot == 0) {
        throw InvalidItemException
          .builder()
          .message("Number needs digits either before or after the decimal point.")
          .build();
      }
      int length = preDot + postDot + 1;
      String digits = n.substring(0, preDot) + n.substring(preDot + 1, length);
      if (length == n.length()) {
        return new Parsed(digits, preDot, BigInteger.ZERO);
      }
      if (isExponent(n.charAt(length))) {
        return new Parsed(digits, preDot, stringToInt(n.substring(length + 1)));
      }
      throw InvalidItemException
        .builder()
        .message("Invalid character in number.")
        .build();
    }
    if (preDot == 0) {
      throw InvalidItemException
        .builder()
        .message("Number needs digits either before or after the decimal point.")
        .build();
    }
    if (isExponent(n.charAt(preDot))) {
      return new Parsed(
        n.substring(0, preDot),
        preDot,
        stringToInt(n.substring(preDot + 1))
      );
    }
    throw InvalidItemException
      .builder()
      .message("Invalid character in number.")
      .build();
  }

  private static String trimZerosFromValidNumber(String value) {
    String n = skipLeadingZeros(value);
    return n.indexOf('.') >= 0 ? skipTrailingZeros(n) : n;
  }

  // Drop leading zeros, but never the zero immediately before a decimal point.
  private static String skipLeadingZeros(String value) {
    String s = value;
    while (s.length() > 1 && s.charAt(0) == '0' && s.charAt(1) != '.') {
      s = s.substring(1);
    }
    return s;
  }

  // Requires a decimal point; drop trailing zeros and a resulting trailing point.
  private static String skipTrailingZeros(String value) {
    String s = value;
    while (s.length() > 1 && s.charAt(s.length() - 1) == '0') {
      if (s.charAt(s.length() - 2) == '.') {
        return s.substring(0, s.length() - 2);
      }
      s = s.substring(0, s.length() - 1);
    }
    return s;
  }

  private static String skipAllTrailingZeros(String value) {
    int end = value.length();
    while (end > 0 && value.charAt(end - 1) == '0') {
      end--;
    }
    return value.substring(0, end);
  }

  private static int countDigits(String s, int from) {
    int i = from;
    while (i < s.length() && isDecimalDigit(s.charAt(i))) {
      i++;
    }
    return i - from;
  }

  private static int countZeros(String value) {
    int i = 0;
    while (i < value.length() && value.charAt(i) == '0') {
      i++;
    }
    return i;
  }

  private static BigInteger stringToInt(String s) {
    if (s.isEmpty()) {
      throw InvalidItemException
        .builder()
        .message("An empty string is not a valid number.")
        .build();
    }
    char first = s.charAt(0);
    if (first == '-' || first == '+') {
      if (s.length() <= 1) {
        throw InvalidItemException
          .builder()
          .message("An empty string is not a valid number.")
          .build();
      }
      BigInteger magnitude = stringToIntInner(s.substring(1));
      return first == '-' ? magnitude.negate() : magnitude;
    }
    return stringToIntInner(s);
  }

  private static BigInteger stringToIntInner(String s) {
    BigInteger value = BigInteger.ZERO;
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (!isDecimalDigit(c)) {
        throw InvalidItemException
          .builder()
          .message("The exponent has a character that is not a decimal digit.")
          .build();
      }
      value = value.multiply(BigInteger.TEN).add(BigInteger.valueOf(c - '0'));
    }
    return value;
  }

  private static String zeros(int n) {
    char[] zeros = new char[n];
    Arrays.fill(zeros, '0');
    return new String(zeros);
  }

  private static boolean isDecimalDigit(char c) {
    return '0' <= c && c <= '9';
  }

  private static boolean isExponent(char c) {
    return c == 'e' || c == 'E';
  }
}
