// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb;

import java.util.Objects;

/**
 * One step that changes the string a {@link VirtualPart} reads before it joins the virtual field.
 * A part applies its transforms in order. Create one with the static factories.
 *
 * <p>Positions may be negative, counting from the end: {@code -1} is the last character (or
 * segment).
 */
public sealed interface VirtualTransform
  permits
    VirtualTransform.Upper,
    VirtualTransform.Lower,
    VirtualTransform.Insert,
    VirtualTransform.Prefix,
    VirtualTransform.Suffix,
    VirtualTransform.Substring,
    VirtualTransform.Segment,
    VirtualTransform.Segments {
  /** ASCII {@code a}-{@code z} become upper case; other characters are unchanged. */
  static VirtualTransform upper() {
    return new Upper();
  }

  /** ASCII {@code A}-{@code Z} become lower case; other characters are unchanged. */
  static VirtualTransform lower() {
    return new Lower();
  }

  /** Appends {@code literal}. */
  static VirtualTransform insert(String literal) {
    return new Insert(literal);
  }

  /**
   * The first {@code length} characters, or all but the last {@code -length} when negative;
   * {@code prefix(-1)} drops the last character.
   */
  static VirtualTransform prefix(int length) {
    return new Prefix(length);
  }

  /**
   * The last {@code length} characters, or all but the first {@code -length} when negative;
   * {@code suffix(-1)} drops the first character.
   */
  static VirtualTransform suffix(int length) {
    return new Suffix(length);
  }

  /** The characters from {@code low}, inclusive, to {@code high}, exclusive. */
  static VirtualTransform substring(int low, int high) {
    return new Substring(low, high);
  }

  /**
   * Splits on {@code split} and keeps the segment at {@code index}: {@code 0} is the text before
   * the first {@code split}, {@code -1} the text after the last. Out of range gives "".
   */
  static VirtualTransform segment(char split, int index) {
    return new Segment(split, index);
  }

  /**
   * Splits on {@code split} and keeps the segments from {@code low}, inclusive, to {@code high},
   * exclusive, joined with {@code split}.
   */
  static VirtualTransform segments(char split, int low, int high) {
    return new Segments(split, low, high);
  }

  /** See {@link VirtualTransform#upper()}. */
  static final class Upper implements VirtualTransform {

    Upper() {
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Upper)) {
        return false;
      }
      return true;
    }

    @Override
    public int hashCode() {
      return Objects.hash();
    }

    @Override
    public String toString() {
      return "Upper[]";
    }
  }

  /** See {@link VirtualTransform#lower()}. */
  static final class Lower implements VirtualTransform {

    Lower() {
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Lower)) {
        return false;
      }
      return true;
    }

    @Override
    public int hashCode() {
      return Objects.hash();
    }

    @Override
    public String toString() {
      return "Lower[]";
    }
  }

  /** See {@link VirtualTransform#insert(String)}. */
  static final class Insert implements VirtualTransform {
    private final String literal;

    public Insert(String literal) {
      Objects.requireNonNull(literal, "literal");
      this.literal = literal;
    }

    public String literal() {
      return literal;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Insert)) {
        return false;
      }
      Insert that = (Insert) other;
      return Objects.equals(literal, that.literal);
    }

    @Override
    public int hashCode() {
      return Objects.hash(literal);
    }

    @Override
    public String toString() {
      return "Insert[literal=" + literal + "]";
    }
  }

  /** See {@link VirtualTransform#prefix(int)}. */
  static final class Prefix implements VirtualTransform {
    private final int length;

    Prefix(int length) {
      this.length = length;
    }

    public int length() {
      return length;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Prefix)) {
        return false;
      }
      Prefix that = (Prefix) other;
      return length == that.length;
    }

    @Override
    public int hashCode() {
      return Objects.hash(length);
    }

    @Override
    public String toString() {
      return "Prefix[length=" + length + "]";
    }
  }

  /** See {@link VirtualTransform#suffix(int)}. */
  static final class Suffix implements VirtualTransform {
    private final int length;

    Suffix(int length) {
      this.length = length;
    }

    public int length() {
      return length;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Suffix)) {
        return false;
      }
      Suffix that = (Suffix) other;
      return length == that.length;
    }

    @Override
    public int hashCode() {
      return Objects.hash(length);
    }

    @Override
    public String toString() {
      return "Suffix[length=" + length + "]";
    }
  }

  /** See {@link VirtualTransform#substring(int, int)}. */
  static final class Substring implements VirtualTransform {
    private final int low;
    private final int high;

    Substring(int low, int high) {
      this.low = low;
      this.high = high;
    }

    public int low() {
      return low;
    }

    public int high() {
      return high;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Substring)) {
        return false;
      }
      Substring that = (Substring) other;
      return low == that.low && high == that.high;
    }

    @Override
    public int hashCode() {
      return Objects.hash(low, high);
    }

    @Override
    public String toString() {
      return "Substring[low=" + low + ", high=" + high + "]";
    }
  }

  /** See {@link VirtualTransform#segment(char, int)}. */
  static final class Segment implements VirtualTransform {
    private final char split;
    private final int index;

    Segment(char split, int index) {
      this.split = split;
      this.index = index;
    }

    public char split() {
      return split;
    }

    public int index() {
      return index;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Segment)) {
        return false;
      }
      Segment that = (Segment) other;
      return split == that.split && index == that.index;
    }

    @Override
    public int hashCode() {
      return Objects.hash(split, index);
    }

    @Override
    public String toString() {
      return "Segment[split=" + split + ", index=" + index + "]";
    }
  }

  /** See {@link VirtualTransform#segments(char, int, int)}. */
  static final class Segments implements VirtualTransform {
    private final char split;
    private final int low;
    private final int high;

    Segments(char split, int low, int high) {
      this.split = split;
      this.low = low;
      this.high = high;
    }

    public char split() {
      return split;
    }

    public int low() {
      return low;
    }

    public int high() {
      return high;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Segments)) {
        return false;
      }
      Segments that = (Segments) other;
      return split == that.split && low == that.low && high == that.high;
    }

    @Override
    public int hashCode() {
      return Objects.hash(split, low, high);
    }

    @Override
    public String toString() {
      return "Segments[split=" + split + ", low=" + low + ", high=" + high + "]";
    }
  }
}
