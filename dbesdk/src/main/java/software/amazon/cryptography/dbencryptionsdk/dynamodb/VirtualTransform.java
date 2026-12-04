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
  record Upper() implements VirtualTransform {}

  /** See {@link VirtualTransform#lower()}. */
  record Lower() implements VirtualTransform {}

  /** See {@link VirtualTransform#insert(String)}. */
  record Insert(String literal) implements VirtualTransform {
    public Insert {
      Objects.requireNonNull(literal, "literal");
    }
  }

  /** See {@link VirtualTransform#prefix(int)}. */
  record Prefix(int length) implements VirtualTransform {}

  /** See {@link VirtualTransform#suffix(int)}. */
  record Suffix(int length) implements VirtualTransform {}

  /** See {@link VirtualTransform#substring(int, int)}. */
  record Substring(int low, int high) implements VirtualTransform {}

  /** See {@link VirtualTransform#segment(char, int)}. */
  record Segment(char split, int index) implements VirtualTransform {}

  /** See {@link VirtualTransform#segments(char, int, int)}. */
  record Segments(char split, int low, int high) implements VirtualTransform {}
}
