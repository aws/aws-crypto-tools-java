// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import java.util.ArrayList;
import java.util.List;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.VirtualTransform;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.exceptions.InternalException;

/**
 * Applies a {@link VirtualTransform} to a string, as Dafny's {@code DdbVirtualFields} does
 * (virtual.md).
 */
final class VirtualTransforms {

  private VirtualTransforms() {}

  // Dafny's positions are unbounded integers, so each negated position below is widened to long:
  // Integer.MIN_VALUE then counts as far beyond the string, as it does there.
  static String apply(VirtualTransform transform, String s) {
    if (transform instanceof VirtualTransform.Upper) {
      return upper(s);
    }
    if (transform instanceof VirtualTransform.Lower) {
      return lower(s);
    }
    if (transform instanceof VirtualTransform.Insert) {
      return s + ((VirtualTransform.Insert) transform).literal();
    }
    if (transform instanceof VirtualTransform.Prefix) {
      int length = ((VirtualTransform.Prefix) transform).length();
      return length >= 0
          ? s.substring(0, Math.min(length, s.length()))
          : s.substring(0, s.length() - (int) Math.min(-(long) length, s.length()));
    }
    if (transform instanceof VirtualTransform.Suffix) {
      int length = ((VirtualTransform.Suffix) transform).length();
      return length >= 0
          ? s.substring(s.length() - Math.min(length, s.length()))
          : s.substring((int) Math.min(-(long) length, s.length()));
    }
    if (transform instanceof VirtualTransform.Substring) {
      VirtualTransform.Substring substring = (VirtualTransform.Substring) transform;
      int lo = clampIndex(substring.low(), s.length());
      int hi = clampIndex(substring.high(), s.length());
      return lo < hi ? s.substring(lo, hi) : "";
    }
    if (transform instanceof VirtualTransform.Segment) {
      VirtualTransform.Segment segment = (VirtualTransform.Segment) transform;
      List<String> parts = splitOn(s, segment.split());
      int index = segment.index();
      return index >= parts.size() || -(long) index > parts.size()
          ? ""
          : parts.get(clampIndex(index, parts.size()));
    }
    if (transform instanceof VirtualTransform.Segments) {
      VirtualTransform.Segments segments = (VirtualTransform.Segments) transform;
      List<String> parts = splitOn(s, segments.split());
      int lo = clampIndex(segments.low(), parts.size());
      int hi = clampIndex(segments.high(), parts.size());
      return lo >= hi ? "" : String.join(String.valueOf(segments.split()), parts.subList(lo, hi));
    }
    // VirtualTransform's constructor is package-private, so the types above are all there are.
    throw InternalException.builder().message("Unknown virtual transform " + transform).build();
  }

  private static String upper(String s) {
    char[] out = s.toCharArray();
    for (int i = 0; i < out.length; i++) {
      if (out[i] >= 'a' && out[i] <= 'z') {
        out[i] = (char) (out[i] - 'a' + 'A');
      }
    }
    return new String(out);
  }

  private static String lower(String s) {
    char[] out = s.toCharArray();
    for (int i = 0; i < out.length; i++) {
      if (out[i] >= 'A' && out[i] <= 'Z') {
        out[i] = (char) (out[i] - 'A' + 'a');
      }
    }
    return new String(out);
  }

  // Dafny GetPos: a non-negative index is clamped to limit - 1; a negative one counts from the
  // end and is clamped to 0.
  static int clampIndex(int index, int limit) {
    if (limit == 0) {
      return 0;
    }
    if (index >= 0) {
      return Math.min(index, limit - 1);
    }
    return limit + index < 0 ? 0 : limit + index;
  }

  // Dafny StandardLibrary Split: every delimiter splits, empty pieces kept, so N delimiters give
  // N + 1 pieces.
  static List<String> splitOn(String s, char delimiter) {
    List<String> parts = new ArrayList<>();
    int start = 0;
    for (int i = 0; i < s.length(); i++) {
      if (s.charAt(i) == delimiter) {
        parts.add(s.substring(start, i));
        start = i + 1;
      }
    }
    parts.add(s.substring(start));
    return parts;
  }
}
