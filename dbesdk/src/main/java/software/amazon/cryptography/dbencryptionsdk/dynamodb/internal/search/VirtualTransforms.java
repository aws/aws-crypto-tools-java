// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.dynamodb.internal.search;

import java.util.ArrayList;
import java.util.List;
import software.amazon.cryptography.dbencryptionsdk.dynamodb.VirtualTransform;

/** Applies a {@link VirtualTransform} to a string, as Dafny's {@code DdbVirtualFields} does (virtual.md). */
final class VirtualTransforms {

  private VirtualTransforms() {}

  // Dafny's positions are unbounded integers, so each negated position below is widened to long:
  // Integer.MIN_VALUE then counts as far beyond the string, as it does there.
  static String apply(VirtualTransform transform, String s) {
    return switch (transform) {
      case VirtualTransform.Upper upper -> upper(s);
      case VirtualTransform.Lower lower -> lower(s);
      case VirtualTransform.Insert insert -> s + insert.literal();
      case VirtualTransform.Prefix prefix -> prefix.length() >= 0
        ? s.substring(0, Math.min(prefix.length(), s.length()))
        : s.substring(0, s.length() - (int) Math.min(-(long) prefix.length(), s.length()));
      case VirtualTransform.Suffix suffix -> suffix.length() >= 0
        ? s.substring(s.length() - Math.min(suffix.length(), s.length()))
        : s.substring((int) Math.min(-(long) suffix.length(), s.length()));
      case VirtualTransform.Substring substring -> {
        int lo = position(substring.low(), s.length());
        int hi = position(substring.high(), s.length());
        yield lo < hi ? s.substring(lo, hi) : "";
      }
      case VirtualTransform.Segment segment -> {
        List<String> parts = splitOn(s, segment.split());
        int index = segment.index();
        yield index >= parts.size() || -(long) index > parts.size()
          ? ""
          : parts.get(position(index, parts.size()));
      }
      case VirtualTransform.Segments segments -> {
        List<String> parts = splitOn(s, segments.split());
        int lo = position(segments.low(), parts.size());
        int hi = position(segments.high(), parts.size());
        yield lo >= hi ? "" : String.join(String.valueOf(segments.split()), parts.subList(lo, hi));
      }
    };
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

  // Dafny GetPos: a non-negative position is clamped to limit - 1; a negative one counts from the
  // end and is clamped to 0.
  static int position(int position, int limit) {
    if (limit == 0) {
      return 0;
    }
    if (position >= 0) {
      return Math.min(position, limit - 1);
    }
    return limit + position < 0 ? 0 : limit + position;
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
