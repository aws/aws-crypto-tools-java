// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * An ordered path to a terminal within a structure. Today only map-member segments are used (flat
 * maps): a top-level DynamoDB attribute is a single segment whose value is the attribute name.
 * Nested-path support is a later additive change — the Dafny source only enables the map-member
 * segment variant (Paths.dfy {@code Selector}).
 *
 * <p>The segment list order is significant: it drives the canonical-path encoding (Paths.dfy {@code
 * CanonPath}), which is both the AES-GCM AAD and the sort key.
 */
public final class Path {
  private final List<String> segments;

  public Path(List<String> segments) {
    List<String> copy = new ArrayList<>(segments);
    copy.forEach(Objects::requireNonNull);
    this.segments = Collections.unmodifiableList(copy);
  }

  private Path(String attributeName) {
    this.segments = Collections.singletonList(Objects.requireNonNull(attributeName));
  }

  public List<String> segments() {
    return segments;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof Path)) {
      return false;
    }
    Path that = (Path) other;
    return Objects.equals(segments, that.segments);
  }

  @Override
  public int hashCode() {
    return Objects.hashCode(segments);
  }

  @Override
  public String toString() {
    return "Path[segments=" + segments + "]";
  }

  /** Convenience for the flat-map case: a single-segment path over one attribute. */
  public static Path ofAttribute(String attributeName) {
    return new Path(attributeName);
  }
}
