// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal;

import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import org.junit.jupiter.api.Test;

class PathTest {

  // A path segment is an attribute name; a null one would reach the canonical path as "null".
  @Test
  void aNullAttributeNameIsRejected() {
    assertThrowsExactly(NullPointerException.class, () -> Path.ofAttribute(null));
  }
}
