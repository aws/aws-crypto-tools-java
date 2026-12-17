// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal;

import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import org.junit.jupiter.api.Test;

class PathTest {

  // The single-attribute path is built without the list constructor's copy, so it checks the name
  // itself.
  @Test
  void aNullAttributeNameIsRejected() {
    assertThrowsExactly(NullPointerException.class, () -> Path.ofAttribute(null));
  }
}
