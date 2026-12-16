// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.dbencryptionsdk.structuredencryption.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class AlgorithmSuiteTest {

  @Test
  void forBinaryIdDescribesTheUnsignedDbeSuite() {
    AlgorithmSuite suite = AlgorithmSuite.forBinaryId(new byte[] { 0x67, 0x00 });
    assertEquals(0x00, suite.flavor());
    assertFalse(suite.hasEcdsaSignature());
  }

  @Test
  void forBinaryIdDescribesTheSignedDbeSuite() {
    AlgorithmSuite suite = AlgorithmSuite.forBinaryId(new byte[] { 0x67, 0x01 });
    assertEquals(0x01, suite.flavor());
    assertTrue(suite.hasEcdsaSignature());
  }

  @Test
  void forBinaryIdReturnsNullForAnEsdkSuite() {
    assertNull(AlgorithmSuite.forBinaryId(new byte[] { 0x05, 0x78 }));
  }

  @Test
  void forBinaryIdReturnsNullForAnUnknownDbeFlavor() {
    assertNull(AlgorithmSuite.forBinaryId(new byte[] { 0x67, 0x02 }));
  }
}
