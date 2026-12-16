// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class UnsignedBytesTest {

  @Test
  void aProperPrefixSortsFirst() {
    assertTrue(UnsignedBytes.compare(new byte[] { 'a' }, new byte[] { 'a', 'b' }) < 0);
    assertTrue(UnsignedBytes.compare(new byte[] { 'a', 'b' }, new byte[] { 'a' }) > 0);
    assertTrue(UnsignedBytes.compare(new byte[0], new byte[] { 0 }) < 0);
  }

  @Test
  void bytesCompareAsUnsignedValues() {
    assertTrue(UnsignedBytes.compare(new byte[] { 0x7F }, new byte[] { (byte) 0x80 }) < 0);
    assertTrue(UnsignedBytes.compare(new byte[] { (byte) 0xFF, 0 }, new byte[] { 0x01, 0x7F }) > 0);
    assertEquals(0, UnsignedBytes.compare(new byte[] { 1, (byte) 0x80 }, new byte[] { 1, (byte) 0x80 }));
  }
}
