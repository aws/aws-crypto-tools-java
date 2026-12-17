// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal;

/** Byte-array comparison in unsigned lexicographic order, which Java 8's {@code Arrays} lacks. */
public final class UnsignedBytes {

  private UnsignedBytes() {}

  /**
   * Compares as {@code java.util.Arrays.compareUnsigned} does from Java 9: byte by byte as unsigned
   * values, and a proper prefix sorts first. Negative, zero or positive.
   */
  public static int compare(byte[] a, byte[] b) {
    int length = Math.min(a.length, b.length);
    for (int i = 0; i < length; i++) {
      int difference = (a[i] & 0xFF) - (b[i] & 0xFF);
      if (difference != 0) {
        return difference;
      }
    }
    return a.length - b.length;
  }
}
