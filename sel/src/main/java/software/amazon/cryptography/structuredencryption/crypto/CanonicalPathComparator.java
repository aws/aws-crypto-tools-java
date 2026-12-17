// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.crypto;

import java.util.Comparator;
import software.amazon.cryptography.structuredencryption.internal.UnsignedBytes;

/**
 * Orders fields by their canonical-path bytes (SortCanon.dfy {@code CryptoSort}, {@code AuthSort}).
 * This single ordering fixes three things at once: the per-field AES-CTR key offset, the footer
 * canonical-content order, and which legend byte belongs to which field on decrypt.
 *
 * <p>The comparison is unsigned and byte-lexicographic, and a shorter array that is a prefix of a
 * longer one sorts first. Because each canonical segment encodes an 8-byte big-endian key length
 * (the key's UTF-16 code-unit count, see {@link CanonicalPath}) before the key bytes, the result is
 * length-major: a shorter key sorts before a longer one, and only equal-length keys are ordered by
 * content. A signed comparison would place any byte of 0x80 or more before 0x00, which breaks the
 * order for the UTF-8 and length bytes that often exceed 0x7F.
 */
public final class CanonicalPathComparator implements Comparator<byte[]> {

  @Override
  public int compare(byte[] a, byte[] b) {
    return UnsignedBytes.compare(a, b);
  }
}
