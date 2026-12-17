// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal;

import software.amazon.cryptography.structuredencryption.CryptoAction;

/**
 * A field paired with its canonical path, original path, and crypto action, in canonical-sorted
 * order (Util.dfy {@code CanonCryptoItem}; SortCanon.dfy). The canonical path is precomputed once
 * and reused as both the sort key and the footer canonical-field prefix; the original path is kept
 * to reconstruct the output item.
 */
public final class CanonicalField {
  private final byte[] canonicalPath;
  private final Path originalKey;
  private final Terminal data;
  private final CryptoAction action;

  public CanonicalField(
      byte[] canonicalPath, Path originalKey, Terminal data, CryptoAction action) {
    this.canonicalPath = canonicalPath;
    this.originalKey = originalKey;
    this.data = data;
    this.action = action;
  }

  public byte[] canonicalPath() {
    return canonicalPath;
  }

  public Path originalKey() {
    return originalKey;
  }

  public Terminal data() {
    return data;
  }

  public CryptoAction action() {
    return action;
  }
}
