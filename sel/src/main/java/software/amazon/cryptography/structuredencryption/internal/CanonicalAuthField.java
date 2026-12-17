// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal;

/**
 * A field in canonical form on the decrypt path, before the header legend has resolved its crypto
 * action (Util.dfy {@code CanonAuthItem}; Canonize.dfy). Sorted by {@code canonicalPath}, then
 * walked against the legend to produce {@link CanonicalField}s.
 */
public final class CanonicalAuthField {
  private final byte[] canonicalPath;
  private final Path originalKey;
  private final Terminal data;
  private final AuthenticateAction action;

  public CanonicalAuthField(
      byte[] canonicalPath, Path originalKey, Terminal data, AuthenticateAction action) {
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

  public AuthenticateAction action() {
    return action;
  }
}
