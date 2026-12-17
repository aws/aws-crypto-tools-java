// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal;

import java.util.Objects;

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

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof CanonicalAuthField)) {
      return false;
    }
    CanonicalAuthField that = (CanonicalAuthField) other;
    return Objects.equals(canonicalPath, that.canonicalPath)
        && Objects.equals(originalKey, that.originalKey)
        && Objects.equals(data, that.data)
        && Objects.equals(action, that.action);
  }

  @Override
  public int hashCode() {
    return Objects.hash(canonicalPath, originalKey, data, action);
  }

  @Override
  public String toString() {
    return "CanonicalAuthField[canonicalPath="
        + canonicalPath
        + ", originalKey="
        + originalKey
        + ", data="
        + data
        + ", action="
        + action
        + "]";
  }
}
