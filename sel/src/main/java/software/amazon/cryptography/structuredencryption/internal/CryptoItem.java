// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal;

import java.util.Objects;
import software.amazon.cryptography.structuredencryption.CryptoAction;

/**
 * A field to encrypt: its path, value, and crypto action (StructuredEncryption.smithy {@code
 * CryptoItem}).
 */
public final class CryptoItem {
  private final Path key;
  private final Terminal data;
  private final CryptoAction action;

  public CryptoItem(Path key, Terminal data, CryptoAction action) {
    this.key = key;
    this.data = data;
    this.action = action;
  }

  public Path key() {
    return key;
  }

  public Terminal data() {
    return data;
  }

  public CryptoAction action() {
    return action;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof CryptoItem)) {
      return false;
    }
    CryptoItem that = (CryptoItem) other;
    return Objects.equals(key, that.key)
        && Objects.equals(data, that.data)
        && Objects.equals(action, that.action);
  }

  @Override
  public int hashCode() {
    return Objects.hash(key, data, action);
  }

  @Override
  public String toString() {
    return "CryptoItem[key=" + key + ", data=" + data + ", action=" + action + "]";
  }
}
