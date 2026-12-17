// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal;

import java.util.Objects;

/**
 * One encrypted data key as it appears in the header (Header.dfy {@code SerializeOneDataKey},
 * {@code GetOneDataKey}). All three fields are length-prefixed byte strings on the wire; they are
 * opaque to this module, which only serializes and parses them.
 */
public final class EncryptedDataKey {
  private final byte[] keyProviderId;
  private final byte[] keyProviderInfo;
  private final byte[] ciphertext;

  public EncryptedDataKey(byte[] keyProviderId, byte[] keyProviderInfo, byte[] ciphertext) {
    this.keyProviderId = keyProviderId;
    this.keyProviderInfo = keyProviderInfo;
    this.ciphertext = ciphertext;
  }

  public byte[] keyProviderId() {
    return keyProviderId;
  }

  public byte[] keyProviderInfo() {
    return keyProviderInfo;
  }

  public byte[] ciphertext() {
    return ciphertext;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof EncryptedDataKey)) {
      return false;
    }
    EncryptedDataKey that = (EncryptedDataKey) other;
    return Objects.equals(keyProviderId, that.keyProviderId)
        && Objects.equals(keyProviderInfo, that.keyProviderInfo)
        && Objects.equals(ciphertext, that.ciphertext);
  }

  @Override
  public int hashCode() {
    return Objects.hash(keyProviderId, keyProviderInfo, ciphertext);
  }

  @Override
  public String toString() {
    return "EncryptedDataKey[keyProviderId="
        + keyProviderId
        + ", keyProviderInfo="
        + keyProviderInfo
        + ", ciphertext="
        + ciphertext
        + "]";
  }
}
