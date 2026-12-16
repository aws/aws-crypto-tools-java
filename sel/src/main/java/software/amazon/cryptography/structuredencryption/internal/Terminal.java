// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal;

import java.util.Objects;

/**
 * A single structured-data value: its raw bytes and a 2-byte type id
 * (StructuredEncryption.smithy {@code StructuredDataTerminal}). An encrypted terminal carries the
 * reserved binary type id {@code 0xFFFF} and ciphertext bytes; a plaintext
 * terminal carries the value's real type id.
 *
 * <p>The byte arrays are held by reference, not copied — {@code value} may be a
 * large plaintext or key-bearing buffer, and this type only carries it between
 * pipeline stages.
 */
public final class Terminal {
  private final byte[] value;
  private final byte[] typeId;

  public Terminal(byte[] value, byte[] typeId) {
    this.value = value;
    this.typeId = typeId;
  }

  public byte[] value() {
    return value;
  }

  public byte[] typeId() {
    return typeId;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof Terminal)) {
      return false;
    }
    Terminal that = (Terminal) other;
    return Objects.equals(value, that.value) && Objects.equals(typeId, that.typeId);
  }

  @Override
  public int hashCode() {
    return Objects.hash(value, typeId);
  }

  @Override
  public String toString() {
    return "Terminal[value=" + value + ", typeId=" + typeId + "]";
  }
}
