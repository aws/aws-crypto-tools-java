// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal;

/**
 * A single structured-data value: its raw bytes and a 2-byte type id (StructuredEncryption.smithy
 * {@code StructuredDataTerminal}). An encrypted terminal carries the reserved binary type id {@code
 * 0xFFFF} and ciphertext bytes; a plaintext terminal carries the value's real type id.
 *
 * <p>The byte arrays are held by reference, not copied — {@code value} may be a large plaintext or
 * key-bearing buffer, and this type only carries it between pipeline stages.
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
}
