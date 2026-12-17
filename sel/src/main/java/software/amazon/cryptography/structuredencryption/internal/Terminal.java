// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.internal;

import software.amazon.cryptography.structuredencryption.exceptions.ValidationException;

/**
 * A single structured-data value: its raw bytes and a 2-byte type id (StructuredEncryption.smithy
 * {@code StructuredDataTerminal}). An encrypted terminal carries the reserved binary type id {@code
 * 0xFFFF} and ciphertext bytes; a plaintext terminal carries the value's real type id.
 *
 * <p>The byte arrays are held by reference, not copied: {@code value} may be a large plaintext or
 * key-bearing buffer, and this type only carries it between pipeline stages.
 */
public final class Terminal {
  private final byte[] value;
  private final byte[] typeId;

  /**
   * A terminal over {@code value}, typed by {@code typeId}. Neither array is copied.
   *
   * @throws ValidationException if {@code typeId} is not 2 bytes long
   */
  public Terminal(byte[] value, byte[] typeId) {
    if (typeId.length != 2) {
      throw ValidationException.builder()
          .message("A Terminal Type ID must be 2 bytes, got " + typeId.length + ".")
          .build();
    }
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
