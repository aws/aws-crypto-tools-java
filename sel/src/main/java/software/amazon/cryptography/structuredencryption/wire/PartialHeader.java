// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.cryptography.structuredencryption.wire;

import java.util.List;
import java.util.Map;
import software.amazon.cryptography.structuredencryption.internal.EncryptedDataKey;

/**
 * The header without its trailing commitment (Header.dfy {@code PartialHeader}): format version,
 * flavor, message id, the encrypt legend, the stored encryption context, and the encrypted data
 * keys.
 *
 * <p>Encryption-context keys are the logical UTF-8 strings; ordering on the wire is by the keys'
 * UTF-8 bytes, not Java string order (see {@link Header}).
 */
public final class PartialHeader {
  private final int version;
  private final byte flavor;
  private final byte[] messageId;
  private final byte[] legend;
  private final Map<String, byte[]> encryptionContext;
  private final List<EncryptedDataKey> dataKeys;

  public PartialHeader(
      int version,
      byte flavor,
      byte[] messageId,
      byte[] legend,
      Map<String, byte[]> encryptionContext,
      List<EncryptedDataKey> dataKeys) {
    this.version = version;
    this.flavor = flavor;
    this.messageId = messageId;
    this.legend = legend;
    this.encryptionContext = encryptionContext;
    this.dataKeys = dataKeys;
  }

  public int version() {
    return version;
  }

  public byte flavor() {
    return flavor;
  }

  public byte[] messageId() {
    return messageId;
  }

  public byte[] legend() {
    return legend;
  }

  public Map<String, byte[]> encryptionContext() {
    return encryptionContext;
  }

  public List<EncryptedDataKey> dataKeys() {
    return dataKeys;
  }
}
